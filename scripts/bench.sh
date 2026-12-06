#!/bin/bash
# Runs a download benchmark: one of the tables in planning/BENCHMARKS.md,
# defined in scripts/bench/TABLE.sh.
#
# Usage: bench.sh [--rounds N] TABLE
#
# Each round runs every configuration of the table once, in order, so
# that what changes over time (the machine's load) falls on all of them
# alike; each run has a netsim.sh of its own. Results go to
# tmp/bench/TABLE-DATE/: results.txt with a line per run, "LABEL
# KEY=VALUE...", and at its end (also printed) the median and range of
# each key per configuration; and each run's files, as RUN-rROUND.*.
# Keys: time (s), mbit (Mbit/s), for skl also the files that each mirror
# served (mN, in --mirror order), and whatever the table's summary adds.
#
# A table is a bash file that calls:
#   rounds N      how many rounds, unless --rounds says otherwise
#   workload NAME the files of the runs that follow, as workload.sh NAME;
#                 made once, in tmp/bench/workloads/NAME
#   skl LABEL NETSIM_OPTION... -- EXAMPLE_OPTION...
#                 examples/download.rs, in netsim.sh with those options,
#                 with --trace RUN.trace
#   pacman LABEL NETSIM_OPTION... -- N
#                 scripts/pacman-bench.sh with ParallelDownloads N
#   sampled       the skl runs that follow also run under sample-link.py
#                 (RUN.sample/), with netsim.sh --logs RUN.sample/logs,
#                 and breakdown.py adds its keys
# and may define summary(), which gets a skl run's trace file and prints
# more KEY=VALUE pairs.
set -euo pipefail

scripts=$(dirname "$(realpath "$0")")
top_dir=$(dirname "$scripts")
example=$top_dir/target/release/examples/download

usage() {
	sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0" >&2
	exit 1
}

rounds_arg=
while (($#)); do
	case $1 in
	--rounds)
		(($# >= 2)) || usage
		rounds_arg=$2
		shift 2
		;;
	-*) usage ;;
	*) break ;;
	esac
done
(($# == 1)) || usage
table=$1
definition=$scripts/bench/$table.sh
if [[ ! -f $definition ]]; then
	echo "no table $table (scripts/bench/$table.sh)" >&2
	exit 1
fi

# The configurations, each a quoted command line for run_one.
configs=()
labels=()
rounds=3
current=
sample=0

rounds() { rounds=$1; }
sampled() { sample=1; }

workload() {
	current=$top_dir/tmp/bench/workloads/$1
	if [[ ! -s $current/list ]]; then
		local sizes
		sizes=$(mktemp)
		"$scripts/workload.sh" "$1" >"$sizes"
		"$scripts/netsim.sh" files "$sizes" "$current"
		rm "$sizes"
	fi
}

# Split "NETSIM... -- REST..." into netsim_opts and rest.
split() {
	netsim_opts=() rest=()
	while (($#)) && [[ $1 != -- ]]; do
		netsim_opts+=("$1")
		shift
	done
	(($#)) || {
		echo "no -- in a configuration of $table" >&2
		exit 1
	}
	shift
	rest=("$@")
}

skl() {
	local label=$1
	shift
	[[ -n $current ]] || {
		echo "no workload before $label" >&2
		exit 1
	}
	local netsim_opts rest
	split "$@"
	labels+=("$label")
	configs+=("$(printf '%q ' skl "$label" "$current" "$sample" "${#netsim_opts[@]}" "${netsim_opts[@]}" "${rest[@]}")")
}

pacman() {
	local label=$1
	shift
	local netsim_opts rest
	split "$@"
	labels+=("$label")
	configs+=("$(printf '%q ' pacman "$label" "$current" 0 "${#netsim_opts[@]}" "${netsim_opts[@]}" "${rest[@]}")")
}

summary() { :; }

# shellcheck source=/dev/null
source "$definition"
[[ -z $rounds_arg ]] || rounds=$rounds_arg
((${#configs[@]})) || {
	echo "no configurations in $table" >&2
	exit 1
}
if [[ ! -x $example ]]; then
	echo "build the example first: cargo build --release --example download" >&2
	exit 1
fi

out=$top_dir/tmp/bench/$table-$(date +%Y%m%d-%H%M%S)
mkdir -p "$out"
results=$out/results.txt
{
	echo "# table $table"
	echo "# date $(date -Iseconds)"
	echo "# commit $(git -C "$top_dir" describe --always --dirty 2>/dev/null || echo unknown)"
	echo "# rounds $rounds"
	for c in "${configs[@]}"; do
		echo "# config $c"
	done
} >"$results"

# run_one KIND LABEL DIR SAMPLE NETSIM_COUNT NETSIM_OPTION... REST...
run_one() {
	local kind=$1 label=$2 dir=$3 sample=$4 count=$5
	shift 5
	local netsim_opts=("${@:1:count}") rest=("${@:count+1}")
	local run=$out/$label-r$round line log=$out/$label-r$round.log
	if [[ $kind == pacman ]]; then
		"$scripts/netsim.sh" --root "$dir" "${netsim_opts[@]}" -- \
			"$scripts/pacman-bench.sh" "$dir" "${rest[@]}" >"$log" 2>&1 || true
	else
		local prefix=()
		if ((sample)); then
			netsim_opts+=(--logs "$run.sample/logs")
			prefix=("$scripts/sample-link.py" "$run.sample")
		fi
		# shellcheck disable=SC2016 # expanded in netsim's namespace
		"$scripts/netsim.sh" --root "$dir" "${netsim_opts[@]}" -- \
			"${prefix[@]}" bash -c '"$@" $NETSIM_MIRRORS' - \
			"$example" --trace "$run.trace" "${rest[@]}" "$dir/list" >"$log" 2>&1 || true
	fi
	line=$(sed -n 's/.* in \([0-9.]*\) s (\([0-9.]*\) Mbit\/s).*/time=\1 mbit=\2/p' "$log")
	if [[ -z $line ]]; then
		echo "$label failed" >>"$results"
		tail -5 "$log" | sed 's/^/#   /' >>"$results"
		return
	fi
	if [[ $kind == skl ]]; then
		# Files per mirror, by its address (10.77.0.11 is m1).
		line+=$(sed -n 's/^  https\{0,1\}:\/\/10\.77\.0\.\([0-9]*\)[^:]*: \([0-9]*\) files.*/ m\1=\2/p' "$log" |
			awk '{ sub(/^m/, "", $1); split($1, kv, "="); printf " m%d=%s", kv[1] - 10, kv[2] }')
		line+=" $(summary "$run.trace")"
		if ((sample)); then
			line+=" $("$scripts/breakdown.py" "$run.sample")"
		fi
	fi
	echo "$label $line" >>"$results"
}

for ((round = 1; round <= rounds; round++)); do
	for c in "${configs[@]}"; do
		eval "set -- $c"
		echo "round $round of $rounds: $2" >&2
		run_one "$@"
	done
done

{
	echo "# summary: median (min-max) per configuration"
	awk '
		!/^#/ && NF > 1 && $2 != "failed" {
			if (!($1 in seen)) { seen[$1] = 1; order[++nl] = $1 }
			for (i = 2; i <= NF; i++) {
				split($i, kv, "=")
				if (kv[2] == "" || kv[2] !~ /^-?[0-9.]+$/) continue
				k = $1 SUBSEP kv[1]
				if (!(k in nv)) keys[$1] = keys[$1] " " kv[1]
				v[k, ++nv[k]] = kv[2]
			}
		}
		END {
			for (l = 1; l <= nl; l++) {
				label = order[l]
				line = sprintf("# %-12s", label)
				n = split(keys[label], ks, " ")
				for (j = 1; j <= n; j++) {
					k = label SUBSEP ks[j]
					m = nv[k]
					for (a = 1; a <= m; a++) x[a] = v[k, a] + 0
					for (a = 2; a <= m; a++)
						for (b = a; b > 1 && x[b - 1] > x[b]; b--) { t = x[b]; x[b] = x[b - 1]; x[b - 1] = t }
					med = m % 2 ? x[(m + 1) / 2] : (x[m / 2] + x[m / 2 + 1]) / 2
					line = line sprintf(" %s=%g (%g-%g)", ks[j], med, x[1], x[m])
				}
				print line
			}
		}
	' "$results"
} | tee -a "$results"
echo "results in $out" >&2
