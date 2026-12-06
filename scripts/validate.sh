#!/bin/bash
# Downloads from real mirrors, to check what the simulation predicts
# (planning/BENCHMARKS.md, Real mirrors): skl's download stage
# (examples/download.rs) in several configurations, and pacman, on the
# same files, in rounds that interleave the configurations.
#
# Usage: validate.sh [OPTION...] LABEL LIST [SERVER...]
#
# LABEL names the place (it goes into the results' file name), LIST is
# from real-list.sh, and SERVERs are mirrors as in pacman's mirrorlist
# (https://host/$repo/os/$arch), in order of preference. Options:
#   --mirrorlist F  also the first --top servers of a pacman mirrorlist
#   --top N         (default 5)
#   --first HOST    also run the defaults with HOST's server moved to the
#                   front (e.g. a mirror that is slow per file)
#   --rounds N      (default 3)
#   --no-pacman     skip pacman
#
# Configurations, each once per round:
#   one        skl, one connection to the first server (as skl was before
#              --parallel-downloads)
#   first5     skl, 5 connections to the first server (--mirrors-at-once
#              1; what pacman does)
#   default    skl's defaults: 5 at once, spread over the servers, moving
#              to faster ones, 4 of them small first
#   default-first  the same with --first's server first
#   pacman     pacman -Sw with ParallelDownloads = 5, as root of a user
#              namespace with a database and cache of its own, without
#              download user and sandbox; -dd, so only the listed
#              packages. Its time includes checking their SHA-256.
#
# Each run downloads the whole list (with the default list about 50 MB).
# Results go to tmp/validate/LABEL-DATE.txt, with the servers and the
# --first host, each run's time and what each mirror served, followed by
# the median and range of each configuration, which is also printed.
set -euo pipefail

scripts=$(dirname "$(realpath "$0")")
top_dir=$(dirname "$scripts")
example=$top_dir/target/release/examples/download

usage() {
	sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0" >&2
	exit 1
}

rounds=3 pacman=1 first='' mirrorlist='' top=5
args=()
while (($#)); do
	case $1 in
	--mirrorlist | --top | --first | --rounds)
		(($# >= 2)) || usage
		case $1 in
		--mirrorlist) mirrorlist=$2 ;;
		--top) top=$2 ;;
		--first) first=$2 ;;
		--rounds) rounds=$2 ;;
		esac
		shift 2
		;;
	--no-pacman)
		pacman=0
		shift
		;;
	-*) usage ;;
	*)
		args+=("$1")
		shift
		;;
	esac
done
((${#args[@]} >= 2)) || usage
label=${args[0]}
list=$(realpath "${args[1]}")
if [[ ! -s $list ]]; then
	echo "the list $list is empty" >&2
	exit 1
fi
servers=("${args[@]:2}")
if [[ ! $label =~ ^[A-Za-z0-9._-]+$ ]]; then
	echo "LABEL may have only letters, digits and ._-: $label" >&2
	exit 1
fi
if [[ -n $mirrorlist ]]; then
	mapfile -t listed < <(sed -n 's/^[[:space:]]*Server[[:space:]]*=[[:space:]]*//p' "$mirrorlist" | head -n "$top")
	servers+=("${listed[@]}")
fi
((${#servers[@]})) || usage
if [[ ! -x $example ]]; then
	echo "build the example first: cargo build --release --example download" >&2
	exit 1
fi

# A server's root, under which the list's paths are.
root() {
	local s=${1%/}
	s=${s%/\$repo/os/\$arch}
	echo "$s"
}

bases=()
for s in "${servers[@]}"; do
	bases+=("$(root "$s")")
done
first_bases=()
if [[ -n $first ]]; then
	for b in "${bases[@]}"; do
		[[ $b == *"://$first/"* || $b == *"://$first" ]] && first_bases=("$b")
	done
	if ((! ${#first_bases[@]})); then
		echo "no server on $first" >&2
		exit 1
	fi
	for b in "${bases[@]}"; do
		[[ $b == "${first_bases[0]}" ]] || first_bases+=("$b")
	done
fi

mkdir -p "$top_dir/tmp/validate"
results=$top_dir/tmp/validate/$label-$(date +%Y%m%d-%H%M%S).txt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
{
	echo "# label $label"
	echo "# date $(date -Iseconds)"
	echo "# list $(wc -l <"$list") files, $(awk '{ s += $1 } END { printf "%.1f MiB", s / 1048576 }' "$list")"
	printf '# server %s\n' "${bases[@]}"
	[[ -z $first ]] || echo "# first $first"
} >"$results"

# pacman's configuration and synced databases, shared by its runs.
if ((pacman)); then
	mkdir "$work/db"
	{
		cat <<-EOF
			[options]
			Architecture = auto
			ParallelDownloads = 5
			SigLevel = Never
			DisableSandboxFilesystem
			DisableSandboxSyscalls
		EOF
		for repo in core extra; do
			echo "[$repo]"
			printf 'Server = %s\n' "${servers[@]}"
		done
	} >"$work/pacman.conf"
	pacman_cmd=(pacman --config "$work/pacman.conf" --dbpath "$work/db"
		--logfile /dev/null --noconfirm --noprogressbar)
	unshare -r "${pacman_cmd[@]}" -Sy >/dev/null
	mapfile -t names < <(awk '{ n = $2; sub(/.*\//, "", n); sub(/-[^-]*-[^-]*-[^-]*$/, "", n); print n }' "$list")
fi

# skl NAME N AT_ONCE BASE...: AT_ONCE empty for the default.
skl() {
	local name=$1 n=$2 at_once=$3
	shift 3
	local opts=(-n "$n")
	[[ -z $at_once ]] || opts+=(--mirrors-at-once "$at_once")
	local out
	if out=$("$example" "${opts[@]}" "$list" "$@" 2>&1); then
		echo "$name $(sed -n 's/^[0-9]* files, [0-9.]* MiB in \([0-9.]*\) s.*/time=\1/p' <<<"$out")" >>"$results"
		sed -n 's/^  \(.*\): \([0-9]*\) files, \([0-9.]*\) MiB.*/#   \1 \2 files \3 MiB/p' <<<"$out" >>"$results"
	else
		echo "$name failed" >>"$results"
		tail -5 <<<"$out" | sed 's/^/#   /' >>"$results"
	fi
}

run_pacman() {
	rm -rf "$work/cache"
	mkdir "$work/cache"
	local start end
	start=$(date +%s.%N)
	if unshare -r "${pacman_cmd[@]}" --cachedir "$work/cache" -Swdd "${names[@]}" >"$work/out" 2>&1; then
		end=$(date +%s.%N)
		awk -v s="$start" -v e="$end" 'BEGIN { printf "pacman time=%.2f\n", e - s }' >>"$results"
		echo "#   $(find "$work/cache" -name '*.pkg.tar.*' ! -name '*.sig' | wc -l) files" >>"$results"
	else
		echo "pacman failed" >>"$results"
		tail -5 "$work/out" | sed 's/^/#   /' >>"$results"
	fi
}

for ((round = 1; round <= rounds; round++)); do
	echo "round $round of $rounds" >&2
	echo "# round $round" >>"$results"
	skl one 1 '' "${bases[0]}"
	skl first5 5 1 "${bases[@]}"
	skl default 5 '' "${bases[@]}"
	if ((${#first_bases[@]})); then
		skl default-first 5 '' "${first_bases[@]}"
	fi
	((! pacman)) || run_pacman
done

{
	echo "# summary: median (min-max) of each configuration, seconds"
	awk '!/^#/ && $2 ~ /^time=/ { sub(/time=/, "", $2); print $1, $2 }' "$results" | sort -k1,1 -k2,2g |
		awk '
			function flush() {
				if (n) printf "# %-14s %7.2f (%.2f-%.2f) n=%d\n", key, n % 2 ? v[(n + 1) / 2] : (v[n / 2] + v[n / 2 + 1]) / 2, v[1], v[n], n
				n = 0
			}
			$1 != key { flush(); key = $1 }
			{ v[++n] = $2 }
			END { flush() }
		'
} | tee -a "$results"
echo "results in $results" >&2
