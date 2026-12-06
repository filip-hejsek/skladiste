#!/bin/bash
# A list of current packages on real mirrors, for validating downloads
# (planning/BENCHMARKS.md, Real mirrors): a fixed random sample of the
# small packages of core and extra, as `SIZE PATH` lines (largest first)
# with paths under a mirror's root (core/os/x86_64/FILE), which
# examples/download.rs and validate.sh read.
#
# Usage: real-list.sh [OPTION...] SERVER
#
# SERVER is a mirror as in pacman's mirrorlist
# (https://host/$repo/os/$arch); its core.db and extra.db (about 9 MB)
# are downloaded. Options:
#   --max-size B  only packages of at most B bytes (default 300000)
#   --count N     how many (default 500)
#   --seed S      of the random sample (default 1)
#   --names FILE  only packages named in FILE, one per line (e.g.
#                 `pacman -Qq` of a real system)
#
# The list goes to stdout; its size goes to stderr.
set -euo pipefail

usage() {
	sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0" >&2
	exit 1
}

max_size=300000 count=500 seed=1 names=''
while (($# > 1)); do
	case $1 in
	--max-size) max_size=$2 ;;
	--count) count=$2 ;;
	--seed) seed=$2 ;;
	--names) names=$(realpath "$2") ;;
	*) usage ;;
	esac
	shift 2
done
(($# == 1)) || usage
[[ $1 != -* ]] || usage
server=$1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for repo in core extra; do
	url=${server//\$repo/$repo}
	url=${url//\$arch/x86_64}
	curl -fsS --connect-timeout 20 --max-time 300 -o "$work/$repo.db" "${url%/}/$repo.db"
	mkdir "$work/$repo"
	tar -xf "$work/$repo.db" -C "$work/$repo"
	# "REPO NAME SIZE FILE" for each package.
	awk -v repo="$repo" '
		function flush() { if (file != "") print repo, name, size, file; file = "" }
		FNR == 1 { flush() }
		/^%.*%$/ { section = $0; next }
		$0 == "" { section = ""; next }
		section == "%FILENAME%" { file = $0 }
		section == "%NAME%" { name = $0 }
		section == "%CSIZE%" { size = $0 }
		END { flush() }
	' "$work/$repo"/*/desc >>"$work/all"
done

# The same input (in the order of the databases' entries) and seed give
# the same sample.
awk -v max="$max_size" -v seed="$seed" -v names="$names" '
	BEGIN {
		srand(seed)
		if (names != "") while ((getline line < names) > 0) wanted[line] = 1
	}
	{ r = rand() }
	$3 <= max && (names == "" || $2 in wanted) { print r, $3, $1 "/os/x86_64/" $4 }
' "$work/all" | sort -n | awk -v n="$count" 'NR <= n' | cut -d' ' -f2- | sort -rn >"$work/list"
n=$(wc -l <"$work/list")
if ((n == 0)); then
	echo "no packages match" >&2
	exit 1
fi
awk -v n="$n" '{ s += $1 } END { printf "%d packages, %.1f MiB\n", n, s / 1048576 }' "$work/list" >&2
cat "$work/list"
