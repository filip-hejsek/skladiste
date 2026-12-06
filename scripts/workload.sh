#!/bin/bash
# The sizes of a download benchmark's workload (planning/BENCHMARKS.md,
# Workloads), as `netsim.sh files` reads them.
#
# Usage: workload.sh NAME
#
# NAME is one of:
#   small    the packages under 1 MB of a week's upgrade
#            (workloads/week.sizes), every other one by size: 1138 files,
#            243 MiB, the case where round trips dominate
#   mixed    the packages under 60 MB of that week, every tenth by size:
#            311 files, 770 MiB, 84 over 1 MB
#   medium   300 files of 1-2 MB, spread evenly
#   large60  60 files of 8 MB
#   COUNTxSIZE[+COUNTxSIZE...]
#            COUNT files of SIZE bytes each, e.g. 1x200000000+300x20000
# The sizes go to stdout.
set -euo pipefail

scripts=$(dirname "$(realpath "$0")")
week=$scripts/workloads/week.sizes

usage() {
	sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0" >&2
	exit 1
}

(($# == 1)) || usage
case $1 in
small) awk '!/^#/ && $1 < 1000000 && ++n % 2 == 1' "$week" ;;
mixed) awk '!/^#/ && $1 < 60000000 && ++n % 10 == 0' "$week" ;;
medium) awk 'BEGIN { for (i = 0; i < 300; i++) print 1000000 + int(i * 1000000 / 300) }' ;;
large60) awk 'BEGIN { for (i = 0; i < 60; i++) print 8000000 }' ;;
*x*)
	IFS=+ read -ra parts <<<"$1"
	for part in "${parts[@]}"; do
		count=${part%%x*} size=${part#*x}
		if [[ ! $count =~ ^[0-9]+$ || ! $size =~ ^[0-9]+$ ]]; then
			echo "not COUNTxSIZE: $part" >&2
			exit 1
		fi
		awk -v c="$count" -v s="$size" 'BEGIN { for (i = 0; i < c; i++) print s }'
	done
	;;
*) usage ;;
esac
