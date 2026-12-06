# The wait for a response of small files over one connection, alone and
# while other connections download large files, behind a FIFO and
# fq_codel (planning/BENCHMARKS.md, Link sharing and queueing).
# The summary adds the 10th percentile, median and 90th percentile of the
# waits (ms) of the 20 KB files that ended from 0.5 s until the last
# large file did: wp10, wmed, wp90.
summary() {
	awk '
		{ at[NR] = $1; size[NR] = $2; wait[NR] = $5; if ($2 > 20000 && $1 > last) last = $1 }
		END {
			if (!last) last = 1e9
			for (i = 1; i <= NR; i++)
				if (size[i] == 20000 && at[i] >= 0.5 && at[i] <= last && wait[i] != "-") w[++n] = wait[i] + 0
			for (a = 2; a <= n; a++)
				for (b = a; b > 1 && w[b - 1] > w[b]; b--) { t = w[b]; w[b] = w[b - 1]; w[b - 1] = t }
			if (n) printf "wp10=%.1f wmed=%.1f wp90=%.1f", w[int((n - 1) * 0.1) + 1], w[int((n - 1) * 0.5) + 1], w[int((n - 1) * 0.9) + 1]
		}
	' "$1"
}
for q in fifo fq_codel; do
	workload 300x20000
	skl "fiber-$q-alone" --profile fiber --qdisc "$q" -- -n 1
	skl "wifi-$q-alone" --profile wifi-5ghz --qdisc "$q" -- -n 1
	workload 1x200000000+300x20000
	skl "fiber-$q-1" --profile fiber --qdisc "$q" -- -n 2 --small 1
	workload 4x50000000+300x20000
	skl "fiber-$q-4" --profile fiber --qdisc "$q" -- -n 5 --small 1
	workload 1x40000000+300x20000
	skl "wifi-$q-1" --profile wifi-5ghz --qdisc "$q" -- -n 2 --small 1
	workload 4x10000000+300x20000
	skl "wifi-$q-4" --profile wifi-5ghz --qdisc "$q" -- -n 5 --small 1
done
