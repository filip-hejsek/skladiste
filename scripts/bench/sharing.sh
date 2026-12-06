# Throughput against connections, for files of equal size from one
# mirror, behind a FIFO and fq_codel (planning/BENCHMARKS.md, Link
# sharing and queueing).
workload large60
for q in fifo fq_codel; do
	for n in 1 2 3 5 8; do
		skl "fiber-$q-$n" --profile fiber --qdisc "$q" -- -n "$n"
	done
done
workload 24x4000000
for q in fifo fq_codel; do
	for n in 1 2 3 5 8; do
		skl "wifi-$q-$n" --profile wifi-5ghz --qdisc "$q" -- -n "$n"
	done
done
