# Connections that take the smallest files first (--small K of N=8),
# with large and small files from one mirror over fiber
# (planning/BENCHMARKS.md, Small files first).
rounds 5
workload mixed
for k in 0 1 2 3 4 5 6 7 8; do
	skl "small-$k" --profile fiber -- -n 8 --small "$k"
done
