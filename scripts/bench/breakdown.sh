# Where the time goes with K of N=8 connections taking the smallest files
# first: the client's received bytes and the mirror's sockets, sampled
# (planning/BENCHMARKS.md, Small files first).
workload mixed
sampled
for k in 0 3 5 7 8; do
	skl "small-$k" --profile fiber -- -n 8 --small "$k"
done
