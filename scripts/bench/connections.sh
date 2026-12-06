# Downloads at once against time, and pacman's ParallelDownloads, for
# many small files from one mirror on the calibrated profiles
# (planning/BENCHMARKS.md, Downloads at once).
workload small
for n in 1 2 3 5 8 12 16; do
	skl "fiber-$n" --profile fiber -- -n "$n"
done
for n in 5 8 16; do
	pacman "fiber-pacman-$n" --profile fiber -- "$n"
done
for n in 1 2 5; do
	skl "wifi-$n" --profile wifi-5ghz -- -n "$n"
done
pacman wifi-pacman-5 --profile wifi-5ghz -- 5
for n in 1 5; do
	skl "weak-$n" --profile wifi-weak -- -n "$n"
done
