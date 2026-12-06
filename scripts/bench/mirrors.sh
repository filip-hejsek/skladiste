# Spreading over mirrors, with the five calibrated mirrors
# (planning/BENCHMARKS.md, Mirrors): the direct fiber link at 6 ms, and
# each mirror adding the rest of its time per request on a kept
# connection, in reflector's order (purring, n-ix, it4i, foxmire, 23m)
# and with it4i, the slowest per file, first. Also 60 Mbit/s of WiFi
# in front of them.
fiber=(--down 730mbit --up 720mbit --rtt 6)
wifi=(--down 60mbit --up 40mbit --rtt 7)
reflector=(--mirror rtt=3.5 --mirror rtt=2 --mirror rtt=59 --mirror rtt=10 --mirror rtt=6)
it4i=(--mirror rtt=59 --mirror rtt=3.5 --mirror rtt=2 --mirror rtt=10 --mirror rtt=6)
workload small
for at_once in 5 2 1; do
	skl "small-5-$at_once" "${fiber[@]}" "${reflector[@]}" -- -n 5 --mirrors-at-once "$at_once"
	skl "small-5-$at_once-it4i" "${fiber[@]}" "${it4i[@]}" -- -n 5 --mirrors-at-once "$at_once"
done
for at_once in 8 2 1; do
	skl "small-8-$at_once" "${fiber[@]}" "${reflector[@]}" -- -n 8 --mirrors-at-once "$at_once"
done
skl wifi-small-5 "${wifi[@]}" "${reflector[@]}" -- -n 5
skl wifi-small-5-it4i "${wifi[@]}" "${it4i[@]}" -- -n 5
for w in mixed medium large60; do
	workload "$w"
	skl "$w-5" "${fiber[@]}" "${reflector[@]}" -- -n 5
	skl "$w-5-it4i" "${fiber[@]}" "${it4i[@]}" -- -n 5
done
