#!/usr/bin/env python3
"""Where a download's time goes (planning/BENCHMARKS.md, Where the time
goes), from what sample-link.py and netsim.sh --logs recorded.

Usage: breakdown.py DIR

DIR has rx from sample-link.py and logs/mN.log from netsim.sh --logs.
Prints one line of KEY=VALUE:
  elapsed  from the first request's start to the last response's end, s
  peak     the most received in any 200 ms, Mbit/s
  first    time lost in the first second, s
  middle   time lost from then until the end begins, s
  end      time lost in the end, s, which begins when the first
           connection is done (its last response ended)
  endlen   the end's length, s
  lastmin, lastmax  the sizes of the connections' last files, MB
Time lost in a span is its length less the time its received bytes
take at the peak rate.
"""

import bisect
import glob
import sys


def main():
    if len(sys.argv) != 2:
        sys.stderr.write(__doc__)
        return 2
    d = sys.argv[1]
    times, counts = [], []
    with open(f"{d}/rx") as f:
        for line in f:
            t, b = line.split()
            times.append(float(t))
            counts.append(int(b))

    # Per connection: (end of its last response, its size).
    starts, ends, last = [], [], {}
    for log in sorted(glob.glob(f"{d}/logs/m*.log")):
        with open(log) as f:
            for line in f:
                msec, conn, _, status, size, req_time = line.split()[:6]
                end = float(msec)
                if status != "200":
                    continue
                starts.append(end - float(req_time))
                ends.append(end)
                key = (log, conn)
                if key not in last or last[key][0] < end:
                    last[key] = (end, int(size))
    if not ends:
        raise SystemExit(f"no requests in {d}/logs")
    start, stop = min(starts), max(ends)
    end_start = min(e for e, _ in last.values())

    def received(t):
        i = bisect.bisect_right(times, t) - 1
        return counts[max(i, 0)]

    peak = 0.0
    j = 0
    for i in range(len(times)):
        while times[i] - times[j] > 0.2:
            j += 1
        if times[i] - times[j] >= 0.19:
            peak = max(peak, (counts[i] - counts[j]) * 8 / (times[i] - times[j]))

    def lost(a, b):
        if b <= a:
            return 0.0
        return (b - a) - (received(b) - received(a)) * 8 / peak

    sizes = [s for _, s in last.values()]
    first_end = min(start + 1, end_start)
    print(
        f"elapsed={stop - start:.2f} peak={peak / 1e6:.0f}"
        f" first={lost(start, first_end):.2f}"
        f" middle={lost(first_end, end_start):.2f}"
        f" end={lost(end_start, stop):.2f} endlen={stop - end_start:.2f}"
        f" lastmin={min(sizes) / 1e6:.2f} lastmax={max(sizes) / 1e6:.2f}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
