#!/usr/bin/env python3
"""Sample the client's link and the mirrors' TCP sockets while a command
runs in netsim.sh (planning/BENCHMARKS.md, Where the time goes).

Usage: sample-link.py DIR COMMAND [ARG...]

Run in netsim.sh's client namespace. Writes, while COMMAND runs:
  DIR/rx  "TIME BYTES" every 2 ms: the bytes received on the client's
          link (cl1) so far, as /proc/net/dev counts them
  DIR/ss  every 20 ms a line "@ TIME" and then `ss -tinH` of each mirror
          (NETSIM_MIRROR_PIDS), each preceded by "# mN": the sockets'
          congestion windows (cwnd), ssthresh, RTT and rates
TIME is seconds since the epoch, as in nginx's access logs (--logs).
Exits with COMMAND's status.
"""

import os
import subprocess
import sys
import threading
import time


def rx_bytes():
    with open("/proc/net/dev") as f:
        for line in f:
            name, _, rest = line.partition(":")
            if name.strip() == "cl1":
                return int(rest.split()[0])
    raise SystemExit("no device cl1: not in netsim.sh's client namespace")


def sample_rx(path, stop):
    with open(path, "w") as out:
        while not stop.is_set():
            out.write(f"{time.time():.6f} {rx_bytes()}\n")
            time.sleep(0.002)


def sample_ss(path, pids, stop):
    with open(path, "w") as out:
        while not stop.is_set():
            out.write(f"@ {time.time():.6f}\n")
            for i, pid in enumerate(pids, 1):
                ss = subprocess.run(
                    ["nsenter", f"--net=/proc/{pid}/ns/net", "ss", "-tinH"],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                out.write(f"# m{i}\n{ss.stdout}")
            time.sleep(0.02)


def main():
    if len(sys.argv) < 3:
        sys.stderr.write(__doc__)
        return 2
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    pids = os.environ.get("NETSIM_MIRROR_PIDS", "").split()
    stop = threading.Event()
    threads = [
        threading.Thread(target=sample_rx, args=(f"{out}/rx", stop)),
        threading.Thread(target=sample_ss, args=(f"{out}/ss", pids, stop)),
    ]
    for t in threads:
        t.start()
    try:
        status = subprocess.run(sys.argv[2:], check=False).returncode
    finally:
        stop.set()
        for t in threads:
            t.join()
    return status


if __name__ == "__main__":
    sys.exit(main())
