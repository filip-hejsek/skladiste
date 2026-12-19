#!/bin/bash
# Times importing every package of the test snapshot (scripts/test-mirror.sh
# fetch) into an empty store, with hyperfine.
#
# Usage: import-bench.sh [--runs N] [--jobs J] [--sync] [--daemon] DIR SKL...
#
# DIR must be on btrfs; each run uses DIR/store, made anew (and synced to
# disk, so that one run's writeback doesn't fall on the next) before it.
# --daemon imports through a daemon serving DIR/store (on DIR/socket, with
# the state in DIR/state), started anew before each run, instead of into a
# local store.
# Each SKL is a skl binary to compare, e.g. target/release/skl and a copy
# of an earlier build. --jobs is passed as -j (default: skl's). --sync
# also times a sync of the filesystem after each import, which shows the
# writeback that an import leaves to the kernel.
set -euo pipefail

scripts=$(dirname "$(realpath "$0")")
top_dir=$(dirname "$scripts")

usage() {
	sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0" >&2
	exit 1
}

runs=10
jobs=()
sync=false
daemon=false
while (($#)); do
	case $1 in
	--runs)
		(($# >= 2)) || usage
		runs=$2
		shift 2
		;;
	--jobs)
		(($# >= 2)) || usage
		jobs=(-j "$2")
		shift 2
		;;
	--sync)
		sync=true
		shift
		;;
	--daemon)
		daemon=true
		shift
		;;
	-*) usage ;;
	*) break ;;
	esac
done
(($# >= 2)) || usage
dir=$(realpath "$1")
shift
if [[ $(stat -f -c %T "$dir") != btrfs ]]; then
	echo "$dir is not on btrfs" >&2
	exit 1
fi

cache=$(cd "$top_dir" && git rev-parse --path-format=absolute --git-common-dir)
cache=$(dirname "$cache")/tmp/test-cache/arch
snap=$(find "$cache" -mindepth 1 -maxdepth 1 -name '20*' | sort | tail -n 1)
if [[ -z $snap ]]; then
	echo "no test snapshot in $cache: run scripts/test-mirror.sh fetch" >&2
	exit 1
fi
packages=("$snap"/{core,extra}/os/x86_64/*.pkg.tar.zst)

commands=()
stop_daemon="if [ -e '$dir/daemon.pid' ]; then kill \$(cat '$dir/daemon.pid') 2>/dev/null;"
stop_daemon+=" while kill -0 \$(cat '$dir/daemon.pid') 2>/dev/null; do sleep 0.01; done;"
stop_daemon+=" rm '$dir/daemon.pid'; fi"
for skl in "$@"; do
	skl=$(realpath "$skl")
	if $daemon; then
		client="'$skl' --daemon '$dir/socket' --state '$dir/state'"
		prepare="$stop_daemon; rm -rf '$dir/store' '$dir/state'"
		prepare+=" && '$skl' --store '$dir/store' daemon init"
		prepare+=" && { '$skl' --store '$dir/store' daemon serve --listen '$dir/socket'"
		prepare+=" >/dev/null 2>&1 & echo \$! >'$dir/daemon.pid'; }"
		prepare+=" && while ! $client init 2>/dev/null; do sleep 0.01; done"
	else
		client="'$skl' --store '$dir/store'"
		prepare="rm -rf '$dir/store' && $client init >/dev/null"
	fi
	prepare+=" && $client arch keyring init '$snap/keyring/archlinux' >/dev/null"
	prepare+=" && sync -f '$dir'"
	command="$client arch import ${jobs[*]} ${packages[*]@Q}"
	if $sync; then
		inner="$command 2>/dev/null && sync -f '$dir'"
		command="sh -c ${inner@Q}"
	fi
	commands+=(--prepare "$prepare" --command-name "$skl" "$command")
done
echo "${#packages[@]} packages, $(du -chL "${packages[@]}" | tail -n 1 | cut -f 1)" >&2
hyperfine --runs "$runs" --style basic "${commands[@]}"
sh -c "$stop_daemon"
rm -rf "$dir/store" "$dir/state"
