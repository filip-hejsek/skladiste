#!/bin/bash
# Give a format a new development version: a random string in
# src/WHAT/dev-version, which skl compiles in. Run it once on a branch
# whose changes to the format make what has the version before unreadable:
# - store: the store's layout and files (stores of other development
#   versions are never migrated);
# - state: the client's state directory;
# - protocol: the daemon's wire protocol (a client of one development
#   version speaks it only to a daemon of the same one).
#
# Usage: new-dev-version.sh store|state|protocol
set -euo pipefail

case ${1-} in
store | state) file=$(dirname "$0")/../src/$1/dev-version ;;
protocol) file=$(dirname "$0")/../src/daemon/dev-version ;;
*)
	echo "usage: $0 store|state|protocol" >&2
	exit 2
	;;
esac
version=dev-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
echo "$version" >"$file"
echo "$version"
