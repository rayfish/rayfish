#!/bin/sh
# Runs before the .deb or .rpm is removed. On removal, stop the daemon, take it
# out of boot, and delete the completions and any unit `ray up` wrote. An
# upgrade leaves everything running for postinstall to restart.
#
# deb: $1 is "remove" on removal. rpm: $1 is 0 on removal.
set -e

case "$1" in
remove | 0) /usr/bin/ray uninstall || true ;;
esac
