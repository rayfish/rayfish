#!/bin/sh
# Runs after the .deb or .rpm is unpacked. A fresh install leaves the service
# off until `sudo ray up`; an upgrade restarts a running daemon onto the new
# binary.
#
# deb: $1 is "configure" and $2 the old version, empty on a fresh install.
# rpm: $1 is the number of installed copies, 2 or more during an upgrade.
set -e

upgrade=0
case "$1" in
configure) [ -z "$2" ] || upgrade=1 ;;
[2-9] | [1-9][0-9]*) upgrade=1 ;;
esac

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
	if [ "$upgrade" = 1 ]; then
		systemctl try-restart rayfish.service || true
	fi
elif [ "$upgrade" = 1 ] && [ -x /etc/init.d/rayfish ]; then
	if /etc/init.d/rayfish status >/dev/null 2>&1; then
		/etc/init.d/rayfish restart || true
	fi
fi

if [ "$upgrade" = 0 ]; then
	echo "Start Rayfish with: sudo ray up"
fi
