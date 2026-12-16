#!/bin/sh
# Runs after the .deb or .rpm is removed or upgraded. /etc/rayfish holds the
# node's identity and is kept, even on purge.
set -e

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
