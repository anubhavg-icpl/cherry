#!/bin/sh
# cherry-agent package postinstall (.deb postinst and .rpm %post).
# Runs the agent's own installer: unit, host CA trust, service start. It
# needs the Cherry host reachable; if it is not, the package stays installed
# and says how to finish. Never fails the transaction: a package manager
# left half-configured is worse than an agent installed but not started.
# CHERRY_AGENT overrides the binary path for tests only.
bin="${CHERRY_AGENT:-/usr/bin/cherry-agent}"
host="${CHERRY_HOST:-auto}"
if "$bin" install -host "$host"; then
  echo "cherry-agent: installed and started (journalctl -u cherry-agent)"
else
  echo "cherry-agent: not started. With the Cherry host running, finish with:" >&2
  echo "  sudo cherry-agent install -host <Cherry host IP>" >&2
fi
exit 0
