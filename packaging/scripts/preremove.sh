#!/bin/sh
# cherry-agent package preremove (.deb prerm and .rpm %preun).
# Stop and remove the service only on a real removal, not on an upgrade:
#   deb prerm gets "remove" | "upgrade" | ...; rpm %preun gets the number of
#   versions left after the operation, 0 on erase and 1 on upgrade.
# The upgrade's postinstall then re-runs install, restarting on the new binary.
# CHERRY_AGENT overrides the binary path for tests only.
bin="${CHERRY_AGENT:-/usr/bin/cherry-agent}"
case "$1" in
  remove|purge|deconfigure|0) "$bin" uninstall || true ;;
esac
exit 0
