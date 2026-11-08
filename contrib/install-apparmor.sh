#!/bin/sh
# Install the AppArmor profile that lets bubblewrap (bwrap) create user
# namespaces on Ubuntu 23.10+ (kernel.apparmor_restrict_unprivileged_userns=1).
#
# Usage:  sudo sh install-apparmor.sh
# Undo:   sudo apparmor_parser -R /etc/apparmor.d/bwrap && sudo rm /etc/apparmor.d/bwrap
set -e

SRC="$(dirname "$0")/apparmor-bwrap"
cp "$SRC" /etc/apparmor.d/bwrap
apparmor_parser -r /etc/apparmor.d/bwrap
echo "LOADED"
