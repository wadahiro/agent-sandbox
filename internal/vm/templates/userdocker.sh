#!/bin/bash
# asb: set up rootless Docker for the VM user.
set -eux -o pipefail
systemctl --user start dbus
dockerd-rootless-setuptool.sh install
docker context use rootless
