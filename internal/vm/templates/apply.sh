#!/bin/bash
# asb: apply the egress rules now (on later boots the asb-egress unit already did; this is idempotent).
set -eu
/usr/local/sbin/asb-egress
