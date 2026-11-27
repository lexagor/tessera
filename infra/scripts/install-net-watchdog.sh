#!/bin/sh
# Install the DHCP keep-configuration drop-in and the public-network watchdog.
#
# The VPS receives its public address over DHCP with a short lease. Without the
# drop-in, a failed renewal drops the address and default route and the host
# stays offline until it is rebooted (this happened on 2026-11-25). Run this as
# root after provisioning the host and after any network/OS rebuild.
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root" >&2
  exit 1
fi

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
HOST_DIR="$ROOT_DIR/infra/host"
# netplan generates the networkd file from the "all-en" interface definition in
# /etc/netplan/50-cloud-init.yaml; the drop-in must match that file name.
NETWORK_FILE="${TESSERA_NETWORK_FILE:-10-netplan-all-en.network}"
DROPIN_DIR="/etc/systemd/network/${NETWORK_FILE}.d"

install -d -m 0755 "$DROPIN_DIR"
install -m 0644 "$HOST_DIR/keep-configuration.conf" "$DROPIN_DIR/keep-configuration.conf"
install -m 0755 "$HOST_DIR/tessera-net-watchdog.sh" /usr/local/sbin/tessera-net-watchdog.sh
install -m 0644 "$HOST_DIR/tessera-net-watchdog.service" /etc/systemd/system/tessera-net-watchdog.service
install -m 0644 "$HOST_DIR/tessera-net-watchdog.timer" /etc/systemd/system/tessera-net-watchdog.timer

touch /var/log/tessera-net-watchdog.log
chmod 0640 /var/log/tessera-net-watchdog.log

systemctl daemon-reload
systemctl enable --now tessera-net-watchdog.timer

# Re-read networkd configuration so KeepConfiguration takes effect now. On
# systemd 255 this also reconfigures the link; DHCP re-acquires within seconds.
networkctl reload

echo "installed Tessera network watchdog"
systemctl is-active tessera-net-watchdog.timer
