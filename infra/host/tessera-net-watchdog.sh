#!/bin/sh
# Tessera public-network watchdog.
#
# The IONOS VPS gets its public address from DHCP with a short lease. On
# 2026-11-25 a failed renewal made systemd-networkd drop the address and default
# route; the host stayed unreachable for two and a half days even though it kept
# running. KeepConfiguration=dhcp prevents the drop, and this watchdog recovers
# the link if it is lost anyway.
#
# Escalation: reconfigure DHCP -> restart systemd-networkd -> reboot.
set -eu

IFACE="${TESSERA_NET_IFACE:-ens6}"
IP="${TESSERA_PUBLIC_IP:-198.71.63.45}"
GW="${TESSERA_NET_GATEWAY:-198.71.63.1}"
STATE=/run/tessera-net-watchdog.count
LOG=/var/log/tessera-net-watchdog.log
MAX_RESTARTS=3
MAX_ATTEMPTS=15

have_ip() { ip -4 -o addr show dev "$IFACE" 2>/dev/null | grep -q " $IP/"; }
have_route() { ip -4 route show default 2>/dev/null | grep -q "via $GW"; }
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >> "$LOG"; }

if have_ip && have_route; then
  [ -f "$STATE" ] && rm -f "$STATE"
  exit 0
fi

log "unhealthy ip=$(have_ip && echo up || echo down) route=$(have_route && echo up || echo down); reconfiguring $IFACE"
networkctl reconfigure "$IFACE" >/dev/null 2>&1 || true
sleep 5
if have_ip && have_route; then
  log "recovered after reconfigure"
  rm -f "$STATE"
  exit 0
fi

n=$(cat "$STATE" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$STATE"
log "still unhealthy (attempt $n/$MAX_ATTEMPTS)"

if [ "$n" -ge "$MAX_RESTARTS" ] && [ "$n" -lt "$MAX_ATTEMPTS" ]; then
  log "restarting systemd-networkd"
  systemctl restart systemd-networkd || true
  sleep 8
  if have_ip && have_route; then
    log "recovered after networkd restart"
    rm -f "$STATE"
    exit 0
  fi
fi

if [ "$n" -ge "$MAX_ATTEMPTS" ]; then
  log "no connectivity after $n attempts; rebooting"
  rm -f "$STATE"
  systemctl reboot
fi
exit 0
