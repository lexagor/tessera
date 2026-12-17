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
IP="${TESSERA_PUBLIC_IP:-}"
GW="${TESSERA_NET_GATEWAY:-}"
# Persistent state so a reboot loop cannot reset the attempt counter and repeat forever.
STATE=/var/lib/tessera-net-watchdog.count
REBOOTED=/var/lib/tessera-net-watchdog.rebooted
LOG=/var/log/tessera-net-watchdog.log
MAX_RESTARTS=3
MAX_ATTEMPTS=15
mkdir -p "$(dirname "$STATE")"

# When an explicit IP/gateway is configured, require that exact assignment. Otherwise
# accept any global IPv4 address and default route on the interface (DHCP may reassign it).
have_ip() {
  if [ -n "$IP" ]; then
    ip -4 -o addr show dev "$IFACE" 2>/dev/null | grep -q " $IP/"
  else
    ip -4 -o addr show dev "$IFACE" 2>/dev/null | grep -q "inet .* scope global"
  fi
}
have_route() {
  if [ -n "$GW" ]; then
    ip -4 route show default 2>/dev/null | grep -q "via $GW"
  else
    ip -4 route show default 2>/dev/null | grep -q "^default "
  fi
}
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >> "$LOG"; }

if have_ip && have_route; then
  rm -f "$STATE" "$REBOOTED"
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
    rm -f "$STATE" "$REBOOTED"
    exit 0
  fi
fi

if [ "$n" -ge "$MAX_ATTEMPTS" ]; then
  if [ -f "$REBOOTED" ]; then
    log "still unhealthy after a reboot; refusing to loop; manual intervention required"
    exit 1
  fi
  log "no connectivity after $n attempts; rebooting once"
  touch "$REBOOTED"
  systemctl reboot
fi
exit 0
