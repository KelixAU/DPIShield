#!/bin/bash
# Emergency brake: stop everything dpishield started and show where traffic
# routes afterwards. Safe to run any time; touches only our own processes.
set -u
SUPPORT="/Library/Application Support/DPIShield"

# Texts come in pairs, t 'Türkçe' 'English', in the language dpishield uses
# (AUTODPI_LANG, the settings, the system's); without the installed binary
# AUTODPI_LANG or the locale decides.
LNG=$("$SUPPORT/dpishield" lang 2>/dev/null)
if [ -z "$LNG" ]; then
  case "${AUTODPI_LANG:-${LC_ALL:-${LANG:-}}}" in tr*|TR*) LNG=tr ;; *) LNG=en ;; esac
fi
t() { if [ "$LNG" = tr ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi; }

# The daemon's process ids: the installed copy or a trial, not the shell that
# started one.
daemons() {
  for p in $(pgrep -x dpishield); do
    case "$(ps -o command= -p "$p" 2>/dev/null)" in *"dpishield daemon"*) echo "$p" ;; esac
  done
}
sudo launchctl bootout system/com.kelixau.dpishield.daemon 2>/dev/null
pids=$(daemons)
[ -z "$pids" ] || sudo kill $pids 2>/dev/null
# It gives the network back itself on the way out. Ten seconds for that, then
# it is ended: what follows must not run beside it.
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [ -n "$(daemons)" ] || break
  sleep 0.5
done
pids=$(daemons)
[ -z "$pids" ] || { sudo kill -9 $pids 2>/dev/null; sleep 1; }
sudo pkill -f "dpishield guard" 2>/dev/null
sudo pkill -9 -f "$SUPPORT/bin/" 2>/dev/null

# A daemon that died holding the system resolver left the original here (as
# internal/sysdns writes and reads it).
SAVED="$SUPPORT/dns-saved.json"
CAPTURE=1.1.1.1
svc= servers= rec= failed=
# read_record FILE: read once, whole.
read_record() {
  rec=$(sudo cat "$1" 2>/dev/null)
  svc=$(printf '%s' "$rec" | plutil -extract service raw -o - - 2>/dev/null) || svc=
  [ -n "$svc" ] || return 1
  # none (DHCP) is an error to plutil, and some versions print it here
  servers=$(printf '%s' "$rec" | plutil -extract servers json -o - - 2>/dev/null) || servers=
  servers=$(printf '%s' "$servers" | tr ',' ' ' | tr -d '[]"')
}
ours() { [ "$(networksetup -getdnsservers "$1" 2>/dev/null)" = "$CAPTURE" ]; }
put_back() {
  if sudo networksetup -setdnsservers "$1" ${servers:-Empty}; then
    t "DNS geri yüklendi: $1 -> ${servers:-DHCP}" "DNS restored: $1 -> ${servers:-DHCP}"
  else
    failed=$1
  fi
}
# restore puts $servers back on $svc or, where no service has that name (it was
# renamed, or the record cannot be read), on every one that reads our address.
# Only over our address: anything else is the user's own by now. 0: put back,
# 1: could not, 2: nothing of ours is left.
restore() {
  local all s found=2
  all=$(networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | sed 's/^\*//')
  [ -n "$all" ] || return 1
  if [ -n "$svc" ] && printf '%s\n' "$all" | grep -Fxq -- "$svc"; then all=$svc; fi
  while IFS= read -r s; do
    ours "$s" || continue
    found=0
    put_back "$s" </dev/null
  done <<EOF
$all
EOF
  [ -z "$failed" ] || return 1
  return $found
}
rc=0
if sudo test -f "$SAVED" || sudo test -f "$SAVED.bak"; then
  # There are two copies, in case a power cut left one of them broken.
  read_record "$SAVED" || read_record "$SAVED.bak" || servers=
  restore
  case $? in
    0) sudo rm -f "$SAVED" "$SAVED.bak" ;;
    1) rc=1 ;;
    2) # Set aside for the network location it may belong to (sysdns leave).
      if [ -n "$svc" ]; then
        printf '%s' "$rec" | sed "s/\"at\":\"[^\"]*\"/\"at\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"/" | sudo tee "$SAVED.left" >/dev/null
        sudo chmod 600 "$SAVED.left"
      fi
      sudo rm -f "$SAVED" "$SAVED.bak"
      t "DNS ayarı DPIShield'in değil; dokunulmadı" "The DNS setting is not DPIShield's; it was left as it is" ;;
  esac
  sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
elif [ -n "$(sudo find "$SAVED.left" -mtime -14 2>/dev/null)" ] && read_record "$SAVED.left"; then
  # Taken on another network location, and back on it now.
  restore
  case $? in
    0) sudo rm -f "$SAVED.left"; sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder ;;
    1) rc=1 ;;
  esac
fi
# DPIShield keeps Cloudflare WARP's service stopped while no site needs it
# (internal/warp). Given back, or the WARP app would find no service.
WARP=com.cloudflare.1dot1dot1dot1.macos.warp.daemon
if [ -f "/Library/LaunchDaemons/$WARP.plist" ] && sudo grep -q '"warp_proxy_port"' "$SUPPORT/config.json" 2>/dev/null; then
  sudo launchctl enable "system/$WARP" 2>/dev/null
  sudo launchctl bootstrap system "/Library/LaunchDaemons/$WARP.plist" 2>/dev/null
fi
# What the brake stops: the daemon, its guard, the helpers. The menu bar app
# and a settings page may stay; they do not touch the network.
t "kalan süreçler (boş olmalı):" "remaining processes (should be empty):"
pgrep -fl "dpishield (daemon|guard)|$SUPPORT/bin/" || true
t "1.1.1.1 şu arayüzden çıkıyor:" "1.1.1.1 leaves through:"
route -n get 1.1.1.1 2>/dev/null | grep interface || t "  (bağlantı yok)" "  (no connection)"
# Said last: it is what the app shows when the brake did not finish.
[ "$rc" = 0 ] || t "DNS ayarı geri yüklenemedi: Sistem Ayarları → Ağ → ${failed:-${svc:-Wi-Fi}} → Ayrıntılar → DNS" "The DNS setting could not be put back: System Settings → Network → ${failed:-${svc:-Wi-Fi}} → Details → DNS" >&2
exit "$rc"
