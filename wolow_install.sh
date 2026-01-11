#!/usr/bin/env bash
set -euo pipefail

# WoLoW Linux Installer
#
# Purpose:
# - WoLoW iOS app broadcasts UDP JSON commands on your LAN (shutdown/reboot/lock).
# - Linux does nothing with those by default.
# - This installer sets up:
#     1) A listener service that executes:
#          Command 0 = shutdown
#          Command 1 = reboot
#          Command 3 = lock
#     2) Wake-on-LAN persistence for Linux shutdown:
#          - enables WoL at boot
#          - enables WoL again during shutdown (so Linux doesn't turn it off)
#
# It also installs missing dependencies on Linux via apt.

CONFIG_FILE="/etc/wolow-listener.conf"

if [[ "${EUID}" -ne 0 ]]; then
  exec sudo -E bash "$0" "$@"
fi

say(){ printf '%s\n' "$*"; }
say_err(){ printf '%s\n' "$*" >&2; }
hr(){ printf '%s\n' "------------------------------------------------------------"; }
big(){ hr; say "### $*"; hr; }
have(){ command -v "$1" >/dev/null 2>&1; }

# ----------------------------
# Dependencies (Linux/apt)
# ----------------------------
install_deps() {
  if ! have apt-get; then
    big "Problem"
    say "This installer auto-installs dependencies using apt-get."
    say "apt-get was not found."
    exit 1
  fi

  local pkgs=()

  # installer + runtime
  have ip || pkgs+=(iproute2)
  have python3 || pkgs+=(python3)
  have ping || pkgs+=(iputils-ping)
  have systemctl || pkgs+=(systemd)
  have ethtool || pkgs+=(ethtool)

  # optional helpers (used when present)
  have arping || pkgs+=(iputils-arping)
  have ufw || pkgs+=(ufw)

  if ((${#pkgs[@]} > 0)); then
    big "Installing dependencies"
    say "Installing: ${pkgs[*]}"
    apt-get update -y >/dev/null
    apt-get install -y "${pkgs[@]}" >/dev/null
  fi

  # Hard requirements after install
  for c in ip python3 systemctl ethtool; do
    if ! have "$c"; then
      big "Problem"
      say "Missing required command after install: $c"
      exit 1
    fi
  done
}

install_deps

ETHTOOL_BIN="$(command -v ethtool)"
PYTHON_BIN="$(command -v python3)"

# ----------------------------
# Config helpers
# ----------------------------
load_config() {
  if [[ -f "$CONFIG_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CONFIG_FILE" || true
  fi
}

save_config() {
  umask 077
  cat > "$CONFIG_FILE" <<EOF
IFACE="${IFACE}"
PORT="${PORT}"
IPHONE_IP="${IPHONE_IP}"
TARGET_MAC="${TARGET_MAC}"
PHONE_SRC_MAC="${PHONE_SRC_MAC}"
DHCP_START="${DHCP_START}"
DHCP_END="${DHCP_END}"
ENABLE_UFW="${ENABLE_UFW}"
EOF
  chmod 600 "$CONFIG_FILE"
}

prompt() {
  local var="$1"
  local text="$2"
  local def="${3:-}"
  local ans=""
  if [[ -n "$def" ]]; then
    read -r -p "$text [$def]: " ans || true
    ans="${ans:-$def}"
  else
    read -r -p "$text: " ans || true
  fi
  printf -v "$var" '%s' "$ans"
}

yesno() {
  local var="$1"
  local text="$2"
  local def="${3:-y}"
  local ans=""
  local hint="[y/N]"
  [[ "$def" == "y" ]] && hint="[Y/n]"
  read -r -p "$text $hint: " ans || true
  ans="${ans:-$def}"
  ans="$(printf '%s' "$ans" | tr '[:upper:]' '[:lower:]')"
  if [[ "$ans" == "y" || "$ans" == "yes" ]]; then
    printf -v "$var" 'y'
  else
    printf -v "$var" 'n'
  fi
}

# ----------------------------
# Network helpers
# ----------------------------
iface_info_table() {
  say "Network interfaces on this PC:"
  say ""
  printf "%-3s %-16s %-6s %-18s %-20s\n" "No" "Name" "State" "IPv4" "MAC"
  say "--------------------------------------------------------------------------"

  local i=0
  while read -r name state mac ipv4; do
    i=$((i+1))
    printf "%-3s %-16s %-6s %-18s %-20s\n" "$i" "$name" "$state" "$ipv4" "$mac"
  done < <(
    for dev in $(ip -o link show | awk -F': ' '{print $2}' | cut -d'@' -f1); do
      [[ "$dev" == "lo" ]] && continue
      state="$(ip -br link show dev "$dev" | awk '{print $2}' 2>/dev/null || echo "?")"
      mac="$(ip link show dev "$dev" | awk '/link\/ether/ {print $2; exit}' 2>/dev/null || echo "-")"
      ipv4="$(ip -4 -o addr show dev "$dev" scope global | awk '{print $4; exit}' 2>/dev/null || true)"
      ipv4="${ipv4:-"-"}"
      echo "$dev $state $mac $ipv4"
    done
  )
  say ""
}

pick_default_iface() {
  ip route | awk '/^default/ {print $5; exit}' || true
}

get_gateway_for_iface() {
  local dev="$1"
  ip route | awk -v d="$dev" '$1=="default" && $5==d {print $3; exit}' || true
}

get_ipv4_cidr_for_iface() {
  local dev="$1"
  ip -4 -o addr show dev "$dev" scope global | awk '{print $4; exit}' || true
}

get_lladdr_for_ip() {
  local ipaddr="$1"
  ip neigh show "$ipaddr" 2>/dev/null | awk '
    {for(i=1;i<=NF;i++) if($i=="lladdr") {print $(i+1); exit}}
  ' || true
}

# Raw-socket sniff:
# - extracts UDP dst port
# - extracts source IP
# - extracts Ethernet source MAC
# - parses JSON {MacAddress, Command}
auto_detect_from_packet_any_port() {
  local iface="$1"
  local timeout_s="${2:-25}"

  say_err "Auto-detect is waiting for ONE real WoLoW packet."
  say_err "Press ONE WoLoW button now (Shutdown/Reboot/Lock)."
  say_err "Time limit: ${timeout_s}s"
  say_err ""

  "$PYTHON_BIN" - <<PY
import json, socket, struct, time

IFACE = "$iface"
TIMEOUT = float("$timeout_s")

def mac_str(b):
    return ":".join(f"{x:02X}" for x in b)

def ip_str(b):
    return ".".join(str(x) for x in b)

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind((IFACE, 0))
s.settimeout(1.0)

end = time.time() + TIMEOUT

while time.time() < end:
    try:
        pkt, _ = s.recvfrom(65535)
    except socket.timeout:
        continue

    if len(pkt) < 14:
        continue

    src_mac = mac_str(pkt[6:12])
    eth_type = struct.unpack("!H", pkt[12:14])[0]
    if eth_type != 0x0800:  # IPv4
        continue

    ip_off = 14
    if len(pkt) < ip_off + 20:
        continue

    ver_ihl = pkt[ip_off]
    ihl = (ver_ihl & 0x0F) * 4
    proto = pkt[ip_off + 9]
    if proto != 17:  # UDP
        continue

    if len(pkt) < ip_off + ihl + 8:
        continue

    src_ip = ip_str(pkt[ip_off + 12 : ip_off + 16])
    dst_ip = ip_str(pkt[ip_off + 16 : ip_off + 20])

    udp_off = ip_off + ihl
    src_port, dst_port, udp_len, _ = struct.unpack("!HHHH", pkt[udp_off : udp_off + 8])
    if udp_len < 8:
        continue

    payload = pkt[udp_off + 8 : udp_off + udp_len]
    try:
        msg = json.loads(payload.decode("utf-8", errors="strict"))
    except Exception:
        continue

    if "MacAddress" not in msg or "Command" not in msg:
        continue

    mac_in_payload = str(msg.get("MacAddress","")).upper()
    cmd = msg.get("Command", None)

    print(f"PORT={dst_port}")
    print(f"IPHONE_IP={src_ip}")
    print(f"PHONE_SRC_MAC={src_mac}")
    print(f"TARGET_MAC={mac_in_payload}")
    print(f"LAST_CMD={cmd}")
    print(f"DST_IP={dst_ip}")
    raise SystemExit(0)

raise SystemExit(2)
PY
}

# ----------------------------
# Main flow
# ----------------------------
big "WoLoW Linux installer"

load_config

DHCP_START="${DHCP_START:-2}"
DHCP_END="${DHCP_END:-150}"
ENABLE_UFW="${ENABLE_UFW:-n}"

DEFAULT_IFACE="$(pick_default_iface)"
iface_info_table

if [[ -n "${IFACE:-}" ]]; then
  yesno USE_SAVED_IFACE "Use saved interface '${IFACE}'?" "y"
else
  USE_SAVED_IFACE="n"
fi

if [[ "$USE_SAVED_IFACE" != "y" ]]; then
  if [[ -n "$DEFAULT_IFACE" ]]; then
    yesno USE_DEFAULT "Use default interface '$DEFAULT_IFACE'?" "y"
    if [[ "$USE_DEFAULT" == "y" ]]; then
      IFACE="$DEFAULT_IFACE"
    else
      prompt IFACE "Type the interface name you want to use (example: enp0s31f6)" "$DEFAULT_IFACE"
    fi
  else
    prompt IFACE "Type the interface name you want to use (example: enp0s31f6)"
  fi
fi

PC_CIDR="$(get_ipv4_cidr_for_iface "$IFACE")"
GW="$(get_gateway_for_iface "$IFACE")"
PC_MAC="$(ip link show dev "$IFACE" | awk '/link\/ether/ {print $2; exit}' || true)"

big "This PC"
say "Interface: $IFACE"
say "PC IPv4:   ${PC_CIDR:-"(none)"}"
say "Router IP: ${GW:-"(unknown)"}"
say "PC MAC:    ${PC_MAC:-"(unknown)"}"

if [[ -z "${PC_CIDR:-}" ]]; then
  big "Problem"
  say "This PC has no IPv4 address on $IFACE."
  exit 1
fi

big "Auto-detect WoLoW settings (100% correct)"
say "Press ONE WoLoW button once."
hr

DETECT_OUT="$(auto_detect_from_packet_any_port "$IFACE" 25 2>/dev/null || true)"
if [[ -z "$DETECT_OUT" ]]; then
  big "Problem"
  say "No WoLoW packet was detected."
  exit 1
fi

unset PORT IPHONE_IP TARGET_MAC PHONE_SRC_MAC LAST_CMD DST_IP
while IFS='=' read -r k v; do
  case "$k" in
    PORT) PORT="$v" ;;
    IPHONE_IP) IPHONE_IP="$v" ;;
    TARGET_MAC) TARGET_MAC="$v" ;;
    PHONE_SRC_MAC) PHONE_SRC_MAC="$v" ;;
    LAST_CMD) LAST_CMD="$v" ;;
    DST_IP) DST_IP="$v" ;;
  esac
done <<< "$DETECT_OUT"

big "Detected from the real WoLoW packet"
say "WoLoW UDP port:            $PORT"
say "iPhone IP (packet source): $IPHONE_IP"
say "iPhone MAC (source):       $PHONE_SRC_MAC"
say "Payload MacAddress:        $TARGET_MAC"
say "Packet destination IP:     ${DST_IP:-"(unknown)"}"

yesno CONFIRM_DETECT "Use these detected values?" "y"
if [[ "$CONFIRM_DETECT" != "y" ]]; then
  big "Exit"
  say "Nothing installed."
  exit 1
fi

big "Required setup (must be true)"
say "Why:"
say "  - The listener only accepts commands from ONE iPhone IP."
say "  - If the iPhone IP changes, buttons stop working."
say ""
say "Router:"
say "  - DHCP pool must NOT include the iPhone IP ($IPHONE_IP)."
say ""
say "iPhone (home Wi-Fi network):"
say "  - Configure IP: Manual"
say "  - IP Address:  $IPHONE_IP"
say "  - Subnet Mask: 255.255.255.0"
say "  - Router:      ${GW:-"(your router IP)"}"
say "  - Configure DNS: Manual"
say "  - DNS:         ${GW:-"(your router IP)"} (or your chosen DNS)"
say ""
say "Same LAN:"
say "  - iPhone must be on the same Wi-Fi / router as this PC."
say "  - Do not use cellular data for this."
say ""
hr

prompt DHCP_START "Router DHCP pool START last octet (example 2)" "$DHCP_START"
prompt DHCP_END   "Router DHCP pool END last octet (example 150)" "$DHCP_END"

yesno OK_ROUTER_DHCP "Router DHCP pool is set to .${DHCP_START} - .${DHCP_END}" "y"
yesno OK_IPHONE_IP   "iPhone Wi-Fi Configure IP is Manual and set to $IPHONE_IP" "y"
yesno OK_IPHONE_DNS  "iPhone DNS is Manual (not Automatic)" "y"
yesno OK_SAME_LAN    "iPhone and this PC are on the same LAN (same router / same Wi-Fi)" "y"

if [[ "$OK_ROUTER_DHCP" != "y" || "$OK_IPHONE_IP" != "y" || "$OK_IPHONE_DNS" != "y" || "$OK_SAME_LAN" != "y" ]]; then
  big "Problem"
  say "Fix the router/iPhone settings above, then run again."
  exit 1
fi

# Same subnet check
"$PYTHON_BIN" - <<PY
import ipaddress, sys
pc = ipaddress.ip_interface("$PC_CIDR")
iphone = ipaddress.ip_address("$IPHONE_IP")
if iphone not in pc.network:
    print("Problem: iPhone IP is not in the same network as this PC.")
    print(f"PC network: {pc.network}  iPhone IP: {iphone}")
    sys.exit(2)
PY

# DHCP pool check (simple /24 last-octet)
IPHONE_LAST="${IPHONE_IP##*.}"
if [[ "$IPHONE_LAST" =~ ^[0-9]+$ && "$DHCP_START" =~ ^[0-9]+$ && "$DHCP_END" =~ ^[0-9]+$ ]]; then
  if (( IPHONE_LAST >= DHCP_START && IPHONE_LAST <= DHCP_END )); then
    big "Problem"
    say "The iPhone IP ($IPHONE_IP) is inside your DHCP pool (.${DHCP_START} - .${DHCP_END})."
    say "Change the DHCP pool range or change the iPhone manual IP."
    exit 1
  fi
fi

big "Check: iPhone IP ownership (warning only)"
say "If the iPhone is already connected with $IPHONE_IP, it will answer ping."
hr

if ping -c 1 -W 1 "$IPHONE_IP" >/dev/null 2>&1; then
  NEIGH_MAC="$(get_lladdr_for_ip "$IPHONE_IP")"
  if [[ -n "${NEIGH_MAC:-}" ]]; then
    say "IP $IPHONE_IP answers."
    say "MAC for $IPHONE_IP (from this PC): ${NEIGH_MAC}"
    say "MAC seen in the WoLoW packet:      ${PHONE_SRC_MAC}"
    if [[ "${NEIGH_MAC,,}" == "${PHONE_SRC_MAC,,}" ]]; then
      say "Result: OK (same device)."
    else
      say "Result: WARNING (different device has this IP)."
      yesno CONTINUE_ANYWAY "Continue anyway?" "n"
      [[ "$CONTINUE_ANYWAY" == "y" ]] || exit 1
    fi
  else
    say "IP answers, but MAC could not be read. Continue if you are sure."
    yesno CONTINUE_ANYWAY "Continue anyway?" "n"
    [[ "$CONTINUE_ANYWAY" == "y" ]] || exit 1
  fi
else
  say "No ping reply. This can be normal if the iPhone blocks ping."
fi

save_config

# ----------------------------
# Install listener + service
# ----------------------------
big "Install: WoLoW listener service"

install -d -m 0755 /opt/wolow-listener

cat > /opt/wolow-listener/wolow_listener.py <<PY
#!/usr/bin/env python3
import json
import socket
import subprocess
import time

PORT = int("${PORT}")
TARGET_MAC = "${TARGET_MAC}".upper()
ALLOWED_IPS = {"${IPHONE_IP}"}

def lock_all_sessions():
    try:
        out = subprocess.check_output(
            ["/usr/bin/loginctl", "list-sessions", "--no-legend"],
            text=True
        )
    except Exception:
        return
    for line in out.strip().splitlines():
        parts = line.split()
        if not parts:
            continue
        sid = parts[0]
        subprocess.run(["/usr/bin/loginctl", "lock-session", sid], check=False)

COMMAND_MAP = {
    0: ["/usr/bin/systemctl", "poweroff"],  # shutdown
    1: ["/usr/bin/systemctl", "reboot"],    # reboot
    3: ["__LOCK__"],                        # lock
}

last_run = 0.0

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", PORT))

print(f"[wolow] listening UDP :{PORT}", flush=True)
print(f"[wolow] allowed iPhone IPs: {ALLOWED_IPS}", flush=True)
print(f"[wolow] expected payload MacAddress: {TARGET_MAC}", flush=True)

while True:
    data, (src_ip, src_port) = sock.recvfrom(2048)

    if src_ip not in ALLOWED_IPS:
        continue

    try:
        msg = json.loads(data.decode("utf-8", errors="strict"))
    except Exception:
        continue

    mac = str(msg.get("MacAddress", "")).upper()
    cmd = msg.get("Command", None)

    if mac != TARGET_MAC:
        continue

    action = COMMAND_MAP.get(cmd)
    if not action:
        continue

    now = time.time()
    if now - last_run < 3:
        continue
    last_run = now

    print(f"[wolow] cmd={cmd} from {src_ip}:{src_port} mac={mac}", flush=True)

    if action == ["__LOCK__"]:
        lock_all_sessions()
    else:
        subprocess.run(action, check=False)
PY

chmod 0755 /opt/wolow-listener/wolow_listener.py

cat > /etc/systemd/system/wolow-listener.service <<SERVICE
[Unit]
Description=WoLoW UDP listener (shutdown/reboot/lock)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${PYTHON_BIN} -u /opt/wolow-listener/wolow_listener.py
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
SERVICE

systemctl daemon-reload
systemctl enable --now wolow-listener.service

# ----------------------------
# Install Wake-on-LAN helpers
# ----------------------------
big "Install: Wake-on-LAN persistence (Linux)"

say "This adds TWO services:"
say "  1) wol-boot.service     -> enables WoL on every boot"
say "  2) wol-shutdown.service -> enables WoL again during shutdown"
say ""
say "This fixes the Linux case where WoL gets turned off when the network goes down."
say "If your BIOS/UEFI cuts power to the NIC when off (ErP/Deep Sleep), WoL still won't work."
hr

cat > /etc/systemd/system/wol-boot.service <<EOF
[Unit]
Description=Enable Wake-on-LAN at boot
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${ETHTOOL_BIN} -s ${IFACE} wol g

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/wol-shutdown.service <<EOF
[Unit]
Description=Enable Wake-on-LAN at shutdown
DefaultDependencies=no
Before=poweroff.target reboot.target halt.target

[Service]
Type=oneshot
ExecStart=${ETHTOOL_BIN} -s ${IFACE} wol g

[Install]
WantedBy=poweroff.target reboot.target halt.target
EOF

systemctl daemon-reload
systemctl enable wol-boot.service >/dev/null
systemctl enable wol-shutdown.service >/dev/null
systemctl start wol-boot.service >/dev/null || true

say "Current WoL status:"
ethtool "${IFACE}" | grep -i wake-on || true

# ----------------------------
# Optional firewall
# ----------------------------
big "Firewall (optional)"
say "If UFW is enabled, you can restrict UDP $PORT so only $IPHONE_IP can send commands."
hr

yesno ENABLE_UFW "Apply UFW rule (only if UFW is active)?" "${ENABLE_UFW:-n}"
if have ufw && ufw status 2>/dev/null | head -n 1 | grep -q "Status: active"; then
  if [[ "$ENABLE_UFW" == "y" ]]; then
    ufw allow from "$IPHONE_IP" to any port "$PORT" proto udp >/dev/null
    ufw deny "$PORT/udp" >/dev/null || true
    say "UFW updated."
  else
    say "UFW unchanged."
  fi
else
  say "UFW not active (or not installed)."
fi

save_config

big "Done"
say "Listener service:"
say "  systemctl status wolow-listener.service"
say ""
say "WoL services:"
say "  systemctl status wol-boot.service"
say "  systemctl status wol-shutdown.service"
say ""
say "Logs:"
say "  sudo journalctl -u wolow-listener.service -f"
hr
