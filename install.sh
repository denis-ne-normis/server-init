#!/usr/bin/env bash
# NEW dedicated Ubuntu VPN host only. Existing servers: python3 vpnctl.py repair.
# Run from a complete repository checkout, never a partial curl | bash download.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR=/root/vpn-setup
LOG=/var/log/vpn-install.log
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }
RESUME_BEFORE_IDENTITIES=0
RESUME_FROM_TLS=0
case "$*" in
  '') ;;
  --resume-before-identities) RESUME_BEFORE_IDENTITIES=1 ;;
  --resume-from-tls) RESUME_FROM_TLS=1; RESUME_BEFORE_IDENTITIES=1 ;;
  *) fail 'Usage: bash install.sh [--resume-before-identities|--resume-from-tls]' ;;
esac
[[ $EUID -eq 0 ]] || fail 'Run as root.'
[[ -f "$HERE/vpnctl.py" && -f "$HERE/provision.py" && -f "$HERE/aggsub.py" && -f "$HERE/bootstrap_tls.py" ]] || fail 'Clone/download the COMPLETE repository and run bash install.sh there.'
[[ -f "$HERE/xray_profile.py" && -f "$HERE/reality_setup.py" ]] || fail 'Missing REALITY/XKeen helpers; use a complete checkout.'
[[ -f "$HERE/awg_kernel_compat.py" ]] || fail 'Missing AWG compatibility helper; use a complete checkout.'
exec 9>/run/server-init.lock
flock -n 9 || fail 'Another installer/maintenance operation is active.'
# Never mutate an existing or partially installed VPN, even when secrets.env is missing.
if [[ "$RESUME_FROM_TLS" == 1 ]]; then
  python3 "$HERE/bootstrap_tls.py" check-resume || fail "TLS resume refused; no state was changed."
elif [[ "$RESUME_BEFORE_IDENTITIES" == 1 ]]; then
  python3 "$HERE/provision.py" --check-resume-before-identities || fail 'Resume refused. Existing files were not changed.'
elif [[ -e "$WORKDIR/state.json" || -e "$WORKDIR/secrets.env" || -e /etc/amnezia/amneziawg/awg0.conf || -e /etc/x-ui/x-ui.db ]]; then
  fail "Existing installation detected. Nothing changed. Use: sudo python3 $HERE/vpnctl.py repair (see README for partial installations)."
fi
[[ ! -d /etc/pve ]] || fail 'Do not run on a Proxmox host.'
for service in docker podman kubelet nginx apache2; do
  if systemctl is-active --quiet "$service"; then fail "Работает $service. Для подготовки выделенного VPS посмотрите план: sudo python3 $HERE/prepare_host.py"; fi
done
# shellcheck source=/dev/null
. /etc/os-release
[[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" =~ ^(22\.04|24\.04)$ ]] || fail 'New installation currently supports Ubuntu 22.04/24.04 only; no Ubuntu PPA is injected into Debian.'
[[ $(uname -m) == x86_64 ]] || fail 'New installation currently supports amd64 only.'
[[ -n "${SSH_CONNECTION:-}" || "${APPLY_FIREWALL:-1}" == 0 ]] || fail 'Install over SSH, or explicitly set APPLY_FIREWALL=0 for an isolated test VM.'
if command -v nft >/dev/null; then
  rules=$(nft list ruleset) || fail 'Не удалось проверить nftables.'
  [[ -z "$rules" ]] || fail "Есть правила nftables. Посмотрите план подготовки VPS: sudo python3 $HERE/prepare_host.py"
fi
[[ -e "$LOG" ]] || touch "$LOG"
chmod 600 "$LOG"
trap 'printf "ERROR: installation stopped at line %s. Log: %s. Existing identity state is retained; do not delete it to retry.\n" "$LINENO" "$LOG" >&2' ERR
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
export SRV_LABEL="${SRV_LABEL:-S1}"
if [[ "$RESUME_FROM_TLS" == 1 ]]; then
  export ENABLE_VLESS=1  # Legacy saved state used both protocols.
  python3 "$HERE/bootstrap_tls.py" safe-env > "$WORKDIR/.resume-safe.env"
  # shellcheck source=/dev/null
  . "$WORKDIR/.resume-safe.env"
  rm -f "$WORKDIR/.resume-safe.env"
else
  if [[ "$RESUME_BEFORE_IDENTITIES" == 1 ]]; then
    [[ "${ENABLE_VLESS:-1}" == 1 ]] || fail 'Panel bootstrap recovery requires ENABLE_VLESS=1.'
    export ENABLE_VLESS=1
  fi
  INSTALL_SELECTION=$(python3 "$HERE/provision.py" --select-install) || fail 'Проверьте выбор протоколов и список клиентов.'
  eval "$INSTALL_SELECTION"
fi
if [[ "$ENABLE_VLESS" == 1 && "$RESUME_BEFORE_IDENTITIES" == 0 ]]; then
  XUI_VERSION="${XUI_VERSION:-v3.11.0}"
  [[ "$XUI_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Specify a release tag for XUI_VERSION; floating latest is not supported.'
  XRAY_VERSION="${XRAY_VERSION:-v26.11.9}"
  if [[ "$XRAY_VERSION" == v26.11.9 ]]; then
    XRAY_SHA256="${XRAY_SHA256:-b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82}"
  fi
  [[ "$XRAY_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "${XRAY_SHA256:-}" =~ ^[a-f0-9]{64}$ ]] || fail 'Custom XRAY_VERSION requires its verified Linux-64 archive XRAY_SHA256.'
fi
if [[ "$RESUME_BEFORE_IDENTITIES" == 0 ]]; then
  step 'Install dependencies (no full apt upgrade or automatic reboot)'
  apt-get update >>"$LOG" 2>&1
  packages=(python3 curl openssl ca-certificates nftables socat software-properties-common)
  if [[ "$ENABLE_VLESS" == 1 ]]; then packages+=(jq qrencode sqlite3); fi
  apt-get install -y "${packages[@]}" >>"$LOG" 2>&1
  if [[ "$ENABLE_VLESS" == 1 ]]; then
    step 'Choose and verify REALITY target, port and fingerprint'
    REALITY_SELECTION=$(python3 "$HERE/reality_setup.py") || fail 'REALITY preflight failed; no VPN identities generated. Set another SNI_DONOR or VLESS_PORT and retry.'
    # Only validated, shell-quoted public values from our own helper.
    eval "$REALITY_SELECTION"
  fi
  step 'Install AmneziaWG for the running kernel'
  add-apt-repository -y ppa:amnezia/ppa >>"$LOG" 2>&1
  apt-get update >>"$LOG" 2>&1
  apt-get install -y "linux-headers-$(uname -r)" >>"$LOG" 2>&1
  if ! apt-get install -y amneziawg amneziawg-tools >>"$LOG" 2>&1; then
    step 'Retry known AWG DKMS source with the verified upstream Ubuntu compatibility fix'
    python3 "$HERE/awg_kernel_compat.py" >>"$LOG" 2>&1
    apt-get install -y amneziawg amneziawg-tools >>"$LOG" 2>&1
  fi
  modprobe amneziawg
  command -v awg >/dev/null
  command -v awg-quick >/dev/null
  mkdir -p "$WORKDIR"
  chmod 700 "$WORKDIR"
  if [[ "$ENABLE_VLESS" == 1 ]]; then
    step "Install pinned 3x-ui $XUI_VERSION"
    curl -fLSs --connect-timeout 10 --max-time 120 --retry 2 "https://raw.githubusercontent.com/mhsanaei/3x-ui/$XUI_VERSION/install.sh" -o "$WORKDIR/xui-installer.sh"
    bash -n "$WORKDIR/xui-installer.sh"
    XUI_NONINTERACTIVE=1 XUI_SSL_MODE=none XUI_ENABLE_FAIL2BAN=false bash "$WORKDIR/xui-installer.sh" "$XUI_VERSION" </dev/null >>"$LOG" 2>&1
    [[ -x /usr/local/x-ui/x-ui ]] || fail '3x-ui binary missing.'
    step "Install pinned Xray $XRAY_VERSION (SHA256 verified)"
    XRAY_ARCHIVE=$(mktemp /tmp/server-init-xray.XXXXXX.zip)
    export XRAY_ARCHIVE
    trap 'rm -f -- "$XRAY_ARCHIVE"' EXIT
    curl -fLSs --connect-timeout 10 --max-time 120 --retry 2 "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/Xray-linux-64.zip" -o "$XRAY_ARCHIVE"
    printf '%s  %s\n' "$XRAY_SHA256" "$XRAY_ARCHIVE" | sha256sum --check >>"$LOG" 2>&1
    systemctl stop x-ui
    python3 - <<'PYXRAY'
from pathlib import Path
import os, subprocess, tempfile, zipfile
binaries = list(Path('/usr/local/x-ui/bin').glob('xray-linux-*'))
if len(binaries) != 1:
    raise SystemExit('Expected exactly one installed Xray binary')
fd, temporary = tempfile.mkstemp(prefix='.xray-new-', dir=binaries[0].parent)
try:
    with os.fdopen(fd, 'wb') as stream, zipfile.ZipFile(os.environ['XRAY_ARCHIVE']) as archive:
        stream.write(archive.read('xray'))
        os.fchmod(stream.fileno(), 0o755)
        stream.flush()
        os.fsync(stream.fileno())
    subprocess.run([temporary, 'version'], check=True, capture_output=True, timeout=10)
    os.replace(temporary, binaries[0])
finally:
    Path(temporary).unlink(missing_ok=True)
PYXRAY
    rm -f "$XRAY_ARCHIVE"
  fi
else
  step 'Continue saved bootstrap (packages and 3x-ui are NOT reinstalled)'
  required=(awg awg-quick curl openssl nft socat)
  if [[ "$ENABLE_VLESS" == 1 ]]; then required+=(jq qrencode sqlite3); fi
  for tool in "${required[@]}"; do
    command -v "$tool" >/dev/null || fail "Missing dependency $tool; bootstrap cannot continue."
  done
  if [[ "$RESUME_FROM_TLS" == 0 && "$ENABLE_VLESS" == 1 ]]; then
    REALITY_SELECTION=$(python3 "$HERE/reality_setup.py") || fail 'REALITY preflight failed.'
    eval "$REALITY_SELECTION"
  fi
fi
if [[ "$RESUME_FROM_TLS" == 1 ]]; then
  PYTHONPATH="$HERE" python3 -c 'import vpnctl; print("Private bootstrap backup:", vpnctl.backup())' || fail 'Backup failed.'
else
  export PUBIP="${PUBIP:-$(curl -fsS4 --connect-timeout 10 --max-time 20 https://api.ipify.org)}"
  python3 -c 'import ipaddress,os; ipaddress.IPv4Address(os.environ["PUBIP"])'
  step 'Persist all identities, then render configs (keys generated only on new installation)'
  python3 "$HERE/provision.py"
  # This is a freshly generated, safely shell-quoted file.
  # shellcheck source=/dev/null
  . "$WORKDIR/secrets.env"
fi
step 'Enable forwarding and optional BBR'
cat > /etc/sysctl.d/99-vpn.conf <<'SYSCTL'
net.ipv4.ip_forward=1
net.ipv4.tcp_mtu_probing=1
SYSCTL
if modprobe tcp_bbr 2>/dev/null; then
  printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' >> /etc/sysctl.d/99-vpn.conf
fi
sysctl -p /etc/sysctl.d/99-vpn.conf >>"$LOG" 2>&1
timedatectl set-ntp true || printf 'WARN: configure working time synchronization.\n'
step 'TLS certificate'
PANEL_CERT=/root/cert/panel/cert.crt
PANEL_KEY=/root/cert/panel/private.key
if [[ "${ENABLE_LE:-1}" == 1 ]]; then
  mkdir -p /root/.acme.sh /root/cert/le
  # Basic standalone issuance only needs acme.sh itself plus socat. systemd owns renewal.
  curl -fLSs --connect-timeout 10 --max-time 120 --retry 2 https://raw.githubusercontent.com/acmesh-official/acme.sh/3.1.6/acme.sh -o /root/.acme.sh/acme.sh
  chmod 700 /root/.acme.sh/acme.sh
  python3 "$HERE/bootstrap_tls.py" certificate || fail 'TLS bootstrap stopped; identities are retained. After correcting the reported error use: bash install.sh --resume-from-tls'
  PANEL_CERT=/root/cert/le/fullchain.pem
  PANEL_KEY=/root/cert/le/private.key
else
  mkdir -p /root/cert/panel
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 365 \
    -keyout "$PANEL_KEY" -out "$PANEL_CERT" -subj "/CN=$PANEL_HOST" -addext "subjectAltName=IP:$PANEL_HOST" >>"$LOG" 2>&1
  printf 'WARN: explicitly selected self-signed TLS; browsers will not trust it.\n'
fi
openssl x509 -in "$PANEL_CERT" -noout -checkend 0 >/dev/null
if [[ "$ENABLE_VLESS" == 1 ]]; then
  step 'Configure panel and loopback-only subscriptions'
  XUIBIN=/usr/local/x-ui/x-ui
  "$XUIBIN" setting -username "$PANEL_USER" -password "$PANEL_PASS" -port "$PANEL_PORT" -webBasePath "$PANEL_PATH_RAW" >>"$LOG" 2>&1
  systemctl stop x-ui
  PANEL_CERT="$PANEL_CERT" PANEL_KEY="$PANEL_KEY" SUB_PORT="$SUB_PORT" python3 - <<'PY'
import os, sqlite3
values = {"webCertFile":os.environ["PANEL_CERT"], "webKeyFile":os.environ["PANEL_KEY"],
          "subEnable":"true", "subListen":"127.0.0.1", "subPort":os.environ["SUB_PORT"],
          "subPath":"/sub/", "subCertFile":"", "subKeyFile":""}
with sqlite3.connect('/etc/x-ui/x-ui.db') as db:
    for key, value in values.items():
        db.execute('DELETE FROM settings WHERE key=?', (key,))
        db.execute('INSERT INTO settings (key,value) VALUES (?,?)', (key,value))
PY
  systemctl enable --now x-ui >>"$LOG" 2>&1
  BASE="https://127.0.0.1:${PANEL_PORT}${PANEL_PATH%/}"
  ready=0
  for _ in {1..30}; do
    if curl -fksS --max-time 2 "$BASE/" >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
  done
  [[ "$ready" == 1 ]] || fail 'Panel did not become ready.'
  CK="$WORKDIR/.cookies"
  touch "$CK"; chmod 600 "$CK"
  csrf=$(curl -fksS --max-time 10 -c "$CK" "$BASE/csrf-token" | jq -er '.obj')
  jq -n --arg u "$PANEL_USER" --arg p "$PANEL_PASS" '{username:$u,password:$p}' |
    curl -fksS --max-time 15 -b "$CK" -c "$CK" -X POST "$BASE/login" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data-binary @- | jq -e '.success==true' >/dev/null
  csrf=$(curl -fksS --max-time 10 -b "$CK" "$BASE/csrf-token" | jq -er '.obj')
  curl -fksS --max-time 15 -b "$CK" -X POST "$BASE/panel/api/inbounds/add" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data-binary "@$WORKDIR/inbound.json" | jq -e '.success==true' >/dev/null
  rm -f "$CK" "$WORKDIR/inbound.json"
fi
step 'Install hardened distributor and systemd-managed AWG'
# vpnctl takes the same lock; all identity/config writes above are now complete.
flock -u 9
python3 "$HERE/vpnctl.py" repair
step 'Persist safe AWG connectivity before inbound firewall hardening'
# This baseline has ACCEPT input/forward policies, so it cannot lock out SSH.
# It makes AWG masquerade/forwarding survive reboot even if later hardening rolls back.
vpnctl firewall-base
step 'Local health checks'
sleep 2
vpnctl doctor --pre-firewall
if [[ "$ENABLE_VLESS" == 1 ]]; then
  step 'VLESS traffic probe (does NOT test an ISP/mobile route)'
  python3 - <<'PY'
import json, socket
from pathlib import Path
from sys import path
path.insert(0,'/usr/local/lib/server-init')
from vpnctl import ROOT, load_env, atomic, run
state=load_env(ROOT/'secrets.env')
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
person=json.loads(state['CLIENTS_JSON'])[0]
config=json.loads((ROOT/f"dist/{person['name']}-04_outbounds.json").read_text())
config['outbounds'][0]['settings']['vnext'][0]['address']='127.0.0.1'
config.update(log={'loglevel':'error'},inbounds=[{'listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'udp':True}}])
import subprocess,time
probe=ROOT/'.probe.json'; atomic(probe,json.dumps(config))
binary=next(Path('/usr/local/x-ui/bin').glob('xray-linux-*'))
process=subprocess.Popen([str(binary),'run','-c',str(probe)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
    time.sleep(2)
    if process.poll() is not None: raise SystemExit('VLESS probe failed to start')
    result=run(['curl','-fsS','--max-time','15','--socks5-hostname',f'127.0.0.1:{port}','https://api.ipify.org'])
    if result.stdout.strip()!=state['PANEL_HOST']: raise SystemExit('VLESS traffic probe failed')
finally:
    process.terminate()
    try: process.wait(timeout=5)
    except subprocess.TimeoutExpired: process.kill(); process.wait()
    probe.unlink(missing_ok=True)
print('OK VLESS local traffic probe')
PY
fi
step 'Save handoff (private keys and logins are not printed into CI/public logs)'
python3 - <<'PY'
import json,sys
sys.path.insert(0,'/usr/local/lib/server-init')
from vpnctl import ROOT,load_env,atomic,vless_enabled
s=load_env(ROOT/'secrets.env')
people=json.loads(s['CLIENTS_JSON'])
text = "# VPN handoff\n"
if vless_enabled(s):
    text += f"Panel: https://{s['PANEL_HOST']}:{s['PANEL_PORT']}{s['PANEL_PATH']}\nLogin: {s['PANEL_USER']}\nPassword: {s['PANEL_PASS']}\n"
text += "\nPersonal pages:\n"
for p in people:
    text += f"{p['name']}: https://{s['PANEL_HOST']}:{s['AGG_PORT']}/p/{p['sub']}\n"
text += "\nRaw files on server:\n"
for p in people:
    name = p['name']
    files = [ROOT / f"awg/clients/{name}.conf", ROOT / f"dist/{name}.vpn"]
    if vless_enabled(s):
        files += [ROOT / f"dist/{name}.vless", ROOT / f"dist/{name}-04_outbounds.json"]
    text += f"{name}: " + ", ".join(map(str, files)) + "\n"
atomic('/root/vpn-handoff.md',text)
PY
if [[ -t 1 ]]; then
  printf '\n===== PRIVATE VPN ACCESS DETAILS =====\n'
  cat /root/vpn-handoff.md
  printf '\n'
fi
if [[ "${APPLY_FIREWALL:-1}" == 1 ]]; then
  step 'Temporarily harden inbound firewall; VPN/NAT are already persistent'
  vpnctl firewall-apply --replace-firewall
  cat <<EOF

VPN IS ALREADY FUNCTIONAL and AWG NAT will survive reboot even if hardening rolls back.
To make the inbound DROP firewall persistent:
  1) Keep this SSH window open.
  2) On YOUR COMPUTER open a NEW terminal and connect:
       ssh -o ControlPath=none root@$PANEL_HOST
  3) In that NEW SSH session run exactly:
       vpnctl finish

If you miss the 180-second confirmation window, only hardening rolls back.
AWG and the persistent NAT baseline keep working.
Private access details: /root/vpn-handoff.md
EOF
else
  printf '\nWARN: inbound firewall hardening explicitly skipped. AWG NAT is persistent and VPN works, but INPUT/FORWARD remain permissive.\n'
  printf 'Private access details: /root/vpn-handoff.md\n'
fi
