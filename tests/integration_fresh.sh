#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 && ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ! -e /root/vpn-setup && ! -e /etc/x-ui && ! -e /etc/amnezia/amneziawg/awg0.conf ]]
cd "$(dirname "$0")/.."
[[ $1 == 0 || $1 == 1 ]]
export ENABLE_VLESS=$1
apt-get -qq update
apt-get -qq install -y nftables zbar-tools openssh-server
if [[ ${2:-apt} == snap ]]; then
  hostname | python3 prepare_host.py --apply
  apt-get -qq install -y snapd
  snap wait system seed.loaded
  snap install docker
  export PATH="/snap/bin:$PATH"
  for _ in {1..30}; do
    if docker info >/dev/null 2>&1; then break; fi
    sleep 1
  done
fi
# Seed a real running container and volume without an external container registry.
mapfile -t libs < <(ldd /bin/sleep | awk '{for (i=1;i<=NF;i++) if ($i ~ /^\//) print $i}')
tar -C / -ch bin/sleep "${libs[@]#/}" | docker import - cleanup-fixture >/dev/null
docker run -d --name cleanup-probe -v cleanup-volume:/data cleanup-fixture /bin/sleep 600
nft add table inet cleanup_fixture
iptables-legacy -N CLEANUP_FIXTURE
python3 prepare_host.py
if printf '%s\n' cancel | python3 prepare_host.py --apply; then exit 1; fi
[[ $(docker inspect -f '{{.State.Running}}' cleanup-probe) == true ]]
nft list table inet cleanup_fixture
hostname | python3 prepare_host.py --apply
[[ ! -d /var/lib/docker && ! -d /var/lib/containerd && ! -e /snap/docker/current ]]
if systemctl is-active --quiet docker; then exit 1; fi
[[ -z $(nft list ruleset) ]]
if iptables-legacy -S CLEANUP_FIXTURE 2>/dev/null; then exit 1; fi
echo "PASS cancelled preview preserves running container; confirmed cleanup removes storage and firewall rules"
# Simulate another machine on a routed network. Exercise the real two-session SSH
# firewall confirmation, then reach the advertised HTTPS URLs from this client.
PUBIP=198.51.100.9
if [[ "$ENABLE_VLESS" == 1 ]]; then
  PUBIP=$(curl -4fsS --max-time 20 https://api.ipify.org)
fi
ip addr add "$PUBIP/32" dev lo
ip netns add outside
ip link add test-host type veth peer name test-client
ip link set test-client netns outside
ip addr add 192.0.2.1/30 dev test-host
ip link set test-host up
ip -n outside addr add 192.0.2.2/30 dev test-client
ip -n outside link set test-client up
ip -n outside route add "$PUBIP/32" via 192.0.2.1
sshdir=$(mktemp -d /run/server-init-test-ssh.XXXXXX)
ssh-keygen -q -t ed25519 -N '' -f "$sshdir/host"
ssh-keygen -q -t ed25519 -N '' -f "$sshdir/client"
cat > "$sshdir/sshd.conf" <<EOF
ListenAddress 192.0.2.1
Port 39222
HostKey $sshdir/host
PidFile $sshdir/sshd.pid
AuthorizedKeysFile $sshdir/client.pub
UsePAM yes
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
mkdir -p /run/sshd
/usr/sbin/sshd -f "$sshdir/sshd.conf" -E "$sshdir/sshd.log"
printf '[192.0.2.1]:39222 %s\n' "$(cat "$sshdir/host.pub")" > "$sshdir/known_hosts"
ssh_client=(ip netns exec outside ssh -F /dev/null -p 39222 -i "$sshdir/client" -o BatchMode=yes
            -o "UserKnownHostsFile=$sshdir/known_hosts" -o StrictHostKeyChecking=yes root@192.0.2.1)
if ! "${ssh_client[@]}" true; then cat "$sshdir/sshd.log"; exit 1; fi
printf -v remote 'cd %q && env CLIENT_COUNT=3 ENABLE_LE=0 ENABLE_VLESS=%q PUBIP=%q bash install.sh' "$PWD" "$ENABLE_VLESS" "$PUBIP"
"${ssh_client[@]}" "$remote" </dev/null
# Handoff contains private URLs. Never print it into the Actions log.
"${ssh_client[@]}" 'vpnctl finish' >/dev/null
if [[ "$ENABLE_VLESS" == 0 ]]; then
  [[ ! -e /etc/x-ui/x-ui.db && ! -e /usr/local/x-ui/x-ui ]]
else
  systemctl is-active --quiet x-ui
fi
[[ $(awg show awg0 peers | wc -l) == 3 ]]
vpnctl repair
vpnctl doctor
ip netns exec outside python3 tests/check_handoff.py
python3 - <<'PY'
import json
from pathlib import Path
import vpnctl
from awg_upgrade import stripped
state = vpnctl.load_env(vpnctl.ROOT / "secrets.env")
assert [p["name"] for p in json.loads(state["CLIENTS_JSON"])] == ["denis", "vlad", "liza"]
vless = vpnctl.vless_enabled(state)
assert bool(list((vpnctl.ROOT / "dist").glob("*.vless"))) == vless
assert bool(list((vpnctl.DATA / "current/dist").glob("*outbounds*"))) == vless
assert ("VLESS" in Path("/root/vpn-handoff.md").read_text().upper()) == vless
vpnctl.atomic("/run/awg-test.conf", stripped(Path("/run/downloaded.conf")))
PY
ip netns add awg-client
ip link add awg-test type amneziawg
awg setconf awg-test /run/awg-test.conf
ip link set awg-test netns awg-client
client_address=$(awk '$1 == "Address" {print $3; exit}' /run/downloaded.conf)
ip -n awg-client addr add "${client_address%/*}/24" dev awg-test
ip -n awg-client link set awg-test mtu 1280 up
ip netns exec awg-client ping -c 3 -W 5 10.9.7.1
