#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 && ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ! -e /root/vpn-setup && ! -e /etc/x-ui && ! -e /etc/amnezia/amneziawg/awg0.conf ]]
cd "$(dirname "$0")/.."
# Use the disposable runner's loopback as the public endpoint for both peers.
systemctl stop docker.socket docker.service
for service in nginx apache2; do
  if systemctl is-active --quiet "$service"; then systemctl stop "$service"; fi
done
apt-get -qq update
apt-get -qq install -y nftables
nft flush ruleset
ENABLE_VLESS=0 CLIENT_COUNT=3 ENABLE_LE=0 APPLY_FIREWALL=0 PUBIP=127.0.0.1 bash install.sh </dev/null
[[ ! -e /etc/x-ui/x-ui.db && ! -e /usr/local/x-ui/x-ui ]]
[[ $(awg show awg0 peers | wc -l) == 3 ]]
vpnctl repair
vpnctl doctor --pre-firewall
python3 - <<'PY'
import json
from pathlib import Path
import vpnctl
from awg_upgrade import stripped
state = vpnctl.load_env(vpnctl.ROOT / "secrets.env")
assert [p["name"] for p in json.loads(state["CLIENTS_JSON"])] == ["denis", "vlad", "liza"]
assert not list((vpnctl.ROOT / "dist").glob("*.vless"))
assert not list((vpnctl.DATA / "current/dist").glob("*outbounds*"))
assert "VLESS" not in Path("/root/vpn-handoff.md").read_text().upper()
vpnctl.atomic("/run/awg-test.conf", stripped(vpnctl.ROOT / "awg/clients/denis.conf"))
PY
ip netns add awg-client
ip link add awg-test type amneziawg
awg setconf awg-test /run/awg-test.conf
ip link set awg-test netns awg-client
ip -n awg-client addr add 10.9.7.2/24 dev awg-test
ip -n awg-client link set awg-test mtu 1280 up
ip netns exec awg-client ping -c 3 -W 5 10.9.7.1
