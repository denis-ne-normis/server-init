"""Verify the actual private HTTPS handoff on a disposable installed server."""
import base64
import html
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpnctl


def main():
    state = vpnctl.load_env(vpnctl.ROOT / "secrets.env")
    vless = vpnctl.vless_enabled(state)
    handoff = subprocess.check_output(["vpnctl", "handoff"], text=True)
    people = vpnctl.people_from(state)
    origin = f"https://{state['PANEL_HOST']}:{state['AGG_PORT']}"
    ctx = ssl.create_default_context(cafile=str(vpnctl.ETC / "tls/cert.pem"))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))

    def fetch(url, expected=200):
        try:
            with opener.open(url, timeout=10) as response:
                assert response.status == expected
                return response.read()
        except urllib.error.HTTPError as error:
            if error.code != expected:
                raise AssertionError(f"unexpected HTTP {error.code}") from None

    for person in people:
        name, token = person["name"], person["sub"]
        url = re.search(rf"^{re.escape(name)}: (https://\S+)$", handoff, re.M)[1]
        assert url == f"{origin}/p/{token}"
        page = fetch(url).decode()
        routes = {"awg", "vpn", "sub", "xkeen"} if vless else {"awg", "vpn"}
        links = set(re.findall(r'href="(/[^"]+)"', page))
        assert links == {f"/{route}/{token}" for route in routes}
        conf = fetch(f"{origin}/awg/{token}")
        assert conf == (vpnctl.ROOT / f"awg/clients/{name}.conf").read_bytes()
        if name == people[0]["name"]:
            # The kernel peer test uses these downloaded bytes.
            (Path("/run") / "downloaded.conf").write_bytes(conf)
        key = fetch(f"{origin}/vpn/{token}").decode()
        assert key == (vpnctl.ROOT / f"dist/{name}.vpn").read_text()
        assert html.unescape(re.search(r'<textarea id="a" readonly>(.*?)</textarea>', page)[1]) == key
        if vless:
            expected = (vpnctl.ROOT / f"dist/{name}.vless").read_text().strip()
            assert html.unescape(re.search(r'<textarea id="v" readonly>(.*?)</textarea>', page)[1]) == expected
            qr = re.search(r'alt="VLESS QR" src="data:image/png;base64,([^"]+)"', page)[1]
            with tempfile.NamedTemporaryFile(suffix=".png") as img:
                img.write(base64.b64decode(qr, validate=True))
                img.flush()
                decoded = subprocess.check_output(["zbarimg", "--quiet", "--raw", img.name], text=True)
            assert decoded.strip() == expected
            assert json.loads(fetch(f"{origin}/xkeen/{token}")) == json.loads((vpnctl.ROOT / f"dist/{name}-04_outbounds.json").read_text())
            links = base64.b64decode(fetch(f"{origin}/sub/{token}")).decode().splitlines()
            assert any(urllib.parse.urlsplit(link).username == person["uuid"] and
                       urllib.parse.urlsplit(link).hostname == state["PANEL_HOST"] for link in links)
        else:
            assert "VLESS" not in page and "<img" not in page
            for route in ("sub", "xkeen"):
                fetch(f"{origin}/{route}/{token}", 404)
    fetch(origin + "/p/unknown-client-token", 404)
    print(f"PASS HTTPS handoff for {len(people)} clients, downloads and protocol-specific routes"
          + (" including decoded VLESS QR codes" if vless else " (Amnezia only)"))


if __name__ == "__main__":
    main()
