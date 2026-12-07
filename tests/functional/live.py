#!/usr/bin/env python3
"""Run the container, sign a cert, check the TXT, then watch it expire.

The signature check uses the SPKI from Knot, not a key the issuer kept.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cert_issuer.client import post_json  # noqa: E402
from cert_issuer.doh import DohUnavailable, Insecure, fetch, require_secure_ds  # noqa: E402
from cert_issuer.issue import api_url, full_key_name  # noqa: E402
from cert_issuer.jcs import canonicalize  # noqa: E402
from cert_issuer.names import generate, verify  # noqa: E402

IMAGE = os.environ.get("IMAGE", "is-this-you-cert-issuer:ci")
NAME = os.environ.get("CONTAINER", "ity-cert-issuer-ci")
STUB_NAME = os.environ.get("STUB_CONTAINER", "ity-doh-stub-ci")
NET = "ity-ci-axfr"
STUB_IP = "172.29.40.30"
STUB_PORT = 8081
ISSUER_IP = "172.29.40.10"
NOTIFY_IP = "172.29.40.20"
ISSUER = "example.com"
SERVER_ID = "iss1"
ZONE = f"{SERVER_ID}.{ISSUER}"
LIFETIME = 25
DOMAIN = "iana.org"
MISSING = "no-such-label-xyz.iana.org"
DOH = "https://api.isthisyou.org"
UNTIL = 0


def main() -> None:
    global UNTIL
    UNTIL = int(time.time()) + 7200
    logs = ""
    try:
        _remove()
        secure = _public_has_secure_ds(DOMAIN)
        doh_api = None
        if not secure:
            doh_api = f"http://{STUB_IP}:{STUB_PORT}"
            print("public JSON DoH did not return a secure DS; publication uses a local stub")
        _run(doh_api)
        http_port, dns_port = _ports()
        _wait_health(http_port)
        _check_axfr()
        _real_lookup_inside()
        _expect_bad_domain(http_port)
        if secure:
            _expect_error(http_port, MISSING, "domain_not_signed")
        certs = []
        posts = (
            ("ES384", None),
            ("ES256", "api.example.com"),
        )
        for alg, api in posts:
            cert = _post(http_port, alg, api)
            _check_cert_shape(cert, api)
            full = full_key_name(cert["pubkey"], cert["issuer"])
            strings = _wait_txt(dns_port, full)
            _check_dig(dns_port, full)
            _verify(cert, strings)
            certs.append((cert, full))
        _expect_refresh_refused(http_port, certs[0][0])
        for cert, full in certs:
            _wait_gone(dns_port, full, cert["expiry"])
    except Exception:
        logs = _logs()
        raise
    finally:
        if logs:
            print(logs, file=sys.stderr)
        _remove()


def _run(doh_api: str | None = None) -> None:
    subprocess.run(["docker", "network", "rm", NET], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["docker", "network", "create", "--subnet", "172.29.40.0/24", NET], check=True)
    if doh_api is not None:
        _start_stub()
    command = [
        "docker",
        "run",
        "-d",
        "--name",
        NAME,
        "--read-only",
        "--shm-size=64m",
        "--cap-add",
        "NET_BIND_SERVICE",
        "-p",
        "127.0.0.1::8080",
        "-p",
        "127.0.0.1::53/tcp",
        "-p",
        "127.0.0.1::53/udp",
        "-e",
        f"ISSUER={ISSUER}",
        "-e",
        f"SERVER_ID={SERVER_ID}",
        "-e",
        "MIN_LIFETIME=1",
        "-e",
        "SYSLOG_STDOUT=Y",
        "-e",
        f"NOTIFY={NOTIFY_IP}:5353",
        "-e",
        f"ALLOW_TRANSFER={ISSUER_IP}",
    ]
    if doh_api is not None:
        command.extend(["-e", f"DOH_API={doh_api}"])
    command.extend(["--network", NET, "--ip", ISSUER_IP, IMAGE])
    subprocess.run(command, check=True)


def _check_axfr() -> None:
    # Query from inside the issuer. 172.29.40.10 is ALLOW_TRANSFER.
    # 127.0.0.1 is not on either list.
    allowed = _axfr(ISSUER_IP)
    if not allowed.startswith("OK"):
        raise SystemExit(f"AXFR from {ISSUER_IP} failed:\n{allowed}")
    denied = _axfr("127.0.0.1")
    if "NOTAUTH" not in denied and "REFUSED" not in denied:
        raise SystemExit(f"AXFR from 127.0.0.1 was not rejected:\n{denied}")


def _axfr(dest: str) -> str:
    script = ("import dns.query\n"
              "try:\n"
              f"    msgs = list(dns.query.xfr({dest!r}, {ZONE!r}, lifetime=5))\n"
              "except Exception as exc:\n"
              "    print('ERR', type(exc).__name__, exc)\n"
              "else:\n"
              "    print('OK', len(msgs))\n")
    result = subprocess.run(
        ["docker", "exec", NAME, "python3", "-c", script],
        text=True,
        capture_output=True,
        check=False,
    )
    return result.stdout + result.stderr


def _ports() -> tuple[int, int]:
    http = _one_port("8080/tcp")
    dns = _one_port("53/udp")
    return http, dns


def _one_port(which: str) -> int:
    text = subprocess.check_output(["docker", "port", NAME, which], text=True)
    return int(text.strip().rsplit(":", 1)[1])


def _wait_health(port: int) -> None:
    deadline = time.time() + 40
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as response:
                if response.status == 200:
                    return
                last = str(response.status)
        except Exception as exc:
            last = str(exc)
        time.sleep(1)
    raise SystemExit(f"health did not become ready: {last}\n{_logs()}")


def _post(port: int, alg: str, api: str | None) -> dict:
    payload = {
        "alg": alg,
        "lifetime": LIFETIME,
        "payload": {
            "domain": DOMAIN,
            "until": UNTIL,
            "cert": ["age_18-20"],
            "permit": ["*"],
        },
    }
    if api is not None:
        payload["api"] = api
    status, body = post_json(f"http://127.0.0.1:{port}/v1/certs", payload, timeout=20)
    if 300 <= status < 400:
        raise SystemExit(f"redirect is a failed refresh: {status} {body!r}")
    if status != 201:
        raise SystemExit(f"POST failed: {status} {body!r}\n{_logs()}")
    if not isinstance(body, dict):
        raise SystemExit(f"POST body was not an object: {body!r}")
    return body


def _check_cert_shape(cert: dict, api: str | None) -> None:
    if "alg" in cert or "lifetime" in cert or "until" in cert or "reqid" in cert:
        raise SystemExit(f"request fields leaked into the cert: {sorted(cert)}")
    expected = "api" if api is None else api
    if cert.get("issuer") != ISSUER or cert["api"] != expected:
        raise SystemExit(f"issuer fields are wrong: {cert.get('issuer')} {cert.get('api')}")
    if api_url(cert["api"], ISSUER) != f"https://api.{ISSUER}":
        raise SystemExit(f"api URL was not https: {api_url(cert['api'], ISSUER)}")
    if cert["expiry"] - cert["start"] != LIFETIME:
        raise SystemExit("lifetime was not applied to expiry")
    payload = cert.get("payload")
    if not isinstance(payload, dict):
        raise SystemExit("payload was not copied")
    if payload.get("domain") != DOMAIN or payload.get("until") != UNTIL:
        raise SystemExit(f"domain and until were not copied: {payload}")
    if payload.get("cert") != ["age_18-20"] or payload.get("permit") != ["*"] or "req" in payload:
        raise SystemExit(f"payload was not copied: {payload}")
    full = full_key_name(cert["pubkey"], cert["issuer"])
    label, dot, rest = cert["pubkey"].partition(".")
    if dot != "." or rest != SERVER_ID or full != f"{label}.{ZONE}":
        raise SystemExit(f"Key FQDN does not match: {cert['pubkey']} -> {full}")
    if not verify(label, ZONE, cert["start"]):
        raise SystemExit("key label does not match server id and start")


def _wait_txt(port: int, owner: str) -> list[str]:
    deadline = time.time() + 20
    last = None
    while time.time() < deadline:
        try:
            strings = _txt(port, owner)
        except Exception as exc:
            last = exc
            time.sleep(0.5)
            continue
        if strings is not None:
            return strings
        last = "no TXT yet"
        time.sleep(0.5)
    raise SystemExit(f"TXT did not appear for {owner}: {last}\n{_logs()}")


def _txt(port: int, owner: str) -> list[str] | None:
    query = dns.message.make_query(owner, dns.rdatatype.TXT)
    response = dns.query.udp(query, "127.0.0.1", port=port, timeout=2)
    if response.rcode() == dns.rcode.NXDOMAIN:
        return None
    if response.rcode() != dns.rcode.NOERROR:
        raise RuntimeError(dns.rcode.to_text(response.rcode()))
    for rrset in response.answer:
        if rrset.rdtype != dns.rdatatype.TXT:
            continue
        for rdata in rrset:
            return [part.decode("ascii") for part in rdata.strings]
    return None


def _check_dig(port: int, owner: str) -> None:
    dig = shutil.which("dig")
    if dig is None:
        raise SystemExit("dig is not installed")
    text = subprocess.check_output(
        [dig, "+time=2", "+tries=1", "@127.0.0.1", "-p",
         str(port), owner, "TXT"],
        text=True,
    )
    if "ES384" not in text:
        raise SystemExit(f"dig did not show ES384:\n{text}")
    print(text)


def _verify(cert: dict, strings: list[str]) -> None:
    if strings[0] != "ES384":
        raise SystemExit(f"TXT algorithm is {strings[0]!r}")
    if len(strings) != 2:
        raise SystemExit(f"TXT should be two strings, got {strings!r}")
    public_key = load_der_public_key(base64.b64decode(strings[1], validate=True))
    if public_key.curve.name != "secp384r1":
        raise SystemExit(f"published key is {public_key.curve.name}")
    signed = dict(cert)
    signature = base64.b64decode(signed.pop("sig"), validate=True)
    if len(signature) != 96:
        raise SystemExit(f"sig decoded to {len(signature)} bytes, want 96")
    der = encode_dss_signature(
        int.from_bytes(signature[:48], "big"),
        int.from_bytes(signature[48:], "big"),
    )
    try:
        public_key.verify(der, canonicalize(signed), ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as exc:
        raise SystemExit("signature did not verify against the TXT key") from exc


def _wait_gone(port: int, owner: str, expiry: int) -> None:
    deadline = max(expiry, int(time.time())) + 15
    while time.time() < deadline:
        if time.time() + 0.2 < expiry:
            time.sleep(0.5)
            continue
        try:
            gone = _nxdomain(port, owner)
        except Exception:
            time.sleep(0.5)
            continue
        if gone:
            return
        time.sleep(0.5)
    raise SystemExit(f"TXT for {owner} was still present after expiry\n{_logs()}")


def _nxdomain(port: int, owner: str) -> bool:
    query = dns.message.make_query(dns.name.from_text(owner), dns.rdatatype.TXT)
    response = dns.query.udp(query, "127.0.0.1", port=port, timeout=2)
    return response.rcode() == dns.rcode.NXDOMAIN


def _logs() -> str:
    try:
        return subprocess.check_output(["docker", "logs", NAME], text=True, stderr=subprocess.STDOUT)
    except Exception as exc:
        return f"(no logs: {exc})"


def _remove() -> None:
    subprocess.run(["docker", "rm", "-f", NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["docker", "rm", "-f", STUB_NAME],
                   stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL,
                   check=False)
    subprocess.run(["docker", "network", "rm", NET], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def _start_stub() -> None:
    """A JSON DoH stand-in on the test network. It reports a secure DS."""

    script = ("from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n"
              "import json, urllib.parse\n"
              "class Handler(BaseHTTPRequestHandler):\n"
              "    def do_GET(self):\n"
              "        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)\n"
              "        name = (query.get('name') or ['example'])[0]\n"
              "        kind = (query.get('type') or ['A'])[0]\n"
              "        shown = name if name.endswith('.') else name + '.'\n"
              "        answer = []\n"
              "        if kind == 'DS':\n"
              "            answer = [{'name': shown, 'type': 43, 'typename': 'DS', 'data': '1 13 2 AA'}]\n"
              "        raw = json.dumps({'Status': 0, 'AD': True, 'Answer': answer}).encode()\n"
              "        self.send_response(200)\n"
              "        self.send_header('Content-Type', 'application/json')\n"
              "        self.send_header('Content-Length', str(len(raw)))\n"
              "        self.end_headers()\n"
              "        self.wfile.write(raw)\n"
              "    def log_message(self, *args):\n"
              "        return\n"
              f"ThreadingHTTPServer(('0.0.0.0', {STUB_PORT}), Handler).serve_forever()\n")
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            STUB_NAME,
            "--network",
            NET,
            "--ip",
            STUB_IP,
            "--read-only",
            "--entrypoint",
            "python3",
            IMAGE,
            "-c",
            script,
        ],
        check=True,
    )


def _public_has_secure_ds(name: str) -> bool:
    try:
        message = fetch(DOH, name, "DS", timeout=15)
        require_secure_ds(message, name)
    except (DohUnavailable, Insecure):
        return False
    return True


def _real_lookup_inside() -> None:
    """The container itself asks the public JSON DoH API."""

    script = ("import json\n"
              "from cert_issuer.doh import DohUnavailable, Insecure, fetch, require_secure_ds\n"
              "try:\n"
              f"    missing = fetch({DOH!r}, {MISSING!r}, 'DS', timeout=15)\n"
              "    try:\n"
              f"        require_secure_ds(missing, {MISSING!r})\n"
              "        print('MISSING ACCEPT')\n"
              "    except Insecure:\n"
              "        print('MISSING REJECT')\n"
              f"    iana = fetch({DOH!r}, {DOMAIN!r}, 'DS', timeout=15)\n"
              "    kinds = [item.get('typename') for item in iana.get('Answer') or []]\n"
              "    print('IANA', json.dumps({'AD': iana.get('AD'), 'Status': iana.get('Status'), 'types': kinds}))\n"
              "except DohUnavailable as exc:\n"
              "    print('UNAVAILABLE', exc)\n")
    result = subprocess.run(
        ["docker", "exec", NAME, "python3", "-c", script],
        text=True,
        capture_output=True,
        check=False,
    )
    text = result.stdout + result.stderr
    if "MISSING REJECT" not in text or "IANA" not in text:
        raise SystemExit(f"real DS lookup inside the container failed:\n{text}")
    if "UNAVAILABLE" in text:
        raise SystemExit(f"real DS lookup did not complete:\n{text}")


def _expect_bad_domain(port: int) -> None:
    for domain, needle in (("xn--zz", "decode"), ("xn--qei9934e", "canonical")):
        status, body = post_json(
            f"http://127.0.0.1:{port}/v1/certs",
            {"payload": {
                "domain": domain,
                "until": UNTIL,
                "cert": ["age_18-20"]
            }},
            timeout=10,
        )
        if status != 400 or not isinstance(body, dict) or body.get("error") != "bad_domain":
            raise SystemExit(f"bad domain {domain} was not refused: {status} {body!r}")
        if needle not in body.get("message", ""):
            raise SystemExit(f"bad domain message for {domain} was {body!r}")


def _expect_error(port: int, domain: str, error: str) -> None:
    status, body = post_json(
        f"http://127.0.0.1:{port}/v1/certs",
        {"payload": {
            "domain": domain,
            "until": UNTIL,
            "cert": ["age_18-20"],
            "permit": ["*"]
        }},
        timeout=20,
    )
    if status != 400 or not isinstance(body, dict) or body.get("error") != error:
        raise SystemExit(f"expected {error} for {domain}: {status} {body!r}\n{_logs()}")


def _expect_refresh_refused(port: int, cert: dict) -> None:
    user_key = generate("user.example", int(time.time()))
    status, body = post_json(
        f"http://127.0.0.1:{port}/v1/certs/refresh",
        {
            "cert": cert,
            "pubkey": user_key,
            "sig": "AAAA"
        },
        timeout=20,
    )
    if 300 <= status < 400:
        raise SystemExit(f"refresh answered with a redirect: {status} {body!r}")
    if status != 400 or not isinstance(body, dict) or body.get("error") != "cert_key_invalid":
        raise SystemExit(f"refresh was not refused: {status} {body!r}\n{_logs()}")


if __name__ == "__main__":
    main()
