#!/usr/bin/env python3
"""Run the container, sign a cert, check the TXT, then watch it expire.

The signature check uses the SPKI from Knot, not a key the issuer kept.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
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

from cert_issuer.issue import api_url, full_key_name  # noqa: E402
from cert_issuer.jcs import canonicalize  # noqa: E402
from cert_issuer.names import verify  # noqa: E402

IMAGE = os.environ.get("IMAGE", "is-this-you-cert-issuer:ci")
NAME = os.environ.get("CONTAINER", "ity-cert-issuer-ci")
NET = "ity-ci-axfr"
ISSUER_IP = "172.29.40.10"
NOTIFY_IP = "172.29.40.20"
ISSUER = "example.com"
SERVER_ID = "iss1"
ZONE = f"{SERVER_ID}.{ISSUER}"
LIFETIME = 25


def main() -> None:
    logs = ""
    try:
        _remove()
        _run()
        http_port, dns_port = _ports()
        _wait_health(http_port)
        _check_axfr()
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
        for cert, full in certs:
            _wait_gone(dns_port, full, cert["expiry"])
    except Exception:
        logs = _logs()
        raise
    finally:
        if logs:
            print(logs, file=sys.stderr)
        _remove()


def _run() -> None:
    subprocess.run(["docker", "network", "rm", NET], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["docker", "network", "create", "--subnet", "172.29.40.0/24", NET], check=True)
    subprocess.run(
        [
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
            "--network",
            NET,
            "--ip",
            ISSUER_IP,
            IMAGE,
        ],
        check=True,
    )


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
            "cert:": ["age"],
            "permit:": ["*"],
            "req:": "live",
        },
    }
    if api is not None:
        payload["api"] = api
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/certs",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            body = json.loads(response.read().decode("utf-8"))
            if response.status != 201:
                raise SystemExit(f"unexpected status {response.status}: {body}")
            return body
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"POST failed: {exc.code} {exc.read()!r}\n{_logs()}") from exc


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
    if cert["payload"].get("cert:") != ["age"] or "until" in cert["payload"]:
        raise SystemExit("payload was not copied")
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
    subprocess.run(["docker", "network", "rm", NET], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


if __name__ == "__main__":
    main()
