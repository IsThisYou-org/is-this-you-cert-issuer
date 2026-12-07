#!/usr/bin/env python3
"""Run the container, sign a cert, check the TXT, then watch the grace end.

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
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_private_key, load_der_public_key

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cert_issuer.client import post_json  # noqa: E402
from cert_issuer.issue import api_url, expired_key_name, full_key_name  # noqa: E402
from cert_issuer.jcs import canonicalize  # noqa: E402
from cert_issuer.names import generate, verify  # noqa: E402

IMAGE = os.environ.get("IMAGE", "is-this-you-cert-issuer:ci")
NAME = os.environ.get("CONTAINER", "ity-cert-issuer-ci")
NET = "ity-ci-axfr"
ISSUER_IP = "172.29.40.10"
NOTIFY_IP = "172.29.40.20"
ISSUER = "example.com"
SERVER_ID = "iss1"
ZONE = f"{SERVER_ID}.{ISSUER}"
LIFETIME = 25
# Long enough that the exp- name is still published when the checks start. The default is 30 days.
GRACE = 120
DOMAIN = "iana.org"
UNSIGNED = "wikipedia.org"
HANDSHAKE = "james.webmail"
UNTIL = 0


def main() -> None:
    global UNTIL
    UNTIL = int(time.time()) + 7200
    logs = ""
    try:
        _remove()
        _run()
        http_port, dns_port = _ports()
        _wait_health(http_port)
        _check_axfr()
        _expect_bad_domain(http_port)
        _expect_error(http_port, UNSIGNED, "domain_not_signed")
        certs = []
        posts = (
            ("ES384", None, DOMAIN),
            ("ES256", "api.example.com", DOMAIN),
            ("ES384", None, HANDSHAKE),
        )
        for alg, api, domain in posts:
            cert = _post(http_port, dns_port, alg, api, domain)
            _check_cert_shape(cert, api, domain)
            full = full_key_name(cert["pubkey"], cert["issuer"])
            strings = _wait_txt(dns_port, full)
            _check_dig(dns_port, full)
            _verify(cert, strings)
            certs.append((cert, full))
        _expect_refresh_refused(http_port, certs[0][0])
        _expect_revoke_refused(http_port, certs[0][0])
        for cert, full in certs:
            _moved_at_expiry(dns_port, full, expired_key_name(cert["pubkey"], cert["issuer"]), cert["expiry"])
        for cert, _full in certs:
            _wait_gone(dns_port, expired_key_name(cert["pubkey"], cert["issuer"]), cert["expiry"] + GRACE)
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
        f"REFRESH_GRACE={GRACE}",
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
    ]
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


def _post(port: int, dns_port: int, alg: str, api: str | None, domain: str) -> dict:
    payload = {
        "alg": alg,
        "lifetime": LIFETIME,
        "payload": {
            "domain": domain,
            "until": UNTIL,
            "cert": ["age_18-20"],
            "permit": ["*"],
        },
    }
    if api is not None:
        payload["api"] = api
    status, body = post_json(f"http://127.0.0.1:{port}/v1/certs", payload, timeout=50)
    if 300 <= status < 400:
        raise SystemExit(f"redirect is a failed refresh: {status} {body!r}")
    if status != 201:
        raise SystemExit(f"POST failed: {status} {body!r}\n{_logs()}")
    if not isinstance(body, dict) or not isinstance(body.get("cert"), dict) or not body.get("key"):
        raise SystemExit(f"POST body was not a cert and key: {body!r}")
    cert = body["cert"]
    full = full_key_name(cert["pubkey"], cert["issuer"])
    try:
        already = _txt(dns_port, full)
    except Exception:
        already = None
    if already is not None:
        raise SystemExit(f"key {full} was published before ack")
    _ack(port, cert, body["key"])
    return cert


def _ack(port: int, cert: dict, key_b64: str) -> None:
    private = load_der_private_key(base64.b64decode(key_b64), password=None)
    body = {"cert": cert}
    der = private.sign(canonicalize(body), ec.ECDSA(hashes.SHA384()))
    part_r, part_s = decode_dss_signature(der)
    raw = part_r.to_bytes(48, "big") + part_s.to_bytes(48, "big")
    body["sig"] = base64.b64encode(raw).decode("ascii")
    status, acked = post_json(f"http://127.0.0.1:{port}/v1/certs/ack", body, timeout=20)
    if 300 <= status < 400:
        raise SystemExit(f"ack answered with a redirect: {status} {acked!r}")
    if status != 200 or not isinstance(acked, dict) or acked.get("pubkey") != cert["pubkey"]:
        raise SystemExit(f"ack failed: {status} {acked!r}\n{_logs()}")


def _check_cert_shape(cert: dict, api: str | None, domain: str) -> None:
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
    if payload.get("domain") != domain or payload.get("until") != UNTIL:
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


def _moved_at_expiry(port: int, owner: str, grace_name: str, expiry: int) -> None:
    """After expiry the cert name is NXDOMAIN and the exp- name has the TXT."""

    while time.time() + 0.2 < expiry:
        time.sleep(0.2)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            live_gone = _nxdomain(port, owner)
            moved = _txt(port, grace_name)
        except Exception:
            time.sleep(0.3)
            continue
        if live_gone and moved is not None:
            return
        time.sleep(0.3)
    raise SystemExit(f"TXT for {owner} was not moved to {grace_name} at expiry\n{_logs()}")


def _wait_gone(port: int, owner: str, delete_at: int) -> None:
    deadline = max(delete_at, int(time.time())) + 15
    while time.time() < deadline:
        if time.time() + 0.2 < delete_at:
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
    raise SystemExit(f"TXT for {owner} was still present after the refresh grace\n{_logs()}")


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
        timeout=50,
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
        timeout=50,
    )
    if 300 <= status < 400:
        raise SystemExit(f"refresh answered with a redirect: {status} {body!r}")
    if status != 400 or not isinstance(body, dict) or body.get("error") != "cert_key_invalid":
        raise SystemExit(f"refresh was not refused: {status} {body!r}\n{_logs()}")


def _expect_revoke_refused(port: int, cert: dict) -> None:
    user_key = generate("user.example", int(time.time()))
    status, body = post_json(
        f"http://127.0.0.1:{port}/v1/certs/revoke",
        {
            "cert": cert,
            "pubkey": user_key,
            "sig": "AAAA"
        },
        timeout=50,
    )
    if 300 <= status < 400:
        raise SystemExit(f"revoke answered with a redirect: {status} {body!r}")
    if status != 400 or not isinstance(body, dict) or body.get("error") != "cert_key_invalid":
        raise SystemExit(f"revoke was not refused: {status} {body!r}\n{_logs()}")


if __name__ == "__main__":
    main()
