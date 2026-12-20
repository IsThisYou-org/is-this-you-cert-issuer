#!/usr/bin/env python3
"""Run the container, sign a cert, check the TXT, then watch the grace end.

The signature check uses the SPKI from Knot, not a key the issuer kept.
The container config omits ``alg``, so the cert is ES256.
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cert_issuer.client import post_json  # noqa: E402
from cert_issuer.issue import api_url, full_key_name  # noqa: E402
from cert_issuer.jcs import canonicalize  # noqa: E402
from cert_issuer.names import generate, verify  # noqa: E402
from cert_issuer.record import ALGORITHMS  # noqa: E402

_ALG = ALGORITHMS["ES256"]

IMAGE = os.environ.get("IMAGE", "is-this-you-cert-issuer:ci")
NAME = os.environ.get("CONTAINER", "ity-cert-issuer-ci")
DATA: Path | None = None
NET = "ity-ci-axfr"
ISSUER_IP = "172.29.40.10"
NOTIFY_IP = "172.29.40.20"
ISSUER = "example.com"
SERVER_ID = "iss1"
ZONE = f"{SERVER_ID}.{ISSUER}"
NAMESERVERS = ("ns1.example.net", "ns2.example.net")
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
        public_port, operator_port, dns_port = _ports()
        _wait_health(public_port)
        _wait_health(operator_port)
        _check_nameservers(dns_port)
        _check_axfr()
        _expect_sign_refused(public_port)
        _expect_bad_domain(operator_port)
        _expect_login_needs_permit(operator_port)
        _expect_error(operator_port, UNSIGNED, "domain_not_signed")
        _expect_client_api_rejected(operator_port)
        signed_certs = []
        for domain in (DOMAIN, HANDSHAKE):
            cert = _post(operator_port, dns_port, domain)
            _check_cert_shape(cert, domain)
            signed_certs.append(cert)
        _expect_ack_needs_domain_key(public_port, signed_certs[0])
        _expect_refresh_refused(public_port, signed_certs[0])
        _expect_revoke_refused(public_port, signed_certs[0])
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
        # Loopback only, so this test can call the operator port.
        # Production must not publish 8081.
        "-p",
        "127.0.0.1::8081",
        "-p",
        "127.0.0.1::53/tcp",
        "-p",
        "127.0.0.1::53/udp",
        "-e",
        "SYSLOG_STDOUT=Y",
        "-v",
        f"{_data_dir()}:/opt/data",
        "--network",
        NET,
        "--ip",
        ISSUER_IP,
        IMAGE,
    ]
    subprocess.run(command, check=True)


def _check_nameservers(port: int) -> None:
    """The created zone publishes the configured NS set and no in-zone glue."""

    soa = _answers(port, ZONE, dns.rdatatype.SOA)
    if len(soa) != 1:
        raise SystemExit(f"SOA count was {len(soa)}")
    mname = soa[0].mname.to_text().rstrip(".")
    if mname != NAMESERVERS[0]:
        raise SystemExit(f"SOA primary nameserver was {mname}")
    contact = soa[0].rname.to_text().rstrip(".")
    if contact != f"hostmaster.{ZONE}":
        raise SystemExit(f"SOA contact was {contact}")
    found = sorted(item.target.to_text().rstrip(".") for item in _answers(port, ZONE, dns.rdatatype.NS))
    if found != sorted(NAMESERVERS):
        raise SystemExit(f"NS records were {found}")
    glue = f"ns1.{ZONE}"
    if not _nxdomain(port, glue):
        raise SystemExit(f"{glue} was published")


def _answers(port: int, owner: str, rdtype):
    query = dns.message.make_query(owner, rdtype)
    response = dns.query.udp(query, "127.0.0.1", port=port, timeout=2)
    if response.rcode() != dns.rcode.NOERROR:
        raise RuntimeError(dns.rcode.to_text(response.rcode()))
    found = []
    for rrset in response.answer:
        if rrset.rdtype == rdtype:
            found.extend(rrset)
    if not found:
        raise RuntimeError(f"no {dns.rdatatype.to_text(rdtype)} for {owner}")
    return found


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


def _ports() -> tuple[int, int, int]:
    return _one_port("8080/tcp"), _one_port("8081/tcp"), _one_port("53/udp")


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


def _issuer_post(url: str, payload: dict, timeout: float):
    """POST, and try again when the DNSSEC lookup did not finish.

    A slow resolver read is ``lookup_unavailable``. One timeout is not
    a verdict on the domain.
    """

    status, body = 503, None
    for _attempt in range(3):
        status, body = post_json(url, payload, timeout=timeout)
        slow = status == 503 and isinstance(body, dict) and body.get("error") == "lookup_unavailable"
        # 500 is a worker killed mid-walk. The next try is a new worker.
        if not slow and status != 500:
            return status, body
        time.sleep(1)
    return status, body


def _post(port: int, dns_port: int, domain: str):
    payload = {
        "lifetime": LIFETIME,
        "payload": {
            "domain": domain,
            "until": UNTIL,
            "cert": ["age_18-20"],
            "permit": ["example.com", "*.example.com"],
        },
    }
    status, body = _issuer_post(f"http://127.0.0.1:{port}/v1/sign", payload, 140)
    if 300 <= status < 400:
        raise SystemExit(f"redirect is a failed refresh: {status} {body!r}")
    if status != 201:
        raise SystemExit(f"POST failed: {status} {body!r}\n{_logs()}")
    if not isinstance(body, dict) or "key" in body or "sig" not in body:
        raise SystemExit(f"POST body was not a signed cert: {body!r}")
    full = full_key_name(body["pubkey"], body["issuer"])
    try:
        already = _txt(dns_port, full)
    except Exception:
        already = None
    if already is not None:
        raise SystemExit(f"key {full} was published before ack")
    return body


def _expect_client_api_rejected(port: int) -> None:
    status, body = _issuer_post(
        f"http://127.0.0.1:{port}/v1/sign",
        {
            "api": "other.example",
            "lifetime": LIFETIME,
            "payload": {
                "domain": DOMAIN,
                "until": UNTIL,
                "cert": ["age_18-20"],
                "permit": ["example.com", "*.example.com"],
            },
        },
        40,
    )
    if status != 400 or not isinstance(body, dict) or body.get("error") != "bad_request":
        raise SystemExit(f"client api was not rejected: {status} {body!r}\n{_logs()}")
    if body.get("message") != "api is not a field of this request":
        raise SystemExit(f"client api message was wrong: {body!r}")


def _phone(cert: dict, payload: dict) -> dict:
    now = int(time.time())
    return {
        "pubkey": generate("user.example", now),
        "issuer": cert["payload"]["domain"],
        "start": now,
        "expiry": now + 60,
        "payload": payload,
        "sig": "AAAA",
    }


def _expect_ack_needs_domain_key(port: int, cert: dict) -> None:
    status, body = _issuer_post(
        f"http://127.0.0.1:{port}/v1/ack",
        _phone(cert, {
            "action": "ack",
            "cert": cert
        }),
        140,
    )
    if 300 <= status < 400:
        raise SystemExit(f"ack answered with a redirect: {status} {body!r}")
    if status != 400 or not isinstance(body, dict) or body.get("error") != "user_key_not_signed":
        raise SystemExit(f"ack was not refused: {status} {body!r}\n{_logs()}")


def _check_cert_shape(cert: dict, domain: str) -> None:
    if "alg" in cert or "lifetime" in cert or "until" in cert or "reqid" in cert or "key" in cert or "sig" not in cert:
        raise SystemExit(f"cert fields are wrong: {sorted(cert)}")
    if cert.get("issuer") != ISSUER or cert.get("api") != "shop":
        raise SystemExit(f"issuer fields are wrong: {cert.get('issuer')} {cert.get('api')}")
    if api_url(cert["api"], ISSUER) != f"https://shop.{ISSUER}":
        raise SystemExit(f"api URL was not https://shop.{ISSUER}: {api_url(cert['api'], ISSUER)}")
    if cert["expiry"] - cert["start"] != LIFETIME:
        raise SystemExit("lifetime was not applied to expiry")
    payload = cert.get("payload")
    if not isinstance(payload, dict):
        raise SystemExit("payload was not copied")
    if payload.get("domain") != domain or payload.get("until") != UNTIL:
        raise SystemExit(f"domain and until were not copied: {payload}")
    if payload.get("cert") != ["age_18-20"] or payload.get("permit") != ["example.com", "*.example.com"
                                                                         ] or "req" in payload:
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
    if _ALG.name not in text:
        raise SystemExit(f"dig did not show {_ALG.name}:\n{text}")
    print(text)


def _verify(cert: dict, strings: list[str]) -> None:
    if strings[0] != _ALG.name:
        raise SystemExit(f"TXT algorithm is {strings[0]!r}")
    if len(strings) != 2:
        raise SystemExit(f"TXT should be two strings, got {strings!r}")
    public_key = load_der_public_key(base64.b64decode(strings[1], validate=True))
    if public_key.curve.name != _ALG.curve.name:
        raise SystemExit(f"published key is {public_key.curve.name}")
    signed = dict(cert)
    signature = base64.b64decode(signed.pop("sig"), validate=True)
    if len(signature) != _ALG.size * 2:
        raise SystemExit(f"sig decoded to {len(signature)} bytes, want {_ALG.size * 2}")
    der = encode_dss_signature(
        int.from_bytes(signature[:_ALG.size], "big"),
        int.from_bytes(signature[_ALG.size:], "big"),
    )
    try:
        public_key.verify(der, canonicalize(signed), ec.ECDSA(_ALG.hash()))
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


def _data_dir() -> Path:
    global DATA
    DATA = Path(tempfile.mkdtemp(prefix="ity-ci-"))
    etc = DATA / "etc"
    etc.mkdir()
    (etc / "config.yaml").write_text(
        "\n".join([
            f"issuer: {ISSUER}",
            f"server_id: {SERVER_ID}",
            "api: https://shop.example.com",
            "nameservers:",
            *(f"  - {name}" for name in NAMESERVERS),
            "min_lifetime: 1",
            f"refresh_grace: {GRACE}",
            "notify:",
            f"  - {NOTIFY_IP}:5353",
            "allow_transfer:",
            f"  - {ISSUER_IP}",
            "",
        ]),
        encoding="utf-8",
    )
    return DATA


def _remove() -> None:
    subprocess.run(["docker", "rm", "-f", NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    subprocess.run(["docker", "network", "rm", NET], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if DATA is not None:
        shutil.rmtree(DATA, ignore_errors=True)


def _expect_sign_refused(port: int) -> None:
    status, body = post_json(
        f"http://127.0.0.1:{port}/v1/sign",
        {"payload": {
            "domain": DOMAIN,
            "until": UNTIL,
            "cert": ["age_18-20"]
        }},
        timeout=10,
    )
    if status != 404 or not isinstance(body, dict) or body.get("error") != "not_found":
        raise SystemExit(f"sign on the public port was not refused: {status} {body!r}\n{_logs()}")


def _expect_bad_domain(port: int) -> None:
    for domain, needle in (("xn--zz", "decode"), ("xn--qei9934e", "canonical")):
        status, body = _issuer_post(
            f"http://127.0.0.1:{port}/v1/sign",
            {"payload": {
                "domain": domain,
                "until": UNTIL,
                "cert": ["age_18-20"]
            }},
            10,
        )
        if status != 400 or not isinstance(body, dict) or body.get("error") != "bad_domain":
            raise SystemExit(f"bad domain {domain} was not refused: {status} {body!r}")
        if needle not in body.get("message", ""):
            raise SystemExit(f"bad domain message for {domain} was {body!r}")


def _expect_login_needs_permit(port: int) -> None:
    for kind in ("login", "2fa"):
        status, body = _issuer_post(
            f"http://127.0.0.1:{port}/v1/sign",
            {"payload": {
                "domain": DOMAIN,
                "until": UNTIL,
                "cert": [kind]
            }},
            10,
        )
        if status != 400 or not isinstance(body, dict) or body.get("error") != "missing_permit":
            raise SystemExit(f"{kind} without permit was not refused: {status} {body!r}")
        if "permit" not in body.get("message", ""):
            raise SystemExit(f"{kind} without permit message was {body!r}")

        status, body = _issuer_post(
            f"http://127.0.0.1:{port}/v1/sign",
            {"payload": {
                "domain": DOMAIN,
                "until": UNTIL,
                "cert": [kind],
                "permit": []
            }},
            10,
        )
        if status != 400 or not isinstance(body, dict) or body.get("error") != "bad_request":
            raise SystemExit(f"{kind} with empty permit was not refused: {status} {body!r}")
        if "permit" not in body.get("message", ""):
            raise SystemExit(f"{kind} with empty permit message was {body!r}")

        status, body = _issuer_post(
            f"http://127.0.0.1:{port}/v1/sign",
            {
                "payload": {
                    "domain": DOMAIN,
                    "until": UNTIL,
                    "cert": [kind],
                    "permit": ["example.com", "*.example.com"]
                }
            },
            140,
        )
        if status != 201 or not isinstance(body, dict) or body.get("payload", {}).get("cert") != [kind]:
            raise SystemExit(f"{kind} with permit was not issued: {status} {body!r}\n{_logs()}")
        if body["payload"].get("permit") != ["example.com", "*.example.com"]:
            raise SystemExit(f"{kind} permit was not copied: {body!r}")


def _expect_error(port: int, domain: str, error: str) -> None:
    status, body = _issuer_post(
        f"http://127.0.0.1:{port}/v1/sign",
        {
            "payload": {
                "domain": domain,
                "until": UNTIL,
                "cert": ["age_18-20"],
                "permit": ["example.com", "*.example.com"]
            }
        },
        140,
    )
    if status != 400 or not isinstance(body, dict) or body.get("error") != error:
        raise SystemExit(f"expected {error} for {domain}: {status} {body!r}\n{_logs()}")


def _expect_refresh_refused(port: int, cert: dict) -> None:
    status, body = _issuer_post(
        f"http://127.0.0.1:{port}/v1/refresh",
        _phone(cert, {
            "action": "refresh",
            "cert": cert
        }),
        140,
    )
    if 300 <= status < 400:
        raise SystemExit(f"refresh answered with a redirect: {status} {body!r}")
    if status != 400 or not isinstance(body, dict) or body.get("error") != "user_key_not_signed":
        raise SystemExit(f"refresh was not refused: {status} {body!r}\n{_logs()}")


def _expect_revoke_refused(port: int, cert: dict) -> None:
    status, body = _issuer_post(
        f"http://127.0.0.1:{port}/v1/revoke",
        _phone(cert, {
            "action": "revoke",
            "cert": cert
        }),
        140,
    )
    if 300 <= status < 400:
        raise SystemExit(f"revoke answered with a redirect: {status} {body!r}")
    if status != 400 or not isinstance(body, dict) or body.get("error") != "user_key_not_signed":
        raise SystemExit(f"revoke was not refused: {status} {body!r}\n{_logs()}")


if __name__ == "__main__":
    main()
