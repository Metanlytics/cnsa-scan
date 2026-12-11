#!/usr/bin/env python3
"""
cnsa_scan.py - Post-quantum cryptography readiness scanner.

Finds endpoints, scans TLS, SSH, certificate files, source code and AWS,
then rates every finding against NSA CNSA 2.0 / CNSA 1.0 and writes:

    report.html     human report, mapped to the NSA "Immediate Actions" steps
    cbom.json       CycloneDX 1.6 cryptographic bill of materials
    inventory.csv   one row per crypto asset, with an empty Owner column
    findings.csv    one row per finding, with severity and fix

Only scan systems you own or have written permission to scan.

Python 3.9+. Needs: cryptography. Optional: boto3 (for --aws).
For post-quantum TLS tests, the openssl binary must be OpenSSL 3.5 or newer.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import csv
import datetime as dt
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
except ImportError:  # pragma: no cover
    sys.exit("Missing dependency: pip install cryptography")

VERSION = "1.0.0"
NOW = dt.datetime.now(dt.timezone.utc)


class RateLimiter:
    """At most `rate` new connections per second, shared by every thread. A scan that arrives as a burst
    looks like the automated attacks defenders are now told to block, so --rate lets you slow it down."""
    def __init__(self, rate: float | None = None) -> None:
        self.lock = threading.Lock()
        self.next = 0.0
        self.set(rate)

    def set(self, rate: float | None) -> None:
        self.rate = rate if rate and rate > 0 else None
        self.interval = 1.0 / self.rate if self.rate else 0.0

    def wait(self) -> None:
        if not self.interval:
            return
        with self.lock:
            now = time.monotonic()
            slot = max(now, self.next)
            self.next = slot + self.interval
        if slot > now:
            time.sleep(slot - now)


RATE = RateLimiter()

# --------------------------------------------------------------------------
# Rating model
# --------------------------------------------------------------------------
# status   label                          severity   score
STATUS = {
    "pass":    ("CNSA 2.0 (quantum safe)",     "pass",     100),
    "pq":      ("PQC, not CNSA 2.0 params",    "low",       80),
    "interim": ("CNSA 1.0 (not quantum safe)", "medium",    50),
    "weak":    ("Not approved",                "high",      20),
    "broken":  ("Broken / deprecated",         "critical",   0),
    "info":    ("Info",                        "info",    None),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "pass": 5}
STATUS_RANK = {"broken": 0, "weak": 1, "interim": 2, "pq": 3, "pass": 4, "info": 5}

NSA_STEPS = {
    1: "Inventory where cryptography is used",
    2: "Move TLS to TLS 1.3 with approved profiles",
    3: "Stand up PQC CAs and roots of trust",
    4: "Replace or reconfigure certificates, PKI, code signing",
    5: "Update and upgrade software and firmware to enable PQC",
    6: "Triage non-upgradable systems, detect weak crypto",
}

# Longest life a machine credential should have before it is flagged. Applies to certificates
# you issue yourself (not publicly trusted ones) and to AWS access keys.
MAX_PRIVATE_CERT_DAYS = 90
MAX_ACCESS_KEY_DAYS = 90


# --------------------------------------------------------------------------
# Gaps nobody can close today, because public CAs and browsers have not
# shipped the pieces. Reported apart from findings so they do not read as
# "fix this", which is what sends people hunting for a setting to change.
# --------------------------------------------------------------------------
SCT_OID = "1.3.6.1.4.1.11129.2.4.2"   # embedded Certificate Transparency timestamps

PUBLIC_CA_HINTS = ("let's encrypt", "isrg", "internet security research group",
                   "digicert", "sectigo", "globalsign", "google trust services",
                   "amazon", "identrust", "entrust", "zerossl", "buypass", "ssl.com", "certum",
                   "godaddy", "comodo", "rapidssl", "thawte", "geotrust", "actalis", "harica",
                   "trustwave", "quovadis", "cloudflare", "microsoft", "apple public")

BLOCK_PUBLIC_CERT = (
    "No publicly trusted CA issues ML-DSA certificates. The CA/Browser Forum has not adopted a "
    "ballot permitting them (SC-106 was closed unmerged on 2026-10-21) and no browser verifies "
    "them. P-384 with SHA-384 is the ceiling the public ecosystem offers today."
)
BLOCK_PUBLIC_CA_CHAIN = (
    "This certificate belongs to a public certificate authority, not to you. Only the CA can change "
    "its own key and signature algorithm, and none can move to ML-DSA before the CA/Browser Forum "
    "permits it. It is in the inventory because it is part of your chain, not because it is yours to fix."
)
BLOCK_BROWSER_KEM = (
    "Browsers offer X25519MLKEM768 and nothing larger. A browser-facing endpoint cannot "
    "negotiate the CNSA 2.0 group however it is configured, because no client asks for it."
)


def worst(*statuses: str) -> str:
    vals = [s for s in statuses if s and s != "info"]
    return min(vals, key=lambda s: STATUS_RANK[s]) if vals else "info"


@dataclass
class Finding:
    severity: str
    nsa_step: int
    category: str
    asset: str
    title: str
    detail: str
    fix: str
    source: str = ""
    blocked: str = ""   # why no action is available today; empty means actionable


@dataclass
class Asset:
    kind: str          # tls-endpoint, ssh-endpoint, certificate, code-usage, aws-resource
    location: str
    summary: str
    status: str
    source: str = ""
    extra: dict = field(default_factory=dict)


class Results:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.assets: list[Asset] = []
        self.algorithms: dict[str, dict] = {}   # for the CBOM
        self.notes: list[str] = []
        self.coverage: list[tuple[str, str, dict]] = []

    def add_finding(self, **kw) -> None:
        self.findings.append(Finding(**kw))

    def add_alg(self, name: str, primitive: str, status: str, location: str = "", line: int | None = None) -> str:
        ref = "alg-" + re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").lower()
        a = self.algorithms.setdefault(ref, {"name": name, "primitive": primitive, "status": status, "occ": []})
        if location and len(a["occ"]) < 50:
            occ = {"location": location}
            if line:
                occ["line"] = line
            if occ not in a["occ"]:
                a["occ"].append(occ)
        return ref


# --------------------------------------------------------------------------
# Algorithm rules (CNSA 2.0 / CNSA 1.0, per NSA PP-26-4956 appendix)
# --------------------------------------------------------------------------
TLS_GROUPS = {
    # name: (status, primitive, is_pq)
    "SecP384r1MLKEM1024": ("pass", "kem", True),
    "MLKEM1024":          ("pass", "kem", True),
    "X25519MLKEM768":     ("pq", "kem", True),
    "SecP256r1MLKEM768":  ("pq", "kem", True),
    "MLKEM768":           ("pq", "kem", True),
    "MLKEM512":           ("pq", "kem", True),
    "secp384r1":          ("interim", "key-agree", False),
    "secp521r1":          ("interim", "key-agree", False),
    "ffdhe3072":          ("interim", "key-agree", False),
    "ffdhe4096":          ("interim", "key-agree", False),
    "secp256r1":          ("weak", "key-agree", False),
    "x25519":             ("weak", "key-agree", False),
    "x448":               ("weak", "key-agree", False),
    "ffdhe2048":          ("broken", "key-agree", False),
}
PQ_GROUPS = [g for g, v in TLS_GROUPS.items() if v[2]]
CLASSIC_GROUPS = [g for g, v in TLS_GROUPS.items() if not v[2]]

TLS13_SUITES = {
    "TLS_AES_256_GCM_SHA384": "interim",       # AES-256 + SHA-384 is CNSA; quantum risk sits in the key exchange
    "TLS_AES_128_GCM_SHA256": "weak",
    "TLS_CHACHA20_POLY1305_SHA256": "weak",
}
TLS12_PROBES = [
    # (openssl cipher string, label, status)
    ("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384", "ECDHE + AES-256-GCM", "interim"),
    ("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256", "ECDHE + AES-128-GCM", "weak"),
    ("ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305", "ChaCha20-Poly1305", "weak"),
    ("AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA256:AES128-SHA256:AES256-SHA:AES128-SHA", "RSA key transport (no forward secrecy)", "broken"),
    ("ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES128-SHA", "CBC mode with SHA-1 MAC", "broken"),
    ("DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA", "3DES", "broken"),
]

SIG_OIDS = {
    "1.2.840.113549.1.1.4": ("md5WithRSA", "broken"),
    "1.2.840.113549.1.1.5": ("sha1WithRSA", "broken"),
    "1.2.840.113549.1.1.11": ("sha256WithRSA", "weak"),
    "1.2.840.113549.1.1.12": ("sha384WithRSA", "interim"),
    "1.2.840.113549.1.1.13": ("sha512WithRSA", "interim"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "interim"),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "broken"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "weak"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "interim"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "interim"),
    "1.3.101.112": ("Ed25519", "weak"),
    "1.3.101.113": ("Ed448", "weak"),
    "1.2.840.10040.4.3": ("dsa-with-SHA1", "broken"),
    "2.16.840.1.101.3.4.3.2": ("dsa-with-SHA256", "broken"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "pq"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "pq"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "pass"),
}
for _i in range(20, 32):
    SIG_OIDS[f"2.16.840.1.101.3.4.3.{_i}"] = ("SLH-DSA", "pq")

SPKI_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}


def classify_key(alg: str, size: int | None = None, curve: str | None = None) -> tuple[str, str]:
    """Return (status, label) for a public key."""
    a = (alg or "").upper()
    if a == "RSA":
        if size is None:
            return "weak", "RSA (size unknown)"
        if size < 2048:
            return "broken", f"RSA-{size}"
        if size < 3072:
            return "weak", f"RSA-{size}"
        return "interim", f"RSA-{size}"
    if a == "EC":
        c = (curve or "").lower()
        if c in ("secp384r1", "secp521r1", "p-384", "p-521", "ec_secp384r1", "ec_secp521r1"):
            return "interim", f"ECDSA {curve}"
        return "weak", f"ECDSA {curve or 'unknown curve'}"
    if a in ("ED25519", "ED448", "X25519", "X448"):
        return "weak", alg
    if a == "DSA":
        return "broken", f"DSA-{size}" if size else "DSA"
    if a.startswith("ML-DSA") or a.startswith("ML_DSA"):
        return ("pass" if a.endswith("87") else "pq"), alg.replace("_", "-")
    if a.startswith("SLH-DSA") or a.startswith("ML-KEM"):
        return "pq", alg
    return "weak", alg or "unknown"


# --------------------------------------------------------------------------
# Certificate parsing (shared by TLS, files, AWS)
# --------------------------------------------------------------------------
@dataclass
class CertInfo:
    subject: str
    issuer: str
    not_before: dt.datetime
    not_after: dt.datetime
    key_label: str
    key_status: str
    sig_label: str
    sig_status: str
    is_ca: bool
    self_signed: bool
    sha256: str
    public_ca: bool = False

    @property
    def status(self) -> str:
        return worst(self.key_status, self.sig_status)


def parse_cert(cert: x509.Certificate) -> CertInfo:
    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig_label, sig_status = SIG_OIDS.get(sig_oid, (f"OID {sig_oid}", "weak"))

    key_alg, size, curve = None, None, None
    try:
        pk = cert.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            key_alg, size = "RSA", pk.key_size
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            key_alg, curve = "EC", pk.curve.name
        elif isinstance(pk, ed25519.Ed25519PublicKey):
            key_alg = "Ed25519"
        elif isinstance(pk, ed448.Ed448PublicKey):
            key_alg = "Ed448"
        elif isinstance(pk, dsa.DSAPublicKey):
            key_alg, size = "DSA", pk.key_size
    except Exception:
        pass
    if key_alg is None:
        oid = getattr(cert, "public_key_algorithm_oid", None)
        key_alg = SPKI_OIDS.get(oid.dotted_string, f"OID {oid.dotted_string}") if oid else "unknown"
    key_status, key_label = classify_key(key_alg, size, curve)

    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        is_ca = False
    # Publicly trusted issuance: embedded CT timestamps (only public CAs log) or a known CA name.
    public_ca = False
    if cert.subject != cert.issuer:
        try:
            cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(SCT_OID))
            public_ca = True
        except Exception:
            iss = (cert.issuer.rfc4514_string() or "").lower()
            public_ca = any(h in iss for h in PUBLIC_CA_HINTS)

    nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
    na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    return CertInfo(
        subject=cert.subject.rfc4514_string() or "(empty)",
        issuer=cert.issuer.rfc4514_string() or "(empty)",
        not_before=nb, not_after=na,
        key_label=key_label, key_status=key_status,
        sig_label=sig_label, sig_status=sig_status,
        is_ca=is_ca, self_signed=cert.subject == cert.issuer,
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
        public_ca=public_ca,
    )


PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def load_certs(data: bytes) -> list[x509.Certificate]:
    out = []
    for block in PEM_RE.findall(data):
        try:
            out.append(x509.load_pem_x509_certificate(block))
        except Exception:
            pass
    if not out and not data.lstrip().startswith(b"-----"):
        try:
            out.append(x509.load_der_x509_certificate(data))
        except Exception:
            pass
    return out


def record_cert(res: Results, ci: CertInfo, location: str, source: str, role: str = "",
                public_chain: bool = False) -> None:
    step = 3 if (ci.is_ca and ci.self_signed) else 4
    kind = "Root CA" if (ci.is_ca and ci.self_signed) else ("CA" if ci.is_ca else (role or "Certificate"))
    # Nothing in a public chain above the leaf is the operator's to change. For the leaf, a weak key
    # is still theirs to fix (public CAs do issue P-384); only the last step to ML-DSA is blocked.
    public = ci.public_ca or public_chain
    if public and ci.is_ca:
        blocked = BLOCK_PUBLIC_CA_CHAIN
    elif public and ci.status == "interim":
        blocked = BLOCK_PUBLIC_CERT
    else:
        blocked = ""
    kref = res.add_alg(ci.key_label, "signature", ci.key_status, location)
    sref = res.add_alg(ci.sig_label, "signature", ci.sig_status, location)
    res.assets.append(Asset(
        kind="certificate", location=location, source=source, status=ci.status,
        summary=f"{kind}: {ci.subject} | key {ci.key_label} | sig {ci.sig_label} | expires {ci.not_after:%Y-%m-%d}",
        extra={"subject": ci.subject, "issuer": ci.issuer, "not_before": ci.not_before.isoformat(),
               "not_after": ci.not_after.isoformat(), "key_ref": kref, "sig_ref": sref, "sha256": ci.sha256,
               "role": kind, "blocked": blocked},
    ))
    if ci.status != "pass":
        sev = STATUS[ci.status][1]
        if blocked is BLOCK_PUBLIC_CA_CHAIN:
            fix = "Nothing to do. Track it only so you can see when your CA moves."
        elif blocked:
            fix = ("Nothing to change today. Keep renewal automatic so the CA's first ML-DSA certificate "
                   "installs itself. Where you control the clients too, issue your own instead: "
                   "`cnsa_scan.py init-ca --host <name>`.")
        elif public:
            # Theirs to sign, but the key type and digest are chosen when you ask for the certificate.
            fix = ("Reissue with ECDSA P-384 (or RSA-3072+) and SHA-384. Confirm your CA accepts a P-384 "
                   "end-entity key and that your client mix verifies it. No public CA issues ML-DSA yet, so "
                   "P-384/SHA-384 is as far as this certificate goes. If a platform manages it for you "
                   "(a CDN, a load balancer, a PaaS), the key type is theirs to pick: ask them, do not edit "
                   "the server config.")
        else:
            # A private CA: nothing here waits on browsers or the CA/Browser Forum.
            fix = ("You are the CA for this one, so CNSA 2.0 is available today. Issue ML-DSA-87 with "
                   "`cnsa_scan.py init-ca --dir <pki> --host <name>` wherever you control the clients as "
                   "well, and keep a P-384/SHA-384 certificate alongside it for clients that cannot verify "
                   "ML-DSA yet.")
            if step == 3:
                fix = ("Stand up an ML-DSA-87 root with `cnsa_scan.py init-ca`, and keep the existing root on "
                       "P-384 or RSA-3072 with SHA-384 until every client has moved. " + fix)
        res.add_finding(severity=sev, nsa_step=step, category="Certificate", asset=location, source=source,
                        title=f"{kind} uses {ci.key_label} / {ci.sig_label}",
                        detail=f"{ci.subject}; rating: {STATUS[ci.status][0]}", fix=fix, blocked=blocked)
    # A machine credential that lives for years stays usable for years after its key is stolen.
    # Public leaves are left alone: the CA/Browser Forum sets their lifetime and it is already
    # shrinking. CA certificates and certificates baked into firmware are long-lived on purpose.
    life = (ci.not_after - ci.not_before).days
    if (not ci.is_ca and not public and source != "binary" and life > MAX_PRIVATE_CERT_DAYS
            and ci.not_after > NOW):
        res.add_finding(severity="low", nsa_step=4, category="Certificate", asset=location, source=source,
                        title=f"Long-lived certificate: {life} days",
                        detail=f"{ci.subject}; valid {ci.not_before:%Y-%m-%d} to {ci.not_after:%Y-%m-%d}",
                        fix=(f"Issue it for {MAX_PRIVATE_CERT_DAYS} days or less and automate renewal (ACME, "
                             f"cert-manager, or `cnsa_scan.py init-ca --days {MAX_PRIVATE_CERT_DAYS}` from cron). "
                             "A stolen key stays usable until the certificate expires, so a shorter life closes "
                             "that window sooner."))
    days = (ci.not_after - NOW).days
    if days < 0:
        res.add_finding(severity="high", nsa_step=4, category="Certificate", asset=location, source=source,
                        title="Expired certificate", detail=f"{ci.subject} expired {ci.not_after:%Y-%m-%d}",
                        fix="Reissue now with approved algorithms and assign an owner.")
    elif days < 30:
        res.add_finding(severity="medium", nsa_step=4, category="Certificate", asset=location, source=source,
                        title="Certificate expires within 30 days",
                        detail=f"{ci.subject} expires {ci.not_after:%Y-%m-%d}",
                        fix="Use this renewal to move to P-384/SHA-384 (or ML-DSA-87 where supported).")


# --------------------------------------------------------------------------
# Targets and discovery
# --------------------------------------------------------------------------
STARTTLS_PORTS = {25: "smtp", 587: "smtp", 110: "pop3", 143: "imap", 21: "ftp",
                  5432: "postgres", 3306: "mysql", 389: "ldap", 5222: "xmpp"}
SCHEME_PORTS = {"https": 443, "tls": 443, "ssh": 22, "ldaps": 636, "imaps": 993, "pop3s": 995, "smtps": 465,
                "smtp": 25, "imap": 143, "pop3": 110, "ftp": 21, "postgres": 5432, "mysql": 3306,
                "ldap": 389, "xmpp": 5222}
SWEEP_PORTS = [443, 8443, 9443, 636, 993, 995, 465, 22, 25, 587, 5432, 3306]


@dataclass
class Target:
    host: str
    port: int
    proto: str          # tls | ssh
    starttls: str | None
    source: str

    @property
    def key(self) -> str:
        return f"{self.proto}://{self.host}:{self.port}"

    @property
    def label(self) -> str:
        h = f"[{self.host}]" if ":" in self.host else self.host
        pre = "ssh://" if self.proto == "ssh" else (f"{self.starttls}://" if self.starttls else "")
        return f"{pre}{h}:{self.port}"


def parse_target(s: str, source: str) -> Target | None:
    s = s.strip()
    if not s or s.startswith("#"):
        return None
    s = s.split()[0].split(",")[0]
    scheme = None
    if "://" in s:
        scheme, s = s.split("://", 1)
        scheme = scheme.lower()
    s = s.split("/")[0]
    if s.startswith("["):                      # [ipv6]:port
        host, _, rest = s[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else None
    elif s.count(":") == 1:
        host, p = s.split(":")
        port = int(p)
    else:
        host, port = s, None
    port = port or SCHEME_PORTS.get(scheme or "", 443)
    if scheme == "ssh" or (scheme is None and port == 22):
        return Target(host, port, "ssh", None, source)
    starttls = scheme if scheme in STARTTLS_PORTS.values() else None
    if scheme is None and port in STARTTLS_PORTS:
        starttls = STARTTLS_PORTS[port]
    return Target(host, port, "tls", starttls, source)


def discover_crtsh(domain: str, timeout: int) -> list[str]:
    url = "https://crt.sh/?q=" + urllib.parse.quote(f"%.{domain}") + "&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": f"cnsa-scan/{VERSION}"})
    with urllib.request.urlopen(req, timeout=max(timeout, 60)) as r:
        rows = json.loads(r.read().decode("utf-8", "replace") or "[]")
    names = set()
    for row in rows:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.")
            if n and (n == domain or n.endswith("." + domain)):
                names.add(n)
    return sorted(names)


def resolves(name: str) -> bool:
    try:
        socket.getaddrinfo(name, None)
        return True
    except OSError:
        return False


def port_open(host: str, port: int, timeout: float) -> bool:
    try:
        RATE.wait()
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def sniff_ssh(host: str, port: int, timeout: float) -> bool:
    """True if the service sends an SSH banner right after connect."""
    try:
        RATE.wait()
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            return s.recv(8).startswith(b"SSH-")
    except OSError:
        return False


def discover_cidr(cidr: str, ports: list[int], timeout: float, workers: int, max_hosts: int) -> list[tuple[str, int]]:
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    if len(hosts) > max_hosts:
        raise SystemExit(f"{cidr} has {len(hosts)} hosts; limit is {max_hosts}. Use --max-hosts to raise it.")
    pairs = [(h, p) for h in hosts for p in ports]
    found = []
    with cf.ThreadPoolExecutor(max_workers=max(workers * 10, 50)) as ex:
        for (h, p), ok in zip(pairs, ex.map(lambda hp: port_open(hp[0], hp[1], timeout), pairs)):
            if ok:
                found.append((h, p))
    return found


# --------------------------------------------------------------------------
# AWS (read-only)
# --------------------------------------------------------------------------
def scan_aws(res: Results, regions: list[str], profile: str | None) -> list[Target]:
    try:
        import boto3  # type: ignore
    except ImportError:
        res.notes.append("AWS scan skipped: boto3 not installed (pip install boto3).")
        return []
    sess = boto3.Session(profile_name=profile) if profile else boto3.Session()
    regions = regions or [sess.region_name or "us-east-1"]
    targets: list[Target] = []

    def note(msg: str) -> None:
        res.notes.append(f"AWS: {msg}")

    for region in regions:
        # ACM certificates
        try:
            acm = sess.client("acm", region_name=region)
            for page in acm.get_paginator("list_certificates").paginate(
                    Includes={"keyTypes": ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
                                           "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]}):
                for c in page.get("CertificateSummaryList", []):
                    d = acm.describe_certificate(CertificateArn=c["CertificateArn"])["Certificate"]
                    ka = d.get("KeyAlgorithm", "")
                    if ka.startswith("RSA"):
                        st, lbl = classify_key("RSA", int(re.sub(r"\D", "", ka) or 0))
                    elif ka.startswith("EC"):
                        st, lbl = classify_key("EC", curve=ka.split("_", 1)[-1])
                    else:
                        st, lbl = classify_key(ka)
                    sa = d.get("SignatureAlgorithm", "")
                    sst = "broken" if "SHA1" in sa or "MD5" in sa else ("weak" if "SHA256" in sa else "interim")
                    status = worst(st, sst)
                    loc = f"acm:{region}:{d.get('DomainName')}"
                    na = d.get("NotAfter")
                    res.assets.append(Asset("aws-resource", loc, f"ACM cert {d.get('DomainName')} | {lbl} | {sa} | "
                                            f"in use by {len(d.get('InUseBy', []))} | expires {na:%Y-%m-%d}" if na else
                                            f"ACM cert {d.get('DomainName')} | {lbl} | {sa}", status, "aws"))
                    res.add_alg(lbl, "signature", st, loc)
                    if status != "pass":
                        res.add_finding(severity=STATUS[status][1], nsa_step=4, category="AWS ACM", asset=loc,
                                        source="aws", title=f"ACM certificate uses {lbl} / {sa}",
                                        detail=f"Used by {len(d.get('InUseBy', []))} resources",
                                        fix="Request a replacement cert with EC_secp384r1; switch to ML-DSA when ACM offers it for your use.")
        except Exception as e:
            note(f"ACM in {region} failed: {e}")

        # Private CA
        try:
            pca = sess.client("acm-pca", region_name=region)
            for page in pca.get_paginator("list_certificate_authorities").paginate():
                for ca in page.get("CertificateAuthorities", []):
                    cfg = ca.get("CertificateAuthorityConfiguration", {})
                    ka, sa = cfg.get("KeyAlgorithm", ""), cfg.get("SigningAlgorithm", "")
                    if "ML_DSA" in ka or "ML-DSA" in ka:
                        st, lbl = classify_key(ka)
                    elif ka.startswith("RSA"):
                        st, lbl = classify_key("RSA", int(re.sub(r"\D", "", ka) or 0))
                    else:
                        st, lbl = classify_key("EC", curve=ka.split("_", 1)[-1])
                    loc = f"acm-pca:{region}:{ca['Arn'].split('/')[-1]}"
                    res.assets.append(Asset("aws-resource", loc, f"Private CA ({ca.get('Type')}) | {lbl} | {sa} | {ca.get('Status')}", st, "aws"))
                    if st != "pass":
                        res.add_finding(severity=STATUS[st][1], nsa_step=3, category="AWS Private CA", asset=loc,
                                        source="aws", title=f"Private CA uses {lbl}",
                                        detail=f"Type {ca.get('Type')}, signing {sa}",
                                        fix="Create an ML-DSA-87 CA hierarchy (or RSA-3072/P-384 root as base) and plan migration of issued certs.")
        except Exception as e:
            note(f"Private CA in {region} failed: {e}")

        # Load balancers
        try:
            elb = sess.client("elbv2", region_name=region)
            for page in elb.get_paginator("describe_load_balancers").paginate():
                for lb in page.get("LoadBalancers", []):
                    for ln in elb.describe_listeners(LoadBalancerArn=lb["LoadBalancerArn"]).get("Listeners", []):
                        if ln.get("Protocol") not in ("HTTPS", "TLS"):
                            continue
                        pol = ln.get("SslPolicy", "")
                        if "PQ" in pol.upper():
                            st = "pq"
                        elif "TLS13" in pol.upper():
                            st = "interim"
                        else:
                            st = "weak"
                        loc = f"elb:{region}:{lb['LoadBalancerName']}:{ln['Port']}"
                        res.assets.append(Asset("aws-resource", loc, f"{lb['Scheme']} LB listener | policy {pol}", st, "aws"))
                        if st != "pass":
                            res.add_finding(severity="high" if st == "weak" else STATUS[st][1], nsa_step=2,
                                            category="AWS ELB", asset=loc, source="aws",
                                            title=f"Listener policy {pol} has no CNSA 2.0 key exchange",
                                            detail="Rating based on policy name; the live TLS scan below is the ground truth.",
                                            fix="Switch to a TLS 1.3 PQ policy (ELBSecurityPolicy-TLS13-*-PQ-*). Check AWS docs for the current names.")
                        targets.append(Target(lb["DNSName"], ln["Port"], "tls", None, "aws-elb"))
        except Exception as e:
            note(f"ELB in {region} failed: {e}")

        # API Gateway custom domains
        try:
            apigw = sess.client("apigatewayv2", region_name=region)
            for d in apigw.get_domain_names().get("Items", []):
                for cfg in d.get("DomainNameConfigurations", []):
                    pol = cfg.get("SecurityPolicy", "")
                    st = "broken" if pol == "TLS_1_0" else "interim"
                    loc = f"apigw:{region}:{d['DomainName']}"
                    res.assets.append(Asset("aws-resource", loc, f"API Gateway domain | policy {pol}", st, "aws"))
                    if pol == "TLS_1_0":
                        res.add_finding(severity="critical", nsa_step=2, category="AWS API Gateway", asset=loc,
                                        source="aws", title="API Gateway domain allows TLS 1.0",
                                        detail=f"SecurityPolicy {pol}", fix="Set SecurityPolicy to TLS_1_2 or newer.")
                targets.append(Target(d["DomainName"], 443, "tls", None, "aws-apigw"))
        except Exception as e:
            note(f"API Gateway in {region} failed: {e}")

    # Global services
    try:
        cfr = sess.client("cloudfront")
        for page in cfr.get_paginator("list_distributions").paginate():
            for dist in (page.get("DistributionList", {}) or {}).get("Items", []) or []:
                vc = dist.get("ViewerCertificate", {})
                mpv = vc.get("MinimumProtocolVersion", "")
                st = "broken" if mpv in ("SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016") else "interim"
                loc = f"cloudfront:{dist['Id']}"
                res.assets.append(Asset("aws-resource", loc, f"CloudFront {dist['DomainName']} | min {mpv}", st, "aws"))
                if st == "broken":
                    res.add_finding(severity="critical", nsa_step=2, category="AWS CloudFront", asset=loc, source="aws",
                                    title=f"CloudFront allows old TLS ({mpv})", detail=dist["DomainName"],
                                    fix="Set the minimum protocol to TLSv1.2_2021 or newer.")
                names = [dist["DomainName"]] + (dist.get("Aliases", {}).get("Items") or [])
                targets += [Target(n, 443, "tls", None, "aws-cloudfront") for n in names]
    except Exception as e:
        note(f"CloudFront failed: {e}")

    try:
        r53 = sess.client("route53")
        for zp in r53.get_paginator("list_hosted_zones").paginate():
            for z in zp.get("HostedZones", []):
                if z.get("Config", {}).get("PrivateZone"):
                    continue
                for rp in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=z["Id"]):
                    for rr in rp.get("ResourceRecordSets", []):
                        if rr["Type"] in ("A", "AAAA", "CNAME"):
                            name = rr["Name"].rstrip(".").replace("\\052", "*")
                            if not name.startswith("*"):
                                targets.append(Target(name, 443, "tls", None, "aws-route53"))
    except Exception as e:
        note(f"Route 53 failed: {e}")

    scan_iam_keys(res, sess, note)
    return targets


def scan_iam_keys(res: Results, sess, note) -> None:
    """Flag long-lived IAM access keys, and root user keys. Reads metadata only, never a secret."""
    try:
        iam = sess.client("iam")
        if iam.get_account_summary()["SummaryMap"].get("AccountAccessKeysPresent"):
            res.add_finding(severity="high", nsa_step=4, category="AWS IAM", asset="root user", source="aws",
                            title="Root user has access keys",
                            detail="Root access keys cannot be limited by any IAM policy.",
                            fix="Delete the root user's access keys. Use IAM roles or IAM Identity Center instead.")
        for page in iam.get_paginator("list_users").paginate():
            for u in page.get("Users", []):
                for k in iam.list_access_keys(UserName=u["UserName"]).get("AccessKeyMetadata", []):
                    if k.get("Status") != "Active":
                        continue
                    age = (NOW - k["CreateDate"]).days
                    if age <= MAX_ACCESS_KEY_DAYS:
                        continue
                    used = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]).get("AccessKeyLastUsed", {})
                    last = used.get("LastUsedDate")
                    seen = f"last used {last:%Y-%m-%d}" if last else "never used"
                    idle = last is None or (NOW - last).days > MAX_ACCESS_KEY_DAYS
                    res.add_finding(
                        severity="medium" if age > 365 else "low", nsa_step=4, category="AWS IAM",
                        asset=f"IAM user {u['UserName']}, key ending {k['AccessKeyId'][-4:]}", source="aws",
                        title=f"Long-lived access key: {age} days",
                        detail=f"Created {k['CreateDate']:%Y-%m-%d}, {seen}.",
                        fix=("Not used in the last 90 days: delete it." if idle else
                             "Replace it with short-lived credentials: an IAM role for workloads, IAM Identity "
                             f"Center for people. If the key has to stay, rotate it every {MAX_ACCESS_KEY_DAYS} days."))
    except Exception as e:
        note(f"IAM access keys failed: {e}")


# --------------------------------------------------------------------------
# TLS scanner (uses the openssl binary)
# --------------------------------------------------------------------------
class OpenSSL:
    def __init__(self, path: str | None, timeout: int) -> None:
        self.path = path or shutil.which("openssl")
        if not self.path:
            raise SystemExit("openssl binary not found. Install OpenSSL 3.5+ or pass --openssl PATH.")
        self.timeout = timeout
        out = subprocess.run([self.path, "version"], capture_output=True, text=True).stdout.strip()
        self.version_text = out
        if "LibreSSL" in out:
            raise SystemExit(f"{out} is not supported. Install OpenSSL 3.5+ (macOS: brew install openssl@3) "
                             "and pass --openssl /opt/homebrew/opt/openssl@3/bin/openssl")
        m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
        self.version = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
        kems = subprocess.run([self.path, "list", "-kem-algorithms"], capture_output=True, text=True).stdout
        self.has_pq = self.version >= (3, 5) and "ML-KEM" in kems.upper()

    def probe(self, t: Target, args: list[str]) -> tuple[bool | None, str]:
        """True = handshake ok, False = server refused, None = could not test."""
        host = f"[{t.host}]" if ":" in t.host else t.host
        cmd = [self.path, "s_client", "-connect", f"{host}:{t.port}"]
        try:
            ipaddress.ip_address(t.host)
        except ValueError:
            cmd += ["-servername", t.host]
        if t.starttls:
            cmd += ["-starttls", t.starttls]
        cmd += args
        RATE.wait()
        try:
            p = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return None, "timeout"
        out = p.stdout + "\n" + p.stderr
        if "CONNECTED(" not in out:
            return None, out
        m = re.search(r"Cipher is (\S+)", out)
        return bool(m and m.group(1) != "(NONE)"), out


def scan_tls(res: Results, ossl: OpenSSL, t: Target, quick: bool) -> None:
    loc = t.label
    ok, out = ossl.probe(t, ["-showcerts"])
    if ok is None:
        res.assets.append(Asset("tls-endpoint", loc, "Unreachable or not TLS", "info", t.source))
        res.add_finding(severity="info", nsa_step=1, category="TLS", asset=loc, source=t.source,
                        title="Endpoint did not answer a TLS handshake",
                        detail="Host down, filtered, or not TLS on this port.", fix="Confirm the service and re-scan.")
        return

    # A publicly trusted leaf means browsers are the clients, which fixes what can be negotiated.
    public_leaf = False
    try:
        _leaf = load_certs(out.encode())
        public_leaf = bool(_leaf) and parse_cert(_leaf[0]).public_ca
    except Exception:
        public_leaf = False

    # versions
    vers = {}
    for v, flags in (("TLS 1.0", ["-tls1", "-cipher", "DEFAULT@SECLEVEL=0"]),
                     ("TLS 1.1", ["-tls1_1", "-cipher", "DEFAULT@SECLEVEL=0"]),
                     ("TLS 1.2", ["-tls1_2"]), ("TLS 1.3", ["-tls1_3"])):
        vers[v] = ossl.probe(t, flags)[0]

    # groups (TLS 1.3)
    groups: dict[str, bool | None] = {}
    if vers.get("TLS 1.3"):
        test = (PQ_GROUPS if ossl.has_pq else []) + CLASSIC_GROUPS
        for g in test:
            groups[g] = ossl.probe(t, ["-tls1_3", "-groups", g])[0]
    suites: dict[str, bool | None] = {}
    if vers.get("TLS 1.3") and not quick:
        for s in TLS13_SUITES:
            suites[s] = ossl.probe(t, ["-tls1_3", "-ciphersuites", s])[0]
    tls12: dict[str, bool | None] = {}
    if vers.get("TLS 1.2") and not quick:
        for cs, label, _ in TLS12_PROBES:
            extra = ["-cipher", cs + "@SECLEVEL=0"] if "DES" in cs else ["-cipher", cs]
            tls12[label] = ossl.probe(t, ["-tls1_2", *extra])[0]

    # default negotiation info
    neg = re.search(r"Negotiated TLS1\.3 group: (\S+)", out) or re.search(r"Server Temp Key: ([^\n]+)", out)
    neg_group = neg.group(1).strip() if neg else "unknown"

    # ratings
    statuses = []
    if vers.get("TLS 1.0") or vers.get("TLS 1.1"):
        old = [v for v in ("TLS 1.0", "TLS 1.1") if vers.get(v)]
        statuses.append("broken")
        res.add_finding(severity="critical", nsa_step=2, category="TLS", asset=loc, source=t.source,
                        title=f"Old protocol enabled: {', '.join(old)}", detail="Deprecated protocols accepted.",
                        fix="Disable TLS 1.0/1.1. Allow TLS 1.3 (and TLS 1.2 only where needed).")
    if not vers.get("TLS 1.3"):
        statuses.append("weak")
        res.add_finding(severity="high", nsa_step=2, category="TLS", asset=loc, source=t.source,
                        title="TLS 1.3 not supported", detail="PQC key exchange needs TLS 1.3.",
                        fix="Upgrade the server or library to support TLS 1.3; if not possible, add to the mitigation plan (NSA step 6).")

    pq_ok = [g for g in PQ_GROUPS if groups.get(g)]
    cnsa2 = [g for g in pq_ok if TLS_GROUPS[g][0] == "pass"]
    weak_g = [g for g in CLASSIC_GROUPS if groups.get(g) and TLS_GROUPS[g][0] in ("weak", "broken")]
    for g in pq_ok + [g for g in CLASSIC_GROUPS if groups.get(g)]:
        res.add_alg(g, TLS_GROUPS[g][1], TLS_GROUPS[g][0], loc)

    if vers.get("TLS 1.3"):
        if not ossl.has_pq:
            res.add_finding(severity="info", nsa_step=2, category="TLS", asset=loc, source=t.source,
                            title="PQC key exchange not tested",
                            detail=f"Local {ossl.version_text} has no ML-KEM.",
                            fix="Re-run with OpenSSL 3.5+ (--openssl PATH).")
        elif cnsa2:
            statuses.append("pass")
        elif pq_ok:
            statuses.append("pq")
            res.add_finding(severity="low", nsa_step=2, category="TLS", asset=loc, source=t.source,
                            title=f"PQC hybrid enabled but not CNSA 2.0: {', '.join(pq_ok)}",
                            detail="ML-KEM-768 hybrids protect against quantum attack but CNSA 2.0 requires ML-KEM-1024."
                                   + (" Recorded traffic is already safe from later decryption." if public_leaf else ""),
                            fix=("Nothing to change today. Keep the hybrid group enabled; it already stops "
                                 "harvest now, decrypt later." if public_leaf else
                                 "Add SecP384r1MLKEM1024 first in the group list (RFC 10024 hybrid)."),
                            blocked=BLOCK_BROWSER_KEM if public_leaf else "")
        else:
            statuses.append("interim" if not weak_g else "weak")
            res.add_finding(severity="high", nsa_step=2, category="TLS", asset=loc, source=t.source,
                            title="No post-quantum key exchange",
                            detail="Traffic can be recorded now and decrypted later (harvest now, decrypt later).",
                            fix="Upgrade to OpenSSL 3.5+ / a PQ-capable stack and enable SecP384r1MLKEM1024.")
    if weak_g:
        statuses.append("weak")
        res.add_finding(severity="medium", nsa_step=2, category="TLS", asset=loc, source=t.source,
                        title=f"Weak key exchange groups accepted: {', '.join(weak_g)}",
                        detail="NSA asks to remove weaker curves and deprecated DH groups.",
                        fix="Limit groups to SecP384r1MLKEM1024:secp384r1. For public web, check client support first "
                            "(browsers support P-384, but some old clients only do X25519/P-256).")
    weak_suites = [s for s, ok2 in suites.items() if ok2 and TLS13_SUITES[s] != "interim"]
    if weak_suites:
        res.add_finding(severity="low", nsa_step=2, category="TLS", asset=loc, source=t.source,
                        title=f"TLS 1.3 suites below AES-256: {', '.join(weak_suites)}",
                        detail="CNSA requires AES-256 and SHA-384.",
                        fix="Set ciphersuites to TLS_AES_256_GCM_SHA384 only.")
    bad12 = [(lbl, st) for cs, lbl, st in TLS12_PROBES if tls12.get(lbl) and st != "interim"]
    if bad12:
        sev = "critical" if any(st == "broken" for _, st in bad12) else "low"
        statuses.append("broken" if sev == "critical" else "weak")
        res.add_finding(severity=sev, nsa_step=2, category="TLS", asset=loc, source=t.source,
                        title="Weak TLS 1.2 cipher suites accepted",
                        detail="; ".join(lbl for lbl, _ in bad12),
                        fix="TLS 1.2 only with ECDHE-ECDSA-AES256-GCM-SHA384 / ECDHE-RSA-AES256-GCM-SHA384 on P-384.")

    # certificate chain
    chain = load_certs(out.encode())
    for i, c in enumerate(chain):
        try:
            ci = parse_cert(c)
        except Exception as e:
            res.notes.append(f"{loc}: could not parse cert #{i}: {e}")
            continue
        record_cert(res, ci, f"{loc} (chain #{i})", t.source, "Leaf" if i == 0 else "Intermediate",
                    public_chain=public_leaf and i > 0)
        if i == 0:
            statuses.append(ci.status)

    accepted = [v for v, x in vers.items() if x]
    res.assets.append(Asset(
        "tls-endpoint", loc, f"{', '.join(accepted) or 'none'} | default group {neg_group} | "
        f"PQ groups: {', '.join(pq_ok) or ('none' if ossl.has_pq else 'not tested')}",
        worst(*statuses) if statuses else "info", t.source,
        extra={"versions": vers, "groups": groups, "suites": suites, "tls12": tls12, "default_group": neg_group,
               "blocked": BLOCK_BROWSER_KEM if (public_leaf and worst(*statuses) == "pq") else ""},
    ))


# --------------------------------------------------------------------------
# SSH scanner (reads the server KEXINIT, no login)
# --------------------------------------------------------------------------
SSH_KEX = {
    "mlkem1024-sha384": "pass",
    "mlkem1024nistp384-sha384": "pq",
    "mlkem768x25519-sha256": "pq", "mlkem768nistp256-sha256": "pq",
    "sntrup761x25519-sha512": "pq", "sntrup761x25519-sha512@openssh.com": "pq",
    "ecdh-sha2-nistp384": "interim", "ecdh-sha2-nistp521": "interim",
    "diffie-hellman-group16-sha512": "interim", "diffie-hellman-group18-sha512": "interim",
    "diffie-hellman-group15-sha512": "interim",
    "ecdh-sha2-nistp256": "weak", "curve25519-sha256": "weak", "curve25519-sha256@libssh.org": "weak",
    "diffie-hellman-group14-sha256": "weak", "diffie-hellman-group-exchange-sha256": "weak",
    "diffie-hellman-group14-sha1": "broken", "diffie-hellman-group1-sha1": "broken",
    "diffie-hellman-group-exchange-sha1": "broken",
}
SSH_HOSTKEY = {
    "ssh-mldsa87": "pass", "ssh-mldsa65": "pq", "ssh-mldsa44": "pq",
    "ecdsa-sha2-nistp384": "interim", "ecdsa-sha2-nistp521": "interim", "rsa-sha2-512": "interim",
    "rsa-sha2-256": "weak", "ecdsa-sha2-nistp256": "weak", "ssh-ed25519": "weak",
    "ssh-rsa": "broken", "ssh-dss": "broken",
}
SSH_CIPHER = {
    "aes256-gcm@openssh.com": "interim", "aes256-ctr": "interim",
    "aes128-gcm@openssh.com": "weak", "aes128-ctr": "weak", "aes192-ctr": "weak",
    "chacha20-poly1305@openssh.com": "weak",
}


def _ssh_rate(name: str, table: dict) -> str:
    if name in table:
        return table[name]
    n = name.lower()
    if "cbc" in n or "3des" in n or "arcfour" in n or "sha1" in n:
        return "broken"
    if n.endswith("-cert-v01@openssh.com"):
        return table.get(n.replace("-cert-v01@openssh.com", ""), "weak")
    return "weak"


def ssh_kexinit(host: str, port: int, timeout: int) -> dict:
    RATE.wait()
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        f = s.makefile("rb")
        banner = b""
        for _ in range(20):
            line = f.readline(1024)
            if not line:
                raise ConnectionError("no SSH banner")
            if line.startswith(b"SSH-"):
                banner = line.strip()
                break
        s.sendall(f"SSH-2.0-cnsa_scan_{VERSION}\r\n".encode())
        hdr = f.read(5)
        if len(hdr) < 5:
            raise ConnectionError("short packet")
        plen, padlen = struct.unpack(">IB", hdr)
        if plen > 65536:
            raise ConnectionError("bad packet length")
        body = f.read(plen - 1)
        payload = body[: len(body) - padlen]
        if not payload or payload[0] != 20:
            raise ConnectionError("no KEXINIT")
        pos, lists = 17, []
        for _ in range(10):
            (n,) = struct.unpack(">I", payload[pos:pos + 4])
            lists.append(payload[pos + 4:pos + 4 + n].decode("ascii", "replace").split(",") if n else [])
            pos += 4 + n
    return {"banner": banner.decode("ascii", "replace"), "kex": lists[0], "hostkey": lists[1],
            "cipher": lists[2], "mac": lists[4]}


def scan_ssh(res: Results, t: Target, timeout: int) -> None:
    loc = t.label
    try:
        k = ssh_kexinit(t.host, t.port, timeout)
    except Exception as e:
        res.assets.append(Asset("ssh-endpoint", loc, f"Unreachable: {e}", "info", t.source))
        return
    kex = [x for x in k["kex"] if not x.startswith("ext-info") and not x.startswith("kex-strict")]
    rk = {x: _ssh_rate(x, SSH_KEX) for x in kex}
    rh = {x: _ssh_rate(x, SSH_HOSTKEY) for x in k["hostkey"]}
    rc = {x: _ssh_rate(x, SSH_CIPHER) for x in k["cipher"]}
    for x, st in rk.items():
        res.add_alg(f"SSH {x}", "kem" if st in ("pass", "pq") else "key-agree", st, loc)
    pq = [x for x, st in rk.items() if st in ("pass", "pq")]
    statuses = []
    if not pq:
        statuses.append("weak")
        res.add_finding(severity="high", nsa_step=5, category="SSH", asset=loc, source=t.source,
                        title="SSH has no post-quantum key exchange",
                        detail=f"{k['banner']}; offers {', '.join(kex[:6])}",
                        fix="Upgrade to OpenSSH 9.9+ (mlkem768x25519-sha256 is default in 10.0) and put PQ KEX first.")
    elif not any(rk[x] == "pass" for x in pq):
        statuses.append("pq")
    else:
        statuses.append("pass")
    bad = sorted({x for d in (rk, rh, rc) for x, st in d.items() if st == "broken"})
    if bad:
        statuses.append("broken")
        res.add_finding(severity="critical", nsa_step=5, category="SSH", asset=loc, source=t.source,
                        title="SSH offers broken algorithms", detail=", ".join(bad),
                        fix="Remove SHA-1, CBC, 3DES, ssh-rsa and ssh-dss from sshd_config.")
    hk_ok = [x for x, st in rh.items() if st in ("interim", "pq", "pass")]
    if not hk_ok:
        statuses.append("weak")
        res.add_finding(severity="medium", nsa_step=4, category="SSH", asset=loc, source=t.source,
                        title="SSH host key not CNSA 1.0", detail=", ".join(k["hostkey"]),
                        fix="Add an ecdsa-sha2-nistp384 host key and prefer it.")
    res.assets.append(Asset("ssh-endpoint", loc,
                            f"{k['banner']} | PQ KEX: {', '.join(pq) or 'none'} | host keys: {', '.join(k['hostkey'])}",
                            worst(*statuses), t.source, extra=k))


# --------------------------------------------------------------------------
# Certificate files
# --------------------------------------------------------------------------
CERT_EXT = {".pem", ".crt", ".cer", ".der", ".cert", ".ca-bundle"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "target",
             ".tox", "site-packages", ".idea", ".terraform"}
KEY_HDR = re.compile(rb"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----")
# A PEM file that was base64 encoded again to fit in one environment variable or YAML value.
# "-----BEGIN" always encodes to the same prefix when it starts the value.
B64_PEM_RE = re.compile(rb"LS0tLS1CRUdJTi[A-Za-z0-9+/]{40,}={0,2}")
KEY_EXT = CERT_EXT | {".key", ".p8", ".pk8", ".pkcs8", ".ppk", ".asc", ".txt", ".env"}
SSH_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
FIXTURE_PARTS = {"test", "tests", "testdata", "test-data", "fixtures", "fixture", "__tests__", "spec", "specs",
                 "example", "examples", "sample", "samples", "testing", "mock", "mocks"}
MAX_KEY_FINDINGS = 200


def _openssh_encrypted(data: bytes, start: int) -> bool:
    """An OpenSSH key's header never says whether it is encrypted; the cipher name inside does."""
    end = data.find(b"-----END", start)
    body = data[data.find(b"-----", start + 11) + 5:end if end > 0 else start + 4000]
    body = re.sub(rb"\\n|\\r|\s", b"", body)[:200]
    try:
        raw = base64.b64decode(body[: len(body) // 4 * 4])
    except Exception:
        return False
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic) or len(raw) < len(magic) + 4:
        return False
    n = struct.unpack(">I", raw[len(magic):len(magic) + 4])[0]
    return raw[len(magic) + 4:len(magic) + 4 + n] != b"none"


def find_private_keys(data: bytes) -> list[tuple[str, bool]]:
    """(key type, encrypted?) for each private key in data: plain PEM, or PEM base64-encoded once more.
    Only the header and the cipher name are read, never the key material."""
    out = []
    for m in KEY_HDR.finditer(data):
        kind = m.group(1).decode()
        if kind == "OPENSSH PRIVATE KEY":
            enc = _openssh_encrypted(data, m.start())
        else:
            enc = "ENCRYPTED" in kind or b"Proc-Type: 4,ENCRYPTED" in data[m.end():m.end() + 200]
        out.append((kind, enc))
    for m in B64_PEM_RE.finditer(data):
        blob = m.group(0)
        try:
            inner = base64.b64decode(blob + b"=" * (-len(blob) % 4))
        except Exception:
            continue
        out += [(f"{kind} (base64 encoded)", enc) for kind, enc in find_private_keys(inner)
                if "base64" not in kind]
    return out


FIXTURE_NAME = re.compile(r"(?:^|[._-])(?:test|example|sample|dummy|fake|mock)s?(?:[._-]|$)")


def looks_like_fixture(path: str, root: str = "") -> bool:
    """Judged on the path below the scan root, so scanning ~/work/examples does not mark every key a fixture."""
    rel = os.path.relpath(path, root) if root else path
    parts = {p.lower() for p in re.split(r"[\\/]", rel)}
    return bool(parts & FIXTURE_PARTS) or bool(FIXTURE_NAME.search(os.path.basename(rel).lower()))


class GitTracked:
    """Answers "is this file committed?" with one `git ls-files` per repository. None when git is missing
    or the file is not inside a repository."""
    def __init__(self) -> None:
        self.roots: dict[str, set[str] | None] = {}

    def _root(self, path: str) -> str | None:
        d = os.path.dirname(os.path.abspath(path))
        while True:
            if os.path.exists(os.path.join(d, ".git")):
                return d
            up = os.path.dirname(d)
            if up == d:
                return None
            d = up

    def __call__(self, path: str) -> bool | None:
        root = self._root(path)
        if root is None:
            return None
        if root not in self.roots:
            try:
                r = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, timeout=60)
                self.roots[root] = ({os.path.join(root, p) for p in r.stdout.decode("utf-8", "replace").split("\0") if p}
                                    if r.returncode == 0 else None)
            except (OSError, subprocess.SubprocessError):
                self.roots[root] = None
        tracked = self.roots[root]
        return None if tracked is None else os.path.abspath(path) in tracked


def report_key(res: Results, location: str, kind: str, enc: bool, where: str, source: str, category: str,
               committed: bool | None = None, root: str = "") -> None:
    """One finding per private key found outside a key store. `where` is "source" or "binary"."""
    if where == "binary":
        sev, title = ("medium" if enc else "high"), "Private key embedded in a binary"
        fix = ("Treat the key as public: anyone with a copy of this file has it. Issue a new key, move it out "
               "of the build into a secret store or the device's secure element, then rebuild and ship.")
    elif committed:
        sev, title = ("medium" if enc else "high"), "Private key committed to source"
        fix = ("Rotate the key first: deleting the file does not remove it from git history or from anyone's "
               "clone. Then delete it from the repository, purge the history if the repository is public, "
               "and load the key from a secret store at runtime.")
    else:
        sev, title = ("info" if enc else "medium"), "Private key in a source tree"
        fix = ("Move it out of the source tree into a secret store, and add the file to .gitignore so it is "
               "never committed.")
    if enc:
        title = "Encrypted " + title[0].lower() + title[1:]
    detail = f"{kind} (key material not read)"
    if looks_like_fixture(location.replace("!", os.sep), root) and sev in ("high", "medium"):
        sev, detail = "low", detail + "; the path looks like a test fixture, confirm it is not a real key"
    res.add_finding(severity=sev, nsa_step=4, category=category, asset=location, source=source,
                    title=title, detail=detail, fix=fix)


def walk(root: str):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            yield os.path.join(dp, fn)


def scan_cert_dir(res: Results, root: str) -> None:
    seen = set()
    for path in walk(root):
        ext = os.path.splitext(path)[1].lower()
        if ext not in CERT_EXT and ext != ".key":
            continue
        try:
            if os.path.getsize(path) > 5_000_000:
                continue
            data = open(path, "rb").read()
        except OSError:
            continue
        keys = find_private_keys(data)
        if keys:
            kind, enc = keys[0]
            res.add_finding(severity="info" if enc else "medium", nsa_step=4, category="Key file", asset=path,
                            source="files", title=("Encrypted" if enc else "Unencrypted") + " private key on disk",
                            detail=f"{kind} (content not read)",
                            fix="Move keys to a vault or HSM; track owner and rotation.")
        for c in load_certs(data):
            try:
                ci = parse_cert(c)
            except Exception:
                continue
            if ci.sha256 in seen:
                continue
            seen.add(ci.sha256)
            record_cert(res, ci, path, "files")


# --------------------------------------------------------------------------
# Source code and config files (regex heuristics)
# --------------------------------------------------------------------------
CODE_EXT = {".py", ".java", ".kt", ".kts", ".go", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".c", ".cc", ".cpp",
            ".cxx", ".h", ".hpp", ".cs", ".vb", ".fs", ".rb", ".php", ".rs", ".swift", ".m", ".mm", ".scala",
            ".groovy", ".gradle", ".dart", ".lua", ".pl", ".pm", ".r", ".ex", ".exs", ".erl", ".clj", ".sql",
            ".yaml", ".yml", ".json", ".conf", ".cnf", ".cfg", ".config", ".ini", ".toml", ".xml", ".properties",
            ".tf", ".tfvars", ".hcl", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".service",
            ".j2", ".tpl", ".tmpl", ".env.example", ".policy", ".vcl", ".nginx", ".htaccess", ".pem.example"}
# Well-known files that usually have no extension (or an unusual one).
CODE_NAMES = {"sshd_config", "ssh_config", "dockerfile", "containerfile", "jenkinsfile", "makefile", "vagrantfile",
              "httpd.conf", "apache2.conf", "nginx.conf", "openssl.cnf", "krb5.conf", "ipsec.conf", "strongswan.conf",
              "haproxy.cfg", "smb.conf", "postfix-main.cf", "main.cf", "master.cf", "dovecot.conf", "ldap.conf",
              "slapd.conf", "pg_hba.conf", "postgresql.conf", "my.cnf", "redis.conf", "envoy.yaml", "caddyfile",
              "known_hosts", "authorized_keys", "crypto-policies", "config"}
CODE_RULES = [
    # name, regex, status, primitive, step
    ("MD5", r"(?i)\bMD5\b|hashlib\.md5|\bmd5\(|hmac-md5", "broken", "hash", 5),
    ("SHA-1", r"(?i)\bSHA-?1\b|hashlib\.sha1|\bsha1\(|SHA1with|-sha1\b|hmac-sha1", "broken", "hash", 5),
    ("DES / 3DES", r"(?i)\b3DES\b|\bDESede\b|TripleDES|des-ede3|3des-cbc|\bDES/(?:CBC|ECB)", "broken", "block-cipher", 5),
    ("RC4", r"(?i)\bRC4\b|\bARC4\b|ARCFOUR", "broken", "stream-cipher", 5),
    ("DSA", r"(?<![\w-])DSA\b|dsa\.generate|\bssh-dss\b", "broken", "signature", 5),
    ("Old TLS / SSL",
     r"\bSSLv[23]\b|TLSv1[._]0|TLSv1[._]1\b|PROTOCOL_TLSv1(?:_1)?\b|TLS1_VERSION\b|TLS1_1_VERSION|"
     r"tls\.VersionTLS1[01]\b|tls\.VersionSSL30\b|"                      # Go
     r"SslProtocols\.(?:Ssl2|Ssl3|Tls|Tls11)\b(?!\d)|"                  # .NET
     r"[\"']TLSv1(?:\.1)?[\"']|[\"']SSLv3[\"']|"                        # Java, Node, configs
     r"TLSv1_(?:1_)?method|"                                            # OpenSSL / Node
     r"MinProtocol\s*=\s*TLSv1(?:\.[01])?\b(?!\.[23])|"                 # openssl.cnf
     r"ssl_protocols[^;\n]*\bTLSv1(?:\.1)?\b(?!\.[23])|"                # nginx
     r"SSLProtocol[^\n]*[+ ]TLSv1(?:\.1)?\b(?!\.[23])",                 # Apache
     "broken", "protocol", 2),
    ("SSH legacy algorithms", r"\bssh-rsa\b|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|"
     r"diffie-hellman-group-exchange-sha1|\b(?:aes(?:128|192|256)|blowfish|cast128)-cbc\b|arcfour", "broken", "protocol", 5),
    ("RSA", r"\bRSA\b|rsa\.generate_private_key|rsa\.GenerateKey|GenerateKey\(rand|PKCS1v15|RSA/ECB|RSA-OAEP|"
     r"\brsa-sha2-(?:256|512)\b", "weak", "pke", 5),
    ("ECDSA/ECDH P-256", r"secp256r1|prime256v1|\bP-?256\b|SECP256R1|\bES256\b|elliptic\.P256\(|ecdsa-sha2-nistp256|"
     r"ecdh-sha2-nistp256", "weak", "signature", 5),
    ("Ed25519 / X25519", r"(?i)ed25519|x25519(?!mlkem)|curve25519", "weak", "signature", 5),
    ("Finite-field DH", r"\bDiffieHellman\b|DH_generate|dh\.generate_parameters|\bffdhe\d+|\bmodp\d{3,4}\b|"
     r"diffie-hellman-group(?:14|15|16|18)-sha(?:256|512)", "weak", "key-agree", 5),
    ("AES-128", r"(?i)aes-?128|aes_128|aes128-(?:gcm|ctr|cbc)", "weak", "block-cipher", 5),
    ("SHA-256 (below CNSA SHA-384)", r"(?i)\bSHA-?256\b|hashlib\.sha256|sha256\.(?:New|Sum256)|SHA256with|"
     r"hmac-sha2-256|\bHS256\b|\bRS256\b|\bPS256\b", "weak", "hash", 5),
    ("ECDSA/ECDH P-384/P-521", r"secp384r1|secp521r1|\bP-?384\b|\bP-?521\b|\bES384\b|elliptic\.P(?:384|521)\(|"
     r"ecdsa-sha2-nistp(?:384|521)|ecdh-sha2-nistp(?:384|521)", "interim", "signature", 5),
    ("AES-256", r"(?i)aes-?256|aes_256|aes256-(?:gcm|ctr)|aes256-gcm@openssh\.com|AES/GCM", "pass", "block-cipher", 5),
    ("SHA-384 / SHA-512", r"(?i)\bSHA-?(?:384|512)\b|hashlib\.sha(?:384|512)|sha512\.(?:New|Sum384|Sum512)|"
     r"SHA(?:384|512)with|hmac-sha2-512|\bHS(?:384|512)\b|\bES512\b", "pass", "hash", 5),
    ("PQC (ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS)", r"(?i)ml-?kem|mlkem|kyber|ml-?dsa|dilithium|slh-?dsa|sphincs|"
     r"\bLMS\b|\bXMSS\b|sntrup761", "pq", "kem", 5),
]
CODE_RE = [(n, re.compile(r), st, prim, step) for n, r, st, prim, step in CODE_RULES]
# Below CNSA, but not broken by quantum computers: report at low severity.
LOW_SEVERITY = {"SHA-256 (below CNSA SHA-384)", "AES-128"}


def _is_text(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            chunk = f.read(4096)
    except OSError:
        return False
    return b"\x00" not in chunk


def code_candidate(path: str) -> bool:
    """Decide whether a file is worth a text scan."""
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    if ext in CODE_EXT or name in CODE_NAMES or name.endswith(".env.example"):
        return True
    if name.startswith(("dockerfile", "sshd_config", "ssh_config")) or name.endswith((".conf.d", ".cf")):
        return True
    if not ext:                      # extensionless: scripts with a shebang, or plain text configs
        return _is_text(path)
    return False


def key_candidate(path: str) -> bool:
    """Files worth checking for a private key: everything code_candidate reads, plus key and .env files."""
    name = os.path.basename(path).lower()
    return (os.path.splitext(name)[1] in KEY_EXT or name.startswith(".env") or name in SSH_KEY_NAMES
            or code_candidate(path))


def scan_code_dir(res: Results, root: str) -> None:
    hits: dict[str, list[tuple[str, int, str]]] = {}
    stats = {"read": 0, "skipped_type": 0, "skipped_size": 0, "unreadable": 0}
    tracked = GitTracked()
    nkeys = 0
    for path in walk(root):
        is_code = code_candidate(path)
        if not (is_code or key_candidate(path)):
            stats["skipped_type"] += 1
            continue
        try:
            if os.path.getsize(path) > 2_000_000:
                stats["skipped_size"] += 1
                continue
            raw = open(path, "rb").read()
        except OSError:
            stats["unreadable"] += 1
            continue
        stats["read"] += 1
        for kind, enc in find_private_keys(raw):
            nkeys += 1
            if nkeys <= MAX_KEY_FINDINGS:
                report_key(res, path, kind, enc, "source", "code", "Code", committed=tracked(path), root=root)
        if not is_code:
            continue
        text = raw.decode("utf-8", errors="ignore")
        for ln, line in enumerate(text.splitlines(), 1):
            if len(line) > 4000:
                continue
            for name, rx, st, prim, step in CODE_RE:
                if rx.search(line):
                    hits.setdefault(name, []).append((path, ln, line.strip()[:120]))
    if nkeys > MAX_KEY_FINDINGS:
        res.notes.append(f"{root}: {nkeys} private keys found, only the first {MAX_KEY_FINDINGS} are listed.")
    res.coverage.append(("Code and config", root, stats))
    _report_hits(res, hits, root, "code", "Code")


def _report_hits(res: Results, hits: dict, root: str, source: str, category: str) -> None:
    for name, rx, st, prim, step in CODE_RE:
        h = hits.get(name)
        if not h:
            continue
        files = sorted({p for p, _, _ in h})
        for p, ln, _ in h[:50]:
            res.add_alg(name, prim, st, p, ln)
        ex = "; ".join(f"{os.path.relpath(p, root)}:{ln}" if ln else os.path.relpath(p, root) for p, ln, _ in h[:5])
        res.assets.append(Asset("code-usage", root, f"[{category}] {name}: {len(h)} hits in {len(files)} files (e.g. {ex})",
                                st, source, extra={"samples": [{"file": p, "line": ln, "text": s} for p, ln, s in h[:25]]}))
        if st != "pass":
            sev = "info" if st == "pq" else ("low" if name in LOW_SEVERITY else STATUS[st][1])
            res.add_finding(severity=sev, nsa_step=step, category=category,
                            asset=root, source=source, title=f"{name} found ({len(h)} hits, {len(files)} files)",
                            detail=f"e.g. {ex}",
                            fix=("Already PQC; confirm parameter sets (ML-KEM-1024, ML-DSA-87) and library versions."
                                 if st == "pq" else
                                 "Review each hit. Replace with CNSA algorithms; wrap crypto behind one module for crypto agility."))


# --------------------------------------------------------------------------
# Binaries and firmware (string and embedded-certificate scan)
# --------------------------------------------------------------------------
BIN_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf",
             b"\xfe\xed\xfa\xce", b"\x00asm")
BIN_EXT = {".bin", ".img", ".fw", ".rom", ".hex", ".elf", ".so", ".dll", ".exe", ".dylib", ".sys", ".ko", ".o",
           ".a", ".lib", ".efi", ".uf2", ".dfu", ".ipa", ".apk", ".jar", ".war", ".ear", ".class", ".wasm", ".node"}
ZIP_EXT = {".jar", ".war", ".ear", ".apk", ".ipa", ".aar", ".zip", ".whl", ".nupkg"}
STR_RE = re.compile(rb"[\x20-\x7e]{6,}")
LIB_RULES = [
    # library version strings: (label, regex on bytes, status)
    ("OpenSSL 0.9.x / 1.0.x (end of life, no TLS 1.3)", rb"OpenSSL 0\.9\.\d+[a-z]?|OpenSSL 1\.0\.\d+[a-z]?", "broken"),
    ("OpenSSL 1.1.x (end of life, no PQC)", rb"OpenSSL 1\.1\.\d+[a-z]?", "weak"),
    ("OpenSSL 3.0 to 3.4 (no built-in ML-KEM)", rb"OpenSSL 3\.[0-4]\.\d+", "interim"),
    ("OpenSSL 3.5+ (ML-KEM and ML-DSA built in)", rb"OpenSSL 3\.(?:[5-9]|\d\d)\.\d+|OpenSSL [4-9]\.\d+\.\d+", "pq"),
    ("mbed TLS / PolarSSL", rb"[Mm]bed ?TLS[ /-]?\d+\.\d+\.\d+|PolarSSL", "interim"),
    ("wolfSSL", rb"wolfSSL[ _-]?v?\d+\.\d+\.\d+", "interim"),
    ("BoringSSL", rb"BoringSSL", "interim"),
    ("LibreSSL", rb"LibreSSL \d+\.\d+\.\d+", "interim"),
    ("GnuTLS", rb"GnuTLS \d+\.\d+\.\d+", "interim"),
    ("liboqs (Open Quantum Safe)", rb"liboqs|OQS_KEM_alg", "pq"),
    ("Bouncy Castle", rb"org/bouncycastle|BouncyCastle", "interim"),
]
LIB_RE = [(n, re.compile(r), st) for n, r, st in LIB_RULES]


def _bin_candidate(path: str) -> bool:
    ext = os.path.splitext(path)[1].lower()
    if ext in BIN_EXT or ext in ZIP_EXT:
        return True
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return False
    return head.startswith(BIN_MAGIC)


def _scan_blob(res: Results, data: bytes, label: str, root: str, hits: dict, libs: dict, seen: set) -> None:
    for c in load_certs(data):                               # PEM certificates embedded in the binary
        try:
            ci = parse_cert(c)
        except Exception:
            continue
        if ci.sha256 not in seen:
            seen.add(ci.sha256)
            record_cert(res, ci, f"{label} (embedded)", "binary", "Embedded certificate")
    for kind, enc in find_private_keys(data):                # signing or TLS keys shipped inside the build
        tag = f"key:{label}:{kind}"
        if tag not in seen:
            seen.add(tag)
            report_key(res, label, kind, enc, "binary", "binary", "Binary", root=root)
    for name, rx, st in LIB_RE:
        m = rx.search(data)
        if m:
            libs.setdefault(name, []).append((label, m.group(0).decode("ascii", "replace")))
    text = b"\n".join(STR_RE.findall(data)).decode("ascii", "replace")
    for name, rx, st, prim, step in CODE_RE:
        m = rx.search(text)
        if m:
            hits.setdefault(name, []).append((label, 0, m.group(0)[:80]))


def scan_bin_dir(res: Results, root: str, max_mb: int) -> None:
    import zipfile
    hits: dict[str, list] = {}
    libs: dict[str, list] = {}
    seen: set = set()
    stats = {"read": 0, "skipped_type": 0, "skipped_size": 0, "unreadable": 0}
    for path in walk(root):
        if not _bin_candidate(path):
            stats["skipped_type"] += 1
            continue
        try:
            if os.path.getsize(path) > max_mb * 1_000_000:
                stats["skipped_size"] += 1
                continue
            ext = os.path.splitext(path)[1].lower()
            if ext in ZIP_EXT and zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as z:
                    for info in z.infolist()[:20000]:
                        if info.file_size > max_mb * 1_000_000 or info.is_dir():
                            continue
                        _scan_blob(res, z.read(info), f"{path}!{info.filename}", root, hits, libs, seen)
            else:
                with open(path, "rb") as f:
                    _scan_blob(res, f.read(), path, root, hits, libs, seen)
            stats["read"] += 1
        except Exception:
            stats["unreadable"] += 1
    res.coverage.append(("Binaries and firmware", root, stats))
    for name, rx, st in LIB_RE:
        found = libs.get(name)
        if not found:
            continue
        ex = "; ".join(f"{os.path.relpath(p.split('!')[0], root)} ({v})" for p, v in found[:5])
        res.assets.append(Asset("binary-library", root, f"{name}: {len(found)} files (e.g. {ex})", st, "binary"))
        res.add_alg(name, "other", st, found[0][0])
        if st in ("broken", "weak", "interim"):
            res.add_finding(severity=STATUS[st][1], nsa_step=5, category="Binary", asset=root, source="binary",
                            title=f"Crypto library: {name} ({len(found)} files)", detail=f"e.g. {ex}",
                            fix="Upgrade to a library with ML-KEM and ML-DSA (for example OpenSSL 3.5+), or ask the vendor for a PQC firmware date.")
    _report_hits(res, hits, root, "binary", "Binary")


# --------------------------------------------------------------------------
# Outputs
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# What to do next
#
# Findings sorted into lanes by what the work actually is, in the order the
# work has to happen. The ordering rule across all of it: key exchange before
# signatures. Only confidentiality is retroactive, because traffic captured
# today gets read later, while a weak signature can only be abused once the
# machine exists. Anyone who starts with certificates started at the wrong end.
# --------------------------------------------------------------------------
LANES = {
    1: ("Change a setting",
        "The server already supports something better and nothing breaks. Hours of work. Start here."),
    2: ("Change a setting, check clients first",
        "The same edit, but it can shut out old clients. Check your client mix, then ship it."),
    3: ("Fix it in source",
        "Code and configuration in your own repositories. Goes out with your next release."),
    4: ("Upgrade the software first",
        "The endpoint cannot do better until its TLS stack moves. Certificates below wait on this lane."),
    5: ("Reissue certificates and keys",
        "Do these after the upgrade lane, so a new certificate lands on a stack that can serve it. "
        "Where you control the clients too, `cnsa_scan.py init-ca` issues ML-DSA-87 today."),
    6: ("Waiting on someone else",
        "Vendors, managed platforms and the public ecosystem. Track it, do not staff it."),
}


def lane_of(f: Finding) -> int:
    """Which lane a finding belongs in. First match wins."""
    if f.blocked:
        return 6
    t, c = f.title, f.category
    if c == "Certificate":
        # An expired certificate is an outage, not an algorithm change. It jumps the queue.
        return 1 if (t.startswith("Expired") or t.startswith("Certificate expires")) else 5
    if c == "Key file":
        return 1
    if c == "Code":
        return 3
    if c == "Binary":
        if "private key" in t.lower():
            return 3        # rebuild without the key: it ships with the next release
        return 4            # a crypto library version: the work is an upgrade
    if c.startswith("AWS"):
        return 2 if ("TLS 1.0" in t or "old TLS" in t or t.startswith("Listener policy")) else 5
    if c == "SSH":
        if t.startswith("SSH has no post-quantum"):
            return 4        # needs a newer OpenSSH
        if t.startswith("SSH host key"):
            return 2        # clients see a changed host key
        return 1
    if c == "TLS":
        if t.startswith("Weak key exchange groups"):
            return 2        # removing X25519/P-256 can break old clients
        if t.startswith("No post-quantum key exchange") or t.startswith("TLS 1.3 not supported"):
            return 4        # the stack has no ML-KEM at all
        return 1            # protocol, suite and group-order edits
    return 1


def roadmap(res: Results) -> dict[int, list[tuple[Finding, int]]]:
    """Lane number -> [(representative finding, how many like it)], worst first."""
    out: dict[int, dict[tuple, list[Finding]]] = {}
    for f in res.findings:
        if f.severity in ("info", "pass"):
            continue
        key = (f.severity, f.category, re.sub(r"\(\d+ hits.*\)", "", f.title).strip())
        out.setdefault(lane_of(f), {}).setdefault(key, []).append(f)
    return {ln: [(v[0], len(v)) for _, v in sorted(g.items(), key=lambda kv: (SEV_ORDER[kv[0][0]], -len(kv[1])))]
            for ln, g in sorted(out.items())}


def readiness_score(res: Results) -> int | None:
    vals = [STATUS[a.status][2] for a in res.assets if STATUS[a.status][2] is not None]
    return round(sum(vals) / len(vals)) if vals else None


def severity_counts(res: Results) -> dict[str, int]:
    """Findings per severity, leaving out blocked ones: they drive the console line and the exit code,
    and a gap nobody can close must not fail a CI build on every run."""
    return {s: sum(1 for x in res.findings if x.severity == s and not x.blocked)
            for s in ("critical", "high", "medium", "low")}


def achievable_score(res: Results) -> int | None:
    """Same average, leaving out assets whose only remaining gap nobody can close yet."""
    vals = [STATUS[a.status][2] for a in res.assets
            if STATUS[a.status][2] is not None and not a.extra.get("blocked")]
    return round(sum(vals) / len(vals)) if vals else None


def _cell(v) -> str:
    """Stop spreadsheet formula injection from server-controlled text (cert names, banners)."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def tls_handshakes(quick: bool) -> int:
    """Most handshakes scan_tls makes to one endpoint: certificate, versions, groups, then suites."""
    n = 1 + 4 + len(PQ_GROUPS) + len(CLASSIC_GROUPS)
    return n if quick else n + len(TLS13_SUITES) + len(TLS12_PROBES)


def write_manifest(out: str, args, targets: list[Target], started: dt.datetime,
                   finished: dt.datetime | None) -> str:
    """scan-manifest.json: what will be (or was) scanned, from where, how fast. Hand it to the target's
    security team before the scan so the traffic is not mistaken for an automated attack."""
    def local_ip() -> str | None:
        # Asks the OS which interface would route to the first target. A UDP connect sends no packet.
        host = next((t.host for t in targets), "192.0.2.1")
        try:
            with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((host, 9))
                return s.getsockname()[0]
        except OSError:
            return None

    manifest = {
        "tool": f"cnsa-scan {VERSION}",
        "status": "finished" if finished else "planned",
        "started_utc": started.isoformat(timespec="seconds") if finished else None,
        "finished_utc": finished.isoformat(timespec="seconds") if finished else None,
        "written_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "organization": args.org or None,
        "source": {
            "public_ip": args.source_ip,
            "local_ip": local_ip(),
            "hostname": socket.gethostname(),
            "note": None if args.source_ip else "Public IP not looked up. Pass --source-ip so the security team can match it.",
        },
        "traffic": {
            "max_new_connections_per_second": RATE.rate,
            "parallel_endpoints": args.workers,
            "handshake_timeout_seconds": args.timeout,
            "cipher_suite_tests": not args.quick,
            "what_it_does": ("TLS and SSH handshakes only: no login attempts, no credentials, no payloads. "
                             f"Up to {tls_handshakes(False)} TLS handshakes per endpoint "
                             f"({tls_handshakes(True)} with --quick), one connection per SSH endpoint."),
            "http_user_agent": f"cnsa-scan/{VERSION} (used only for the crt.sh lookup)",
        },
        "networks_to_sweep": [{"cidr": c, "ports": args.ports} for c in args.cidr],
        "domains_from_certificate_transparency": args.domain,
        "endpoints": [{"host": t.host, "port": t.port, "protocol": t.proto, "starttls": t.starttls,
                       "found_by": t.source} for t in targets],
    }
    path = os.path.join(out, "scan-manifest.json")
    with open(path, "w") as f:
        json.dump(manifest, f, indent=2)
    return path


def write_csvs(res: Results, out: str) -> None:
    with open(os.path.join(out, "findings.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Do next", "Lane", "Severity", "NSA step", "Category", "Asset", "Title", "Detail", "Fix",
                    "Source", "Owner", "Status", "Blocked on"])
        for x in sorted(res.findings, key=lambda x: (lane_of(x), SEV_ORDER[x.severity], x.nsa_step)):
            ln = lane_of(x)
            w.writerow([_cell(c) for c in (ln, LANES[ln][0], x.severity, x.nsa_step, x.category, x.asset, x.title,
                                           x.detail, x.fix, x.source, "",
                                           "Blocked" if x.blocked else "Open", x.blocked)])
    with open(os.path.join(out, "inventory.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Type", "Location", "Summary", "Rating", "Found by", "Owner", "Make/Model/Patch", "Can upgrade?",
                    "Plan", "Blocked on"])
        for a in sorted(res.assets, key=lambda a: (a.kind, STATUS_RANK[a.status])):
            w.writerow([_cell(c) for c in (a.kind, a.location, a.summary, STATUS[a.status][0], a.source, "", "", "", "",
                                           a.extra.get("blocked", ""))])


def write_cbom(res: Results, out: str, org: str) -> None:
    comps = []
    for ref, a in res.algorithms.items():
        comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": a["name"],
                "cryptoProperties": {"assetType": "algorithm",
                                     "algorithmProperties": {"primitive": a["primitive"]}},
                "properties": [{"name": "cnsa-scan:rating", "value": STATUS[a["status"]][0]}]}
        if a["occ"]:
            comp["evidence"] = {"occurrences": a["occ"]}
        comps.append(comp)
    for i, a in enumerate(res.assets):
        if a.kind == "certificate":
            e = a.extra
            comps.append({"type": "cryptographic-asset", "bom-ref": f"cert-{i}", "name": e["subject"][:200],
                          "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                              "subjectName": e["subject"], "issuerName": e["issuer"],
                              "notValidBefore": e["not_before"], "notValidAfter": e["not_after"],
                              "signatureAlgorithmRef": e["sig_ref"], "subjectPublicKeyRef": e["key_ref"],
                              "certificateFormat": "X.509"}},
                          "evidence": {"occurrences": [{"location": a.location}]},
                          "properties": [{"name": "cnsa-scan:sha256", "value": e["sha256"]},
                                         {"name": "cnsa-scan:rating", "value": STATUS[a.status][0]}]})
        elif a.kind == "tls-endpoint" and a.status != "info":
            vers = [v.split()[-1] for v, ok in a.extra.get("versions", {}).items() if ok]
            comps.append({"type": "cryptographic-asset", "bom-ref": f"tls-{i}", "name": f"TLS {a.location}",
                          "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                              "type": "tls", "version": ",".join(vers)}},
                          "evidence": {"occurrences": [{"location": a.location}]},
                          "properties": [{"name": "cnsa-scan:rating", "value": STATUS[a.status][0]}]})
        elif a.kind == "ssh-endpoint" and a.status != "info":
            comps.append({"type": "cryptographic-asset", "bom-ref": f"ssh-{i}", "name": f"SSH {a.location}",
                          "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "ssh"}},
                          "evidence": {"occurrences": [{"location": a.location}]},
                          "properties": [{"name": "cnsa-scan:rating", "value": STATUS[a.status][0]}]})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": NOW.isoformat(timespec="seconds"),
                        "tools": {"components": [{"type": "application", "name": "cnsa_scan", "version": VERSION}]},
                        "component": {"type": "application", "name": org or "scanned-environment",
                                      "bom-ref": "root"}},
           "components": comps}
    with open(os.path.join(out, "cbom.json"), "w") as f:
        json.dump(bom, f, indent=2, default=str)


LOGO_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="44" height="44" style="vertical-align:middle;margin-right:10px" role="img" aria-label="cnsa-scan logo"><g><g stroke="#005F85" stroke-width="1.6" stroke-linecap="round" opacity="0.55"><line x1="34.0" y1="40.5" x2="49.0" y2="40.5"/><line x1="34.0" y1="40.5" x2="39.0" y2="53.5"/><line x1="39.0" y1="53.5" x2="54.0" y2="53.5"/><line x1="39.0" y1="53.5" x2="44.0" y2="66.5"/><line x1="44.0" y1="66.5" x2="59.0" y2="66.5"/><line x1="49.0" y1="40.5" x2="64.0" y2="40.5"/><line x1="49.0" y1="40.5" x2="54.0" y2="53.5"/><line x1="54.0" y1="53.5" x2="69.0" y2="53.5"/><line x1="54.0" y1="53.5" x2="59.0" y2="66.5"/><line x1="59.0" y1="66.5" x2="74.0" y2="66.5"/><line x1="59.0" y1="66.5" x2="64.0" y2="79.5"/><line x1="64.0" y1="79.5" x2="79.0" y2="79.5"/><line x1="64.0" y1="40.5" x2="69.0" y2="53.5"/><line x1="69.0" y1="53.5" x2="84.0" y2="53.5"/><line x1="69.0" y1="53.5" x2="74.0" y2="66.5"/><line x1="74.0" y1="66.5" x2="89.0" y2="66.5"/><line x1="74.0" y1="66.5" x2="79.0" y2="79.5"/><line x1="79.0" y1="79.5" x2="94.0" y2="79.5"/><line x1="84.0" y1="53.5" x2="89.0" y2="66.5"/><line x1="89.0" y1="66.5" x2="94.0" y2="79.5"/></g><g fill="#005F85"><circle cx="34.0" cy="40.5" r="3"/><circle cx="39.0" cy="53.5" r="3"/><circle cx="44.0" cy="66.5" r="3"/><circle cx="49.0" cy="40.5" r="3"/><circle cx="54.0" cy="53.5" r="3"/><circle cx="59.0" cy="66.5" r="3"/><circle cx="64.0" cy="79.5" r="3"/><circle cx="64.0" cy="40.5" r="3"/><circle cx="74.0" cy="66.5" r="3"/><circle cx="79.0" cy="79.5" r="3"/><circle cx="84.0" cy="53.5" r="3"/><circle cx="89.0" cy="66.5" r="3"/><circle cx="94.0" cy="79.5" r="3"/></g><line x1="69.0" y1="53.5" x2="81.0" y2="53.5" stroke="#E8933A" stroke-width="3.6" stroke-linecap="round"/><path d="M77.0 48.5 L83.0 53.5 L77.0 58.5" fill="none" stroke="#E8933A" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/><circle cx="69.0" cy="53.5" r="4.6" fill="#E8933A"/><path d="M64 8 L108 23 V58 C108 87 90 107 64 120 C38 107 20 87 20 58 V23 Z" fill="none" stroke="#005F85" stroke-width="7" stroke-linejoin="round"/></g></svg>'

CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1b;--mute:#6b6b66;--line:#e4e3de;
--critical:#b42318;--high:#d9480f;--medium:#b7791f;--low:#2f6f9f;--info:#6b6b66;--pass:#2b8a3e}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
background:var(--bg);color:var(--ink)}main{max-width:1180px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:36px 0 12px;padding-top:8px;border-top:1px solid var(--line)}
.mute{color:var(--mute)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:20px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:26px;line-height:1.1}.card span{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--mute);background:#fbfbf9}
tr:last-child td{border-bottom:0}td.wrap{word-break:break-word;max-width:420px}
.sev{display:inline-block;padding:1px 8px;border-radius:99px;color:#fff;font-size:12px;font-weight:600;text-transform:capitalize}
.critical{background:var(--critical)}.high{background:var(--high)}.medium{background:var(--medium)}
.low{background:var(--low)}.info{background:var(--info)}.pass{background:var(--pass)}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--line);margin:6px 0 2px}
.filters button{border:1px solid var(--line);background:var(--card);border-radius:99px;padding:4px 12px;margin:0 6px 8px 0;cursor:pointer}
.filters button.on{background:var(--ink);color:#fff;border-color:var(--ink)}
ul{margin:6px 0 0 18px;padding:0}code{background:#efeee9;padding:1px 5px;border-radius:4px}
@media print{.filters{display:none}}
"""


def write_html(res: Results, out: str, meta: dict) -> None:
    e = html.escape
    counts = {s: 0 for s in SEV_ORDER}
    for x in res.findings:
        if not x.blocked:
            counts[x.severity] += 1
    stuck = [x for x in res.findings if x.blocked]
    score = readiness_score(res)
    reachable = achievable_score(res)
    kinds = {}
    for a in res.assets:
        kinds.setdefault(a.kind, []).append(a)

    # status mix bar
    mix = {s: 0 for s in STATUS}
    for a in res.assets:
        mix[a.status] += 1
    rated = sum(v for k, v in mix.items() if k != "info") or 1
    color = {"pass": "var(--pass)", "pq": "var(--low)", "interim": "var(--medium)", "weak": "var(--high)",
             "broken": "var(--critical)"}
    bar = "".join(f'<div style="width:{mix[s] * 100 / rated:.1f}%;background:{color[s]}" title="{e(STATUS[s][0])}: {mix[s]}"></div>'
                  for s in ("pass", "pq", "interim", "weak", "broken") if mix[s])
    legend = " &nbsp; ".join(f'<span class="sev {STATUS[s][1]}">{mix[s]}</span> {e(STATUS[s][0])}'
                             for s in ("pass", "pq", "interim", "weak", "broken"))

    # top issues grouped
    groups: dict[tuple, list[Finding]] = {}
    for x in res.findings:
        if x.severity in ("info", "pass") or x.blocked:
            continue
        title = re.sub(r"\(\d+ hits.*\)", "", x.title).strip()
        groups.setdefault((x.severity, x.nsa_step, x.category, title), []).append(x)
    top = sorted(groups.items(), key=lambda kv: (SEV_ORDER[kv[0][0]], -len(kv[1])))[:12]

    # per NSA step
    by_step = {k: [] for k in NSA_STEPS}
    for x in res.findings:
        if not x.blocked:
            by_step[x.nsa_step].append(x)

    def sev(s):
        return f'<span class="sev {s}">{e(s)}</span>'

    p = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
         f"<title>PQC Readiness Report - {e(meta['org'])}</title><style>{CSS}</style></head><body><main>"]
    p.append(f"<h1>{LOGO_SVG}Post-Quantum Readiness Report</h1><div class='mute'>{e(meta['org'])} &middot; scanned "
             f"{NOW:%Y-%m-%d %H:%M} UTC &middot; cnsa_scan {VERSION} &middot; {e(meta['openssl'])}</div>")
    p.append("<div class='cards'>")
    p.append(f"<div class='card'><span>Readiness score</span><b>{score if score is not None else '-'}</b>"
             f"<span>of 100</span></div>")
    if reachable is not None and reachable != score:
        p.append(f"<div class='card'><span>Score you control</span><b>{reachable}</b>"
                 f"<span>blocked items left out</span></div>")
    for s in ("critical", "high", "medium", "low"):
        p.append(f"<div class='card'><span>{s}</span><b style='color:var(--{s})'>{counts[s]}</b><span>findings</span></div>")
    if stuck:
        p.append(f"<div class='card'><span>blocked</span><b>{len(stuck)}</b><span>no action today</span></div>")
    p.append(f"<div class='card'><span>Assets</span><b>{len(res.assets)}</b><span>in inventory</span></div></div>")
    p.append(f"<div class='bar'>{bar}</div><div class='mute' style='font-size:12px'>{legend}</div>")
    p.append("<p class='mute'>Ratings follow NSA CNSA 2.0 (quantum safe) and CNSA 1.0 (approved now, not quantum safe), "
             "per NSA PP-26-4956 <i>Immediate Actions to Push Toward Post-Quantum</i>. The score is a simple average "
             "of asset ratings, for tracking progress between scans." +
             (" Items listed under <i>Blocked on the ecosystem</i> are rated but kept out of the severity counts "
              "and out of the second score, because no configuration change closes them." if stuck else "") + "</p>")

    p.append("<h2>Scope</h2><ul>")
    for k, v in meta["scope"].items():
        p.append(f"<li><b>{e(k)}:</b> {e(str(v))}</li>")
    p.append("</ul>")

    if res.coverage:
        p.append("<h2>Coverage</h2><p class='mute'>What was read and what was skipped. A clean result only covers what was read: "
                 "it does not prove a skipped file or system is free of weak crypto.</p>"
                 "<table><tr><th>Area</th><th>Folder</th><th>Read</th><th>Skipped (type)</th><th>Skipped (size)</th><th>Unreadable</th></tr>")
        for area, root, st in res.coverage:
            p.append(f"<tr><td>{e(area)}</td><td class='wrap'>{e(root)}</td><td>{st['read']}</td><td>{st['skipped_type']}</td>"
                     f"<td>{st['skipped_size']}</td><td>{st['unreadable']}</td></tr>")
        p.append("</table>")
    p.append("<h2>Top issues</h2><table><tr><th>Severity</th><th>NSA step</th><th>Issue</th><th>Count</th><th>Fix</th></tr>")
    for (s, step, cat, title), xs in top:
        p.append(f"<tr><td>{sev(s)}</td><td>{step}</td><td><b>{e(cat)}</b>: {e(title)}</td><td>{len(xs)}</td>"
                 f"<td class='wrap'>{e(xs[0].fix)}</td></tr>")
    if not top:
        p.append("<tr><td colspan=5 class='mute'>No issues above info level.</td></tr>")
    p.append("</table>")

    plan = roadmap(res)
    if plan:
        p.append("<h2>What to do next</h2><p class='mute'>Every finding above info level, sorted by what the work "
                 "actually is, in the order the work has to happen. Lanes are not priorities: lane 4 blocks lane 5, "
                 "so an endpoint whose TLS stack has no ML-KEM cannot use a new certificate yet. One rule runs "
                 "through all of it: <b>key exchange before signatures</b>. Only confidentiality is retroactive. "
                 "Traffic captured today gets read later, while a weak signature can only be abused once the machine "
                 "exists.</p>")
        p.append("<table><tr><th>Do next</th><th>Severity</th><th>Issue</th><th>Items</th><th>Action</th></tr>")
        for ln, rows in plan.items():
            name, why = LANES[ln]
            p.append(f"<tr><td colspan=5 style='background:var(--paper,#f4f4f5)'><b>{ln}. {e(name)}</b> "
                     f"<span class='mute'>&middot; {e(why)}</span></td></tr>")
            for f, cnt in rows:
                act = "see Blocked on the ecosystem below" if ln == 6 else f.fix
                p.append(f"<tr><td></td><td>{sev(f.severity)}</td><td><b>{e(f.category)}</b>: {e(f.title)}</td>"
                         f"<td>{cnt}</td><td class='wrap'>{e(act)}</td></tr>")
        p.append("</table>")

    if stuck:
        bl: dict[tuple, list[Finding]] = {}
        for x in stuck:
            bl.setdefault((x.category, re.sub(r"\(\d+ hits.*\)", "", x.title).strip(), x.blocked), []).append(x)
        p.append("<h2>Blocked on the ecosystem</h2><p class='mute'>Real gaps against CNSA 2.0 with no action available "
                 "today. They are not misconfiguration and no setting closes them: the missing pieces belong to "
                 "browsers and public certificate authorities. Left out of the severity counts above so they do not "
                 "compete with work your team can do. Where you control both the client and the server, you are not "
                 "waiting on anyone: <code>cnsa_scan.py init-ca</code> issues ML-DSA-87 certificates from your own "
                 "root.</p><table><tr><th>Area</th><th>Gap</th><th>Assets</th><th>Waiting on</th></tr>")
        for (cat, title, why), xs in sorted(bl.items(), key=lambda kv: -len(kv[1])):
            p.append(f"<tr><td>{e(cat)}</td><td><b>{e(title)}</b></td><td>{len(xs)}</td>"
                     f"<td class='wrap'>{e(why)}</td></tr>")
        p.append("</table>")

    p.append("<h2>Plan by NSA step</h2><table><tr><th>Step</th><th>Action</th><th>Open findings</th><th>Worst</th></tr>")
    for k, name in NSA_STEPS.items():
        xs = [x for x in by_step[k] if x.severity not in ("info", "pass")]
        w = min((x.severity for x in xs), key=lambda s: SEV_ORDER[s]) if xs else "pass"
        note = {1: f"{len(res.assets)} assets found. Fill Owner and Make/Model in inventory.csv.",
                6: "Use inventory.csv 'Can upgrade?' column to build the mitigation plan."}.get(k, "")
        p.append(f"<tr><td>{k}</td><td><b>{e(name)}</b><br><span class='mute'>{e(note)}</span></td><td>{len(xs)}</td><td>{sev(w)}</td></tr>")
    p.append("</table>")

    p.append("<h2>All findings</h2><div class='filters'>")
    for s in ("all", "critical", "high", "medium", "low", "info"):
        p.append(f"<button data-f='{s}' class='{'on' if s == 'all' else ''}'>{s}</button>")
    p.append("</div><table id='ft'><tr><th>Severity</th><th>Step</th><th>Asset</th><th>Finding</th><th>Fix</th></tr>")
    for x in sorted(res.findings, key=lambda x: (SEV_ORDER[x.severity], x.nsa_step, x.asset)):
        p.append(f"<tr data-s='{x.severity}'><td>{sev(x.severity)}</td><td>{x.nsa_step}</td><td class='wrap'>{e(x.asset)}"
                 f"<br><span class='mute'>{e(x.source)}</span></td><td class='wrap'><b>{e(x.title)}</b><br>"
                 f"<span class='mute'>{e(x.detail)}</span></td><td class='wrap'>{e(x.fix)}</td></tr>")
    p.append("</table>")

    titles = {"tls-endpoint": "TLS endpoints", "ssh-endpoint": "SSH endpoints", "certificate": "Certificates",
              "aws-resource": "AWS resources", "code-usage": "Crypto in source code"}
    p.append("<h2>Inventory</h2>")
    for kind in ("tls-endpoint", "ssh-endpoint", "certificate", "aws-resource", "code-usage"):
        rows = kinds.get(kind)
        if not rows:
            continue
        p.append(f"<h3>{titles[kind]} ({len(rows)})</h3><table><tr><th>Rating</th><th>Location</th><th>Details</th><th>Found by</th></tr>")
        for a in sorted(rows, key=lambda a: (STATUS_RANK[a.status], a.location)):
            p.append(f"<tr><td>{sev(STATUS[a.status][1])}<br><span class='mute' style='font-size:12px'>{e(STATUS[a.status][0])}</span></td>"
                     f"<td class='wrap'>{e(a.location)}</td><td class='wrap'>{e(a.summary)}</td><td>{e(a.source)}</td></tr>")
        p.append("</table>")

    p.append("<h2>Limits of this scan</h2><ul>"
             "<li><b>A clean result is not proof.</b> Findings are real enough to act on, but anything not read (see Coverage) or "
             "not matched by a rule can still hold weak crypto.</li>"
             "<li>Binary and firmware results come from strings and embedded certificates only. Compressed or encrypted firmware, "
             "algorithms with no readable names, and crypto in hardware are missed. HSMs, VPN appliances, Wi-Fi and identity cards "
             "need written PQC statements from vendors (see ASD/CISA/NSA <i>Post-quantum questions to ask your vendors</i>).</li>"
             "<li>Code results come from pattern matching. Review each hit; use CBOMkit or sonar-cryptography for deep analysis.</li>"
             "<li>IPsec/IKE, RDP and internal service-to-service traffic need separate checks (traffic sensors, config review).</li>"
             "<li>AWS ratings use policy names; the live TLS results are the ground truth.</li></ul>")
    if res.notes:
        p.append("<h2>Scan notes</h2><ul>" + "".join(f"<li class='mute'>{e(n)}</li>" for n in res.notes) + "</ul>")
    p.append("""<script>document.querySelectorAll('.filters button').forEach(b=>b.onclick=()=>{
document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
const f=b.dataset.f;document.querySelectorAll('#ft tr[data-s]').forEach(r=>{r.style.display=(f==='all'||r.dataset.s===f)?'':'none'})})</script>""")
    p.append("</main></body></html>")
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write("".join(p))



# --------------------------------------------------------------------------
# Interactive wizard
# --------------------------------------------------------------------------
def _ask(prompt: str, default: str = "") -> str:
    d = f" [{default}]" if default else ""
    try:
        v = input(f"  {prompt}{d}: ").strip()
    except EOFError:
        v = ""
    return v or default


def _yes(prompt: str, default: bool = False) -> bool:
    v = _ask(prompt + (" (Y/n)" if default else " (y/N)"), "").lower()
    return default if not v else v.startswith("y")


def _list(prompt: str) -> list[str]:
    v = _ask(prompt + " (comma separated)")
    return [x.strip() for x in v.split(",") if x.strip()]


def wizard() -> list[str]:
    """Ask questions and return the matching command-line arguments."""
    print("\n=== PQC Readiness Scanner (NSA CNSA 2.0) ===\n")
    print("  Only scan systems you own or have written permission to scan.")
    if not _yes("Do you have permission to scan the systems you will enter?"):
        raise SystemExit("Stopped. Get written permission first.")
    a: list[str] = []
    org = _ask("\nOrganization name for the report", "My Organization")
    a += ["--org", org]

    print("\n  What do you want to scan?")
    menu = [("1", "Public domains (find hostnames from Certificate Transparency)"),
            ("2", "Internal network ranges (CIDR sweep)"),
            ("3", "A file with a list of hosts"),
            ("4", "Specific hosts I will type now"),
            ("5", "AWS account (read-only)"),
            ("6", "Folders with certificate files"),
            ("7", "Source code folders")]
    for k, label in menu:
        print(f"    {k}) {label}")
    picks = set(_ask("Pick one or more (for example 1,4,6)", "4").replace(" ", "").split(","))

    if "1" in picks:
        for d in _list("Domains, for example acme.com"):
            a += ["--domain", d]
        if _yes("Skip names that do not resolve in DNS?", True):
            a.append("--skip-unresolved")
    if "2" in picks:
        for c in _list("Networks, for example 10.0.0.0/24"):
            a += ["--cidr", c]
        ports = _ask("Ports to check", ",".join(map(str, SWEEP_PORTS)))
        a += ["--ports", ports]
    if "3" in picks:
        while True:
            f = _ask("Path to hosts file (one host[:port] per line)")
            if f and os.path.isfile(os.path.expanduser(f)):
                a += ["--targets", os.path.expanduser(f)]
                break
            print("    File not found, try again (or press Ctrl+C to quit).")
    if "4" in picks:
        for t in _list("Hosts, for example www.acme.com, api.acme.com:8443, ssh://10.0.0.5"):
            a += ["--target", t]
    if "5" in picks:
        prof = _ask("AWS profile name (empty for default)")
        if prof:
            a += ["--aws-profile", prof]
        for r in _list("AWS regions") or []:
            a += ["--aws-region", r]
        a.append("--aws")
    if "6" in picks:
        for d in _list("Certificate folders, for example /etc/ssl"):
            a += ["--cert-dir", os.path.expanduser(d)]
    if "7" in picks:
        for d in _list("Code folders, for example ~/src/app"):
            a += ["--code-dir", os.path.expanduser(d)]

    print()
    if not _yes("Full test of cipher suites? (slower, more detail)", True):
        a.append("--quick")
    out = _ask("Output folder", f"cnsa-report-{NOW:%Y%m%d-%H%M}")
    a += ["--out", out]

    shown = " ".join(x if " " not in x else f'"{x}"' for x in a)
    print(f"\n  Same scan without questions next time:\n    python3 cnsa_scan.py {shown}\n")
    if not _yes("Start the scan now?", True):
        raise SystemExit("Cancelled.")
    return a

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# init-ca: a private CNSA 2.0 CA
#
# Public CAs cannot issue ML-DSA certificates and browsers cannot verify them.
# Neither limit applies where you own the client and the server, so an internal
# service can be fully CNSA 2.0 today. This issues that PKI.
# --------------------------------------------------------------------------
LEAF_EXT = """basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName={san}
"""


def _ossl_run(cmd: list[str], what: str) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit(f"{what} failed:\n{(p.stderr or p.stdout).strip()}")
    return p.stdout


def _ossl_mldsa(path: str | None) -> tuple[str, str]:
    """Return (openssl path, version text), or exit if it cannot do ML-DSA-87."""
    exe = path or shutil.which("openssl")
    if not exe:
        raise SystemExit("openssl binary not found. Install OpenSSL 3.5+ or pass --openssl PATH.")
    ver = subprocess.run([exe, "version"], capture_output=True, text=True).stdout.strip()
    sigs = subprocess.run([exe, "list", "-signature-algorithms"], capture_output=True, text=True).stdout.upper()
    if "ML-DSA-87" not in sigs:
        hint = ("macOS: brew install openssl@3 and pass --openssl /opt/homebrew/opt/openssl@3/bin/openssl"
                if sys.platform == "darwin" else "Install OpenSSL 3.5 or later and pass --openssl PATH")
        raise SystemExit(f"{ver or exe} cannot issue ML-DSA certificates. ML-DSA needs OpenSSL 3.5+.\n{hint}")
    return exe, ver


def _san(hosts: list[str]) -> str:
    parts = []
    for h in hosts:
        h = h.strip()
        if not h:
            continue
        try:
            ipaddress.ip_address(h)
            parts.append(f"IP:{h}")
        except ValueError:
            parts.append(f"DNS:{h}")
    return ",".join(parts)


def init_ca(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="cnsa_scan.py init-ca",
        description="Create a private CNSA 2.0 certificate authority (ML-DSA-87) and issue server certificates "
                    "from it. For systems where you control both the client and the server.",
        epilog="Only issue certificates for systems you own. The root key this writes can impersonate every name "
               "you sign with it: keep ca.key off shared drives and out of git.")
    ap.add_argument("--host", action="append", default=[],
                    help="DNS name or IP for the server certificate, repeatable. Omit to create the root only.")
    ap.add_argument("--dir", default="cnsa-pki", help="output folder (default cnsa-pki)")
    ap.add_argument("--name", default="CNSA 2.0 Internal Root", help="root CA common name")
    ap.add_argument("--days", type=int, default=MAX_PRIVATE_CERT_DAYS,
                    help=f"server certificate lifetime (default {MAX_PRIVATE_CERT_DAYS})")
    ap.add_argument("--ca-days", type=int, default=3650, help="root lifetime (default 3650)")
    ap.add_argument("--openssl", help="path to an OpenSSL 3.5+ binary")
    ap.add_argument("--force", action="store_true", help="overwrite an existing server certificate")
    a = ap.parse_args(argv)

    exe, ver = _ossl_mldsa(a.openssl)
    d = a.dir
    os.makedirs(d, exist_ok=True)
    ca_key, ca_crt = os.path.join(d, "ca.key"), os.path.join(d, "ca.crt")
    made_root = False

    if os.path.exists(ca_key) and os.path.exists(ca_crt):
        print(f"[cnsa_scan] reusing the root already in {d}", file=sys.stderr)
    elif os.path.exists(ca_key) or os.path.exists(ca_crt):
        raise SystemExit(f"{d} has half a root in it (one of ca.key / ca.crt). Move it aside and re-run.")
    else:
        _ossl_run([exe, "genpkey", "-algorithm", "ML-DSA-87", "-out", ca_key], "root key generation")
        os.chmod(ca_key, 0o600)
        _ossl_run([exe, "req", "-x509", "-new", "-key", ca_key, "-out", ca_crt, "-days", str(a.ca_days),
                   "-subj", f"/CN={a.name}",
                   "-addext", "basicConstraints=critical,CA:TRUE",
                   "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                   "-addext", "subjectKeyIdentifier=hash"], "root certificate")
        made_root = True
        print(f"[cnsa_scan] root created: {ca_crt}", file=sys.stderr)

    leaf = ""
    if a.host:
        san = _san(a.host)
        if not san:
            raise SystemExit("--host gave no usable DNS name or IP.")
        base = re.sub(r"[^A-Za-z0-9._-]+", "-", a.host[0]).strip("-") or "server"
        key, csr, crt = (os.path.join(d, base + x) for x in (".key", ".csr", ".crt"))
        if os.path.exists(crt) and not a.force:
            raise SystemExit(f"{crt} exists. Pass --force to replace it, or use a different --host order.")
        _ossl_run([exe, "genpkey", "-algorithm", "ML-DSA-87", "-out", key], "server key generation")
        os.chmod(key, 0o600)
        _ossl_run([exe, "req", "-new", "-key", key, "-out", csr, "-subj", f"/CN={a.host[0]}"], "server CSR")
        ext = os.path.join(d, base + ".ext")
        with open(ext, "w") as f:
            f.write(LEAF_EXT.format(san=san))
        _ossl_run([exe, "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
                   "-out", crt, "-days", str(a.days), "-extfile", ext], "server certificate")
        os.remove(ext)
        os.remove(csr)
        leaf = crt
        print(f"[cnsa_scan] server certificate: {crt}  ({san})", file=sys.stderr)

    notes = os.path.join(d, "NOTES.md")
    with open(notes, "w") as f:
        f.write(_ca_notes(exe, ver, d, a, leaf))
    print(f"[cnsa_scan] what to do next: {notes}", file=sys.stderr)
    if made_root:
        print("[cnsa_scan] ca.key is a root key. Anyone holding it can impersonate every name you sign.",
              file=sys.stderr)
    print("[cnsa_scan] Browsers do not verify ML-DSA certificates yet, so do not put this in front of a "
          "browser-facing service. See NOTES.md.", file=sys.stderr)
    return 0


def _ca_notes(exe: str, ver: str, d: str, a, leaf: str) -> str:
    base = os.path.basename(leaf)[:-4] if leaf else ""
    verify = (f"{exe} verify -CAfile {d}/ca.crt {leaf}" if leaf else f"{exe} x509 -in {d}/ca.crt -noout -text")
    serve = (f"""{exe} s_server -accept 8443 -cert {d}/{base}.crt -key {d}/{base}.key \\
  -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384 -www

{exe} s_client -connect 127.0.0.1:8443 -CAfile {d}/ca.crt -groups MLKEM1024 \\
  </dev/null 2>/dev/null | grep -E 'signature type|group|Cipher is|Verify return'
""" if leaf else "")
    return f"""# Private CNSA 2.0 PKI

Created by cnsa_scan {VERSION} on {NOW:%Y-%m-%d %H:%M} UTC using {ver or exe}.

| File | What it is |
|---|---|
| `ca.key` | root private key, ML-DSA-87, mode 600. Anyone with it can impersonate every name you sign. Never commit it. |
| `ca.crt` | root certificate, valid {a.ca_days} days. This is the file you install on clients. |
{f"| `{base}.key` | server private key, ML-DSA-87, mode 600 |" if leaf else ""}
{f"| `{base}.crt` | server certificate, valid {a.days} days |" if leaf else ""}

This is CNSA 2.0 end to end: ML-DSA-87 signatures, and ML-KEM-1024 for the key exchange when you
set the group below. Nothing here waits on a public CA, because you are the CA.

## Check it

```
{verify}
```

{f"## Run it and see the handshake{chr(10)}{chr(10)}```{chr(10)}{serve}```{chr(10)}" if leaf else ""}
Expect `Peer signature type: mldsa87`, `Negotiated TLS1.3 group: MLKEM1024`,
`Cipher is TLS_AES_256_GCM_SHA384` and `Verify return code: 0 (ok)`.

## Read this before you deploy it

**No browser verifies an ML-DSA certificate today**, even from a root the machine trusts. Chrome is
expected to accept ML-DSA trust anchors for private PKI in a later release. Until it ships, put this
in front of machine-to-machine traffic only: service to service calls, internal APIs, agents,
message buses, anything where both ends are software you control and can point at `ca.crt`.

Clients need a TLS stack that speaks ML-DSA. OpenSSL 3.5+ does. A program is bound by whatever
library it links against, not by the `openssl` in your PATH, so check each one rather than assuming.

For a service that has to serve both, issue a P-384 certificate from your usual CA as well and
configure both, letting each client negotiate what it can.

## nginx

```
ssl_certificate     {d}/{base or 'server'}.crt;
ssl_certificate_key {d}/{base or 'server'}.key;
ssl_protocols       TLSv1.3;
ssl_ecdh_curve      MLKEM1024;
ssl_conf_command    Ciphersuites TLS_AES_256_GCM_SHA384;
```

nginx has to be built against OpenSSL 3.5+ for those last two lines. `nginx -V` prints what it used.

## Installing the root on clients

- Linux: copy `ca.crt` to `/usr/local/share/ca-certificates/` and run `update-ca-certificates`
- macOS: `sudo security add-trusted-cert -d -k /Library/Keychains/System.keychain {d}/ca.crt`
- Windows: `certutil -addstore -f Root {d}\\ca.crt`
- Python: `ssl.create_default_context(cafile="{d}/ca.crt")`
- Node: `NODE_EXTRA_CA_CERTS={d}/ca.crt`

Each of those trusts this root for every name it signs. Install it only on machines you administer.

## Renewal

Server certificates last {a.days} days. Re-issue with the same command; the root is reused:

```
python3 cnsa_scan.py init-ca --dir {d} --host {a.host[0] if a.host else 'internal.example.com'} --force
```

Then scan it, to confirm from the outside what it actually negotiates:

```
python3 cnsa_scan.py --target {(a.host[0] + ':8443') if a.host else 'internal.example.com:443'}
```

Run the renewal from cron so it does not depend on anyone remembering. This line renews on the 1st of
every month at 03:00 and reloads nginx; change the reload for your server:

```
0 3 1 * * python3 {os.path.abspath(__file__)} init-ca --dir {os.path.abspath(d)} {' '.join(f'--host {h}' for h in a.host) or '--host internal.example.com'} --force && nginx -s reload
```

A short life is the point: a stolen server key stops working when its certificate expires.
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Post-quantum crypto readiness scanner (NSA CNSA 2.0).",
                                 epilog="Only scan systems you own or have written permission to scan. "
                                        "Run `cnsa_scan.py init-ca --help` to create a private CNSA 2.0 CA.")
    g = ap.add_argument_group("what to scan")
    g.add_argument("--targets", action="append", default=[], help="file with host[:port] or scheme://host:port per line")
    g.add_argument("--target", action="append", default=[], help="single target, repeatable")
    g.add_argument("--domain", action="append", default=[], help="find hostnames via Certificate Transparency (crt.sh)")
    g.add_argument("--cidr", action="append", default=[], help="sweep a network for TLS/SSH ports")
    g.add_argument("--ports", default=",".join(map(str, SWEEP_PORTS)), help="ports for --cidr sweep")
    g.add_argument("--cert-dir", action="append", default=[], help="folder to search for certificate files")
    g.add_argument("--code-dir", action="append", default=[], help="source code or config folder to search for crypto usage")
    g.add_argument("--bin-dir", action="append", default=[], help="folder of binaries, packages or firmware images to search")
    g.add_argument("--bin-max-mb", type=int, default=200, help="largest binary to read, in MB (default 200)")
    g.add_argument("--aws", action="store_true", help="scan AWS (read-only) and add its endpoints as targets")
    g.add_argument("--aws-region", action="append", default=[], help="AWS region, repeatable")
    g.add_argument("--aws-profile", help="AWS profile name")
    o = ap.add_argument_group("options")
    o.add_argument("--out", help="output folder (default cnsa-report-<timestamp>)")
    o.add_argument("--org", default="", help="organization name for the report")
    o.add_argument("--openssl", help="path to OpenSSL 3.5+ binary")
    o.add_argument("--timeout", type=int, default=8, help="seconds per handshake (default 8)")
    o.add_argument("--workers", type=int, default=8, help="endpoints scanned in parallel (default 8)")
    o.add_argument("--quick", action="store_true", help="skip cipher suite tests")
    o.add_argument("--rate", type=float, help="at most this many new connections per second, across all workers")
    o.add_argument("--manifest-only", action="store_true",
                   help="write scan-manifest.json for the target's security team and stop, before any endpoint is touched")
    o.add_argument("--source-ip", help="public IP the scan comes from, recorded in scan-manifest.json")
    o.add_argument("--skip-unresolved", action="store_true", help="drop discovered names that do not resolve in DNS")
    o.add_argument("--max-hosts", type=int, default=4096, help="max hosts per --cidr (default 4096)")
    o.add_argument("-i", "--interactive", action="store_true", help="ask questions instead of using flags")
    o.add_argument("--no-open", action="store_true", help="do not offer to open the report")
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "init-ca":
        return init_ca(argv[1:])
    args = ap.parse_args(argv)
    sources = [args.targets, args.target, args.domain, args.cidr, args.cert_dir, args.code_dir, args.bin_dir, args.aws]
    if args.interactive or (not any(sources) and sys.stdin.isatty()):
        try:
            args = ap.parse_args(argv + wizard())
        except KeyboardInterrupt:
            raise SystemExit("\nCancelled.")

    if not any([args.targets, args.target, args.domain, args.cidr, args.cert_dir, args.code_dir, args.bin_dir, args.aws]):
        ap.error("nothing to scan. Give at least one of --target, --targets, --domain, --cidr, --cert-dir, --code-dir, --aws")

    out = args.out or f"cnsa-report-{NOW:%Y%m%d-%H%M}"
    os.makedirs(out, exist_ok=True)
    RATE.set(args.rate)
    started = dt.datetime.now(dt.timezone.utc)
    res = Results()
    scope: dict[str, object] = {}
    targets: dict[str, Target] = {}

    def add(t: Target | None) -> None:
        if t and t.key not in targets:
            targets[t.key] = t

    def log(msg: str) -> None:
        print(f"[cnsa_scan] {msg}", file=sys.stderr, flush=True)

    for path in args.targets:
        with open(path) as f:
            for line in f:
                add(parse_target(line, f"file:{os.path.basename(path)}"))
    for s in args.target:
        add(parse_target(s, "cli"))

    for d in args.domain:
        log(f"Certificate Transparency lookup for {d} ...")
        try:
            names = discover_crtsh(d, args.timeout)
            if args.skip_unresolved:
                with cf.ThreadPoolExecutor(32) as ex:
                    names = [n for n, ok in zip(names, ex.map(resolves, names)) if ok]
            for n in names:
                add(Target(n, 443, "tls", None, f"crt.sh:{d}"))
            log(f"  {len(names)} hostnames")
        except Exception as e:
            res.notes.append(f"crt.sh lookup for {d} failed: {e}")
            log(f"  failed: {e}")

    ports = [int(p) for p in args.ports.split(",") if p.strip()]
    for c in ([] if args.manifest_only else args.cidr):    # a sweep touches the network, so plan it, do not run it
        log(f"Sweeping {c} on {len(ports)} ports ...")
        found = discover_cidr(c, ports, min(args.timeout, 2), args.workers, args.max_hosts)
        with cf.ThreadPoolExecutor(max_workers=32) as ex:
            is_ssh = list(ex.map(lambda hp: hp[1] == 22 or sniff_ssh(hp[0], hp[1], 1.5), found))
        for (h, p), ssh in zip(found, is_ssh):
            add(parse_target(f"ssh://{h}:{p}" if ssh else f"{h}:{p}", f"sweep:{c}"))
        log(f"  {len(found)} open ports")

    if args.aws:
        log("Reading AWS (read-only) ...")
        for t in scan_aws(res, args.aws_region, args.aws_profile):
            add(t)

    if args.manifest_only:
        path = write_manifest(out, args, list(targets.values()), started, None)
        log(f"Manifest: {os.path.abspath(path)}. Nothing was scanned. Send it to the security team, then run "
            "the same command without --manifest-only.")
        return 0

    tls_t = [t for t in targets.values() if t.proto == "tls"]
    ssh_t = [t for t in targets.values() if t.proto == "ssh"]
    ossl = None
    if tls_t:
        ossl = OpenSSL(args.openssl, args.timeout)
        if not ossl.has_pq:
            log(f"WARNING: {ossl.version_text} has no ML-KEM. PQC key exchange will NOT be tested. Use OpenSSL 3.5+.")
        log(f"Scanning {len(tls_t)} TLS and {len(ssh_t)} SSH endpoints ...")
    elif ssh_t:
        log(f"Scanning {len(ssh_t)} SSH endpoints ...")

    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(scan_tls, res, ossl, t, args.quick) for t in tls_t]
        futs += [ex.submit(scan_ssh, res, t, args.timeout) for t in ssh_t]
        for i, fu in enumerate(cf.as_completed(futs), 1):
            try:
                fu.result()
            except Exception as e:
                res.notes.append(f"Endpoint scan error: {e}")
            if i % 10 == 0 or i == len(futs):
                log(f"  {i}/{len(futs)} done")

    for d in args.cert_dir:
        log(f"Searching certificates in {d} ...")
        scan_cert_dir(res, d)
    for d in args.code_dir:
        log(f"Searching code and configs in {d} ...")
        scan_code_dir(res, d)
    for d in args.bin_dir:
        log(f"Searching binaries and firmware in {d} ...")
        scan_bin_dir(res, d, args.bin_max_mb)

    srcs: dict[str, int] = {}
    for t in targets.values():
        srcs[t.source.split(":")[0]] = srcs.get(t.source.split(":")[0], 0) + 1
    scope["Endpoints"] = f"{len(tls_t)} TLS, {len(ssh_t)} SSH" + (f" (from {', '.join(f'{k} {v}' for k, v in srcs.items())})" if srcs else "")
    if args.domain:
        scope["Domains (CT logs)"] = ", ".join(args.domain)
    if args.cidr:
        scope["Networks swept"] = ", ".join(args.cidr)
    if args.cert_dir:
        scope["Certificate folders"] = ", ".join(args.cert_dir)
    if args.code_dir:
        scope["Code folders"] = ", ".join(args.code_dir)
    if args.bin_dir:
        scope["Binary folders"] = ", ".join(args.bin_dir)
    if args.aws:
        scope["AWS"] = ", ".join(args.aws_region) or "default region"
    scope["PQC TLS testing"] = "enabled" if (ossl and ossl.has_pq) else ("disabled (needs OpenSSL 3.5+)" if ossl else "n/a")

    meta = {"org": args.org or "Unnamed organization", "scope": scope,
            "openssl": ossl.version_text if ossl else "openssl not used"}
    write_csvs(res, out)
    write_cbom(res, out, args.org)
    write_html(res, out, meta)
    write_manifest(out, args, list(targets.values()), started, dt.datetime.now(dt.timezone.utc))
    c = severity_counts(res)
    log(f"Done. {len(res.assets)} assets, findings: {c}. Score {readiness_score(res)}.")
    plan = roadmap(res)
    for ln in sorted(plan):
        items = sum(cnt for _, cnt in plan[ln])
        log(f"  {ln}. {LANES[ln][0]}: {items}")
    report = os.path.abspath(os.path.join(out, 'report.html'))
    log(f"Report: {report}")
    if sys.stdin.isatty() and not args.no_open and _yes("Open the report in your browser?", True):
        import webbrowser
        webbrowser.open("file://" + report.replace(os.sep, "/") if os.name != "nt" else report)
    return 2 if c["critical"] else (1 if c["high"] else 0)


if __name__ == "__main__":
    sys.exit(main())
