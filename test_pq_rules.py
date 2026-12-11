"""Unit tests for the PQC rating rules (simulates OpenSSL 3.5 probe answers)."""
import cnsa_scan as P

class FakeSSL:
    has_pq = True; version_text = "OpenSSL 3.5.4 (simulated)"
    def __init__(self, accept): self.accept = accept
    def probe(self, t, args):
        if "-groups" in args:
            return args[args.index("-groups") + 1] in self.accept["groups"], ""
        if "-tls1" in args or "-tls1_1" in args: return False, ""
        if "-ciphersuites" in args: return args[args.index("-ciphersuites") + 1] == "TLS_AES_256_GCM_SHA384", ""
        if "-cipher" in args: return False, ""
        return True, "CONNECTED(3)\nNegotiated TLS1.3 group: " + self.accept["groups"][0] + "\nCipher is TLS_AES_256_GCM_SHA384\n"

def run(groups):
    r = P.Results(); t = P.Target("example.test", 443, "tls", None, "test")
    P.scan_tls(r, FakeSSL({"groups": groups}), t, quick=False)
    ep = [a for a in r.assets if a.kind == "tls-endpoint"][0]
    return ep.status, {f.title.split(":")[0] for f in r.findings}

def test_cnsa2():
    st, f = run(["SecP384r1MLKEM1024", "secp384r1"])
    assert st == "pass", st
    assert "No post-quantum key exchange" not in f

def test_browser_hybrid():
    st, f = run(["X25519MLKEM768", "x25519", "secp384r1"])
    assert st == "weak", st          # x25519 accepted drags it down
    assert "PQC hybrid enabled but not CNSA 2.0" in f
    assert "Weak key exchange groups accepted" in f

def test_hybrid_768_only_strict():
    st, f = run(["X25519MLKEM768", "secp384r1"])
    assert st == "pq", st

def test_classic_only():
    st, f = run(["secp384r1"])
    assert st == "interim", st
    assert "No post-quantum key exchange" in f

def test_keys():
    assert P.classify_key("RSA", 2048)[0] == "weak"
    assert P.classify_key("RSA", 1024)[0] == "broken"
    assert P.classify_key("RSA", 3072)[0] == "interim"
    assert P.classify_key("EC", curve="secp384r1")[0] == "interim"
    assert P.classify_key("EC", curve="secp256r1")[0] == "weak"
    assert P.classify_key("ML-DSA-87")[0] == "pass"
    assert P.classify_key("ML_DSA_65")[0] == "pq"
    assert P.SIG_OIDS["2.16.840.1.101.3.4.3.19"] == ("ML-DSA-87", "pass")

def test_targets():
    t = P.parse_target("smtp://mail.x.com", "t"); assert (t.port, t.starttls) == (25, "smtp")
    t = P.parse_target("db.x.com:5432", "t"); assert t.starttls == "postgres"
    t = P.parse_target("[2001:db8::1]:8443", "t"); assert (t.host, t.port) == ("2001:db8::1", 8443)
    t = P.parse_target("10.0.0.5:22", "t"); assert t.proto == "ssh"
    assert P.parse_target("# comment", "t") is None



def _rule_hits(line):
    return {n for n, rx, st, prim, step in P.CODE_RE if rx.search(line)}

def test_discovery_patterns():
    assert "Old TLS / SSL" in _rule_hits("cfg := &tls.Config{MinVersion: tls.VersionTLS10}")
    assert "Old TLS / SSL" in _rule_hits("p = SslProtocols.Tls11 | SslProtocols.Tls12;")
    assert "Old TLS / SSL" not in _rule_hits("p = SslProtocols.Tls12 | SslProtocols.Tls13;")
    assert "Old TLS / SSL" in _rule_hits('SSLContext.getInstance("TLSv1");')
    assert "Old TLS / SSL" in _rule_hits("ssl_protocols TLSv1 TLSv1.2;")
    assert "Old TLS / SSL" not in _rule_hits("ssl_protocols TLSv1.2 TLSv1.3;")
    assert "Old TLS / SSL" not in _rule_hits("MinProtocol = TLSv1.2")
    assert "SSH legacy algorithms" in _rule_hits("KexAlgorithms diffie-hellman-group14-sha1")
    assert "AES-256" in _rule_hits("Ciphers aes256-gcm@openssh.com")
    assert "SHA-384 / SHA-512" in _rule_hits("h := sha512.Sum384(data)")
    assert "PQC (ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS)" in _rule_hits("KexAlgorithms mlkem768x25519-sha256")
    assert "Ed25519 / X25519" not in _rule_hits("ssl_ecdh_curve X25519MLKEM768;")

def test_extensionless_files(tmp=None):
    import tempfile, os
    d = tempfile.mkdtemp()
    for name, body in (("sshd_config", b"Ciphers aes128-cbc\n"), ("deploy", b"#!/bin/sh\necho hi\n"), ("blob", b"\x00\x01\x02")):
        open(os.path.join(d, name), "wb").write(body)
    assert P.code_candidate(os.path.join(d, "sshd_config"))
    assert P.code_candidate(os.path.join(d, "deploy"))
    assert not P.code_candidate(os.path.join(d, "blob"))

def test_csv_injection():
    assert P._cell('=HYPERLINK("http://x")') == "'=HYPERLINK(\"http://x\")"
    assert P._cell("@SUM(A1)").startswith("'")
    assert P._cell("CN=example.com") == "CN=example.com"

def test_ssh_cnsa2_names():
    assert P._ssh_rate("mlkem1024-sha384", P.SSH_KEX) == "pass"
    assert P._ssh_rate("ssh-mldsa87", P.SSH_HOSTKEY) == "pass"


# --- the "blocked on the ecosystem" verdict -------------------------------

def _ci(**kw):
    import datetime as dt
    base = dict(subject="CN=x.example.com", issuer="CN=Some CA", not_before=P.NOW,
                not_after=P.NOW + dt.timedelta(days=90),
                key_label="RSA-2048", key_status="weak", sig_label="sha256WithRSA", sig_status="weak",
                is_ca=False, self_signed=False, sha256="ab", public_ca=False)
    base.update(kw)
    return P.CertInfo(**base)

def _cert_finding(ci, role="Leaf"):
    r = P.Results()
    P.record_cert(r, ci, "x:443 (chain #0)", "test", role)
    return [f for f in r.findings if f.category == "Certificate"][0]

def test_public_ca_chain_is_blocked():
    f = _cert_finding(_ci(is_ca=True, public_ca=True), "Intermediate")
    assert f.blocked == P.BLOCK_PUBLIC_CA_CHAIN     # not the operator's certificate at all

def test_public_leaf_at_cnsa1_ceiling_is_blocked():
    f = _cert_finding(_ci(public_ca=True, key_label="ECDSA secp384r1", key_status="interim",
                          sig_label="ecdsa-with-SHA384", sig_status="interim"))
    assert f.blocked == P.BLOCK_PUBLIC_CERT

def test_public_leaf_with_weak_key_stays_actionable():
    f = _cert_finding(_ci(public_ca=True))           # RSA-2048: P-384 is available from public CAs
    assert f.blocked == ""
    assert f.severity == "high"
    assert "P-384" in f.fix
    assert "platform manages it" in f.fix            # the managed-certificate case

def test_private_root_is_not_blocked():
    f = _cert_finding(_ci(is_ca=True, self_signed=True, key_label="ECDSA secp384r1", key_status="interim",
                          sig_label="ecdsa-with-SHA384", sig_status="interim"), "Root CA")
    assert f.blocked == ""                           # your own root, your own move
    assert "init-ca" in f.fix                        # and the move is available today

def test_private_leaf_is_pointed_at_init_ca():
    f = _cert_finding(_ci(key_label="RSA-2048", key_status="weak"))
    assert f.blocked == ""
    assert "init-ca" in f.fix
    assert "You are the CA for this one" in f.fix

def test_browser_facing_hybrid_is_blocked():
    orig = P.load_certs, P.parse_cert
    P.load_certs = lambda data: ["leaf"]
    P.parse_cert = lambda c: _ci(public_ca=True, key_label="ECDSA secp384r1", key_status="interim",
                                 sig_label="ecdsa-with-SHA384", sig_status="interim")
    try:
        r = P.Results()
        P.scan_tls(r, FakeSSL({"groups": ["X25519MLKEM768", "secp384r1"]}),
                   P.Target("example.test", 443, "tls", None, "test"), quick=False)
    finally:
        P.load_certs, P.parse_cert = orig
    kem = [f for f in r.findings if f.title.startswith("PQC hybrid")][0]
    assert kem.blocked == P.BLOCK_BROWSER_KEM
    assert "Nothing to change today" in kem.fix

def test_private_hybrid_endpoint_stays_actionable():
    r = P.Results()
    P.scan_tls(r, FakeSSL({"groups": ["X25519MLKEM768", "secp384r1"]}),
               P.Target("internal.test", 8443, "tls", None, "test"), quick=False)
    kem = [f for f in r.findings if f.title.startswith("PQC hybrid")][0]
    assert kem.blocked == ""                         # no public leaf, so ML-KEM-1024 is available
    assert "SecP384r1MLKEM1024" in kem.fix

def test_achievable_score_leaves_blocked_out():
    r = P.Results()
    r.assets.append(P.Asset("certificate", "theirs", "", "weak", "t", {"blocked": P.BLOCK_PUBLIC_CA_CHAIN}))
    r.assets.append(P.Asset("certificate", "mine", "", "pass", "t", {}))
    assert P.readiness_score(r) == 60
    assert P.achievable_score(r) == 100

def test_blocked_findings_leave_exit_code_counts():
    r = P.Results()
    r.findings += [P.Finding(severity="high", nsa_step=4, category="Certificate", asset="chain #1",
                             title="CA uses RSA-2048 / sha256WithRSA", detail="", fix="",
                             blocked=P.BLOCK_PUBLIC_CA_CHAIN),
                   P.Finding(severity="low", nsa_step=2, category="TLS", asset="a",
                             title="Weak TLS 1.2 cipher suites accepted", detail="", fix="")]
    assert P.severity_counts(r) == {"critical": 0, "high": 0, "medium": 0, "low": 1}

# --- the what-to-do-next lanes ------------------------------------------

def _f(cat, title, sev="high", blocked=""):
    return P.Finding(severity=sev, nsa_step=2, category=cat, asset="a", title=title,
                     detail="", fix="", blocked=blocked)

def test_lanes():
    L = P.lane_of
    assert L(_f("TLS", "Old protocol enabled: TLS 1.0")) == 1
    assert L(_f("TLS", "TLS 1.3 suites below AES-256: TLS_AES_128_GCM_SHA256")) == 1
    assert L(_f("TLS", "PQC hybrid enabled but not CNSA 2.0: X25519MLKEM768")) == 1
    assert L(_f("TLS", "Weak key exchange groups accepted: x25519")) == 2    # breaks old clients
    assert L(_f("TLS", "No post-quantum key exchange")) == 4                 # stack has no ML-KEM
    assert L(_f("TLS", "TLS 1.3 not supported")) == 4
    assert L(_f("SSH", "SSH offers broken algorithms")) == 1
    assert L(_f("SSH", "SSH host key not CNSA 1.0")) == 2                    # known_hosts churn
    assert L(_f("SSH", "SSH has no post-quantum key exchange")) == 4
    assert L(_f("Code", "SHA-1 found (13 hits, 2 files)")) == 3
    assert L(_f("Binary", "Crypto library: OpenSSL (4 files)")) == 4
    assert L(_f("Key file", "Unencrypted private key on disk")) == 1
    assert L(_f("Certificate", "Leaf uses RSA-2048 / sha256WithRSA")) == 5
    assert L(_f("Certificate", "Expired certificate")) == 1                  # an outage, not an algorithm
    assert L(_f("Certificate", "Certificate expires within 30 days")) == 1
    assert L(_f("AWS ELB", "Listener policy X has no CNSA 2.0 key exchange")) == 2
    assert L(_f("AWS ACM", "ACM certificate uses RSA-2048 / sha256WithRSA")) == 5
    assert L(_f("Certificate", "Leaf uses RSA-2048 / sha256WithRSA", blocked="x")) == 6   # blocked wins

def test_roadmap_groups_and_orders():
    r = P.Results()
    r.findings += [_f("TLS", "Old protocol enabled: TLS 1.0", "critical"),
                   _f("Code", "SHA-1 found (13 hits, 2 files)", "critical"),
                   _f("Code", "SHA-1 found (4 hits, 1 files)", "critical"),
                   _f("TLS", "No post-quantum key exchange", "high"),
                   _f("TLS", "Endpoint did not answer a TLS handshake", "info")]
    plan = P.roadmap(r)
    assert list(plan) == [1, 3, 4]                     # lanes come out in order
    assert plan[3][0][1] == 2                          # the two SHA-1 hits group into one row
    assert all(f.severity != "info" for rows in plan.values() for f, _ in rows)

def test_san_and_mldsa_naming():
    assert P._san(["a.example.com", "10.0.0.5", " "]) == "DNS:a.example.com,IP:10.0.0.5"


# --- machine credentials: certificate lifetime and IAM key age -----------------

import base64 as _b64, datetime as _dt, json as _json, os as _os, subprocess as _sp, tempfile as _tf, time as _time

def _life(days, is_ca=False, public=False, age=10):
    nb = P.NOW - _dt.timedelta(days=age)
    return P.CertInfo(subject="CN=svc", issuer="CN=Internal CA", not_before=nb, not_after=nb + _dt.timedelta(days=days),
                      key_label="EC P-384", key_status="pass", sig_label="ecdsa-with-SHA384", sig_status="pass",
                      is_ca=is_ca, self_signed=False, sha256="00", public_ca=public)

def _titles(r):
    return [f.title for f in r.findings]

def test_long_lived_private_cert_is_flagged():
    r = P.Results(); P.record_cert(r, _life(365), "svc.internal:443", "cli")
    f = [x for x in r.findings if x.title.startswith("Long-lived certificate")]
    assert f and f[0].title == "Long-lived certificate: 365 days" and f[0].severity == "low"
    assert P.lane_of(f[0]) == 5

def test_short_public_ca_and_firmware_certs_are_not_flagged():
    for ci, src in ((_life(90), "cli"), (_life(365, public=True), "cli"), (_life(3650, is_ca=True), "cli"), (_life(3650), "binary")):
        r = P.Results(); P.record_cert(r, ci, "x", src)
        assert not any(t.startswith("Long-lived") for t in _titles(r)), (ci, src)

def test_init_ca_defaults_to_short_lived_certs():
    assert P.MAX_PRIVATE_CERT_DAYS == 90

class _FakeIAM:
    def __init__(self, keys, root_keys=0): self.keys, self.root = keys, root_keys
    def client(self, name): return self
    def get_account_summary(self): return {"SummaryMap": {"AccountAccessKeysPresent": self.root}}
    def get_paginator(self, op):
        class Pg:
            def paginate(_): return [{"Users": [{"UserName": "deploy"}]}]
        return Pg()
    def list_access_keys(self, UserName): return {"AccessKeyMetadata": self.keys}
    def get_access_key_last_used(self, AccessKeyId):
        return {"AccessKeyLastUsed": {"LastUsedDate": P.NOW - _dt.timedelta(days=2)} if AccessKeyId.endswith("USED") else {}}

def test_iam_keys_flag_old_and_root_keys_only():
    old = {"AccessKeyId": "AKIAEXAMPLEUSED", "Status": "Active", "CreateDate": P.NOW - _dt.timedelta(days=400)}
    idle = {"AccessKeyId": "AKIAEXAMPLEIDLE", "Status": "Active", "CreateDate": P.NOW - _dt.timedelta(days=120)}
    new = {"AccessKeyId": "AKIAEXAMPLENEW1", "Status": "Active", "CreateDate": P.NOW - _dt.timedelta(days=30)}
    off = {"AccessKeyId": "AKIAEXAMPLEOFF1", "Status": "Inactive", "CreateDate": P.NOW - _dt.timedelta(days=900)}
    r = P.Results(); notes = []
    P.scan_iam_keys(r, _FakeIAM([old, idle, new, off], root_keys=1), notes.append)
    assert not notes, notes
    by = {f.asset: f for f in r.findings}
    assert by["root user"].severity == "high"
    assert by["IAM user deploy, key ending USED"].severity == "medium"        # over a year
    assert "Replace it" in by["IAM user deploy, key ending USED"].fix
    assert by["IAM user deploy, key ending IDLE"].fix.startswith("Not used")   # never used: delete
    assert len(r.findings) == 3                                                # new and inactive keys pass
    assert all(P.lane_of(f) == 5 for f in r.findings)

# --- private keys in code and binaries ---------------------------------------

_BODY = _b64.b64encode(b"\x30\x82" + b"\x00" * 60).decode()
RSA_PEM = f"-----BEGIN RSA PRIVATE KEY-----\n{_BODY}\n-----END RSA PRIVATE KEY-----\n".encode()
ENC_PEM = f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{_BODY}\n-----END ENCRYPTED PRIVATE KEY-----\n".encode()

def _openssh(cipher: bytes) -> bytes:
    raw = b"openssh-key-v1\x00" + len(cipher).to_bytes(4, "big") + cipher + b"\x00" * 40
    return b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + _b64.b64encode(raw) + b"\n-----END OPENSSH PRIVATE KEY-----\n"

def test_find_private_keys_reads_headers_and_cipher_only():
    assert P.find_private_keys(RSA_PEM) == [("RSA PRIVATE KEY", False)]
    assert P.find_private_keys(ENC_PEM) == [("ENCRYPTED PRIVATE KEY", True)]
    assert P.find_private_keys(_openssh(b"none")) == [("OPENSSH PRIVATE KEY", False)]
    assert P.find_private_keys(_openssh(b"aes256-ctr")) == [("OPENSSH PRIVATE KEY", True)]
    env = b"GRAPH_PRIVATE_KEY_B64=" + _b64.b64encode(RSA_PEM) + b"\n"         # PEM wrapped in base64 again
    assert P.find_private_keys(env) == [("RSA PRIVATE KEY (base64 encoded)", False)]
    js = b'{"private_key": "' + RSA_PEM.replace(b"\n", b"\\n") + b'"}'         # service-account JSON
    assert P.find_private_keys(js) == [("RSA PRIVATE KEY", False)]
    assert P.find_private_keys(b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----") == []

def test_code_dir_separates_committed_untracked_and_fixture_keys():
    with _tf.TemporaryDirectory() as d:
        def put(rel, data):
            p = _os.path.join(d, rel); _os.makedirs(_os.path.dirname(p), exist_ok=True)
            open(p, "wb").write(data)
        put("deploy/server.key", RSA_PEM)
        put("tests/fixtures/client.pem", RSA_PEM)
        put("app/config.yaml", b"tls:\n  key: |\n" + RSA_PEM)
        _sp.run(["git", "init", "-q", d], check=True)
        _sp.run(["git", "-C", d, "add", "."], check=True)
        put(".env", b"KEY_B64=" + _b64.b64encode(RSA_PEM) + b"\n")             # never committed
        r = P.Results(); P.scan_code_dir(r, d)
        by = {_os.path.relpath(f.asset, d): f for f in r.findings if "private key" in f.title.lower()}
        assert by["deploy/server.key"].title == "Private key committed to source" and by["deploy/server.key"].severity == "high"
        assert by["app/config.yaml"].severity == "high"
        assert by["tests/fixtures/client.pem"].severity == "low"
        assert by[".env"].title == "Private key in a source tree" and by[".env"].severity == "medium"
        assert all(P.lane_of(f) == 3 for f in by.values())

def test_fixture_detection_uses_words_below_the_scan_root():
    F = P.looks_like_fixture
    assert F("/repo/tests/client.pem", "/repo") and F("/repo/keys/server.example.key", "/repo")
    assert F("/repo/a/test-key.pem", "/repo")
    assert not F("/repo/keys/latest.pem", "/repo")              # "test" inside a word is not a fixture
    assert not F("/home/me/examples/app/server.key", "/home/me/examples/app")   # the root's own name is ignored

def test_key_inside_a_jar_is_reported_once():
    import zipfile, io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("META-INF/signing.pem", RSA_PEM + RSA_PEM)
    with _tf.TemporaryDirectory() as d:
        open(_os.path.join(d, "app.jar"), "wb").write(buf.getvalue())
        r = P.Results(); P.scan_bin_dir(r, d, 10)
        keys = [f for f in r.findings if f.title == "Private key embedded in a binary"]
        assert len(keys) == 1 and keys[0].severity == "high" and keys[0].asset.endswith("!META-INF/signing.pem")
        assert P.lane_of(keys[0]) == 3

# --- pacing and the scan manifest --------------------------------------------

def test_rate_limiter_spaces_connections():
    rl = P.RateLimiter(50)
    t0 = _time.monotonic()
    for _ in range(11):
        rl.wait()
    assert _time.monotonic() - t0 >= 0.19                    # 10 gaps of 20 ms
    off = P.RateLimiter(None); t0 = _time.monotonic()
    for _ in range(1000):
        off.wait()
    assert _time.monotonic() - t0 < 0.1

def test_manifest_only_writes_plan_and_touches_nothing():
    with _tf.TemporaryDirectory() as d:
        rc = P.main(["--target", "app.example.test:443", "--cidr", "10.0.0.0/30", "--manifest-only", "--rate", "5",
                     "--source-ip", "203.0.113.5", "--out", d, "--no-open"])
        assert rc == 0
        assert sorted(_os.listdir(d)) == ["scan-manifest.json"]   # no report: nothing was scanned
        m = _json.load(open(_os.path.join(d, "scan-manifest.json")))
        assert m["status"] == "planned" and m["source"]["public_ip"] == "203.0.113.5"
        assert m["traffic"]["max_new_connections_per_second"] == 5
        assert m["networks_to_sweep"][0]["cidr"] == "10.0.0.0/30"
        assert m["endpoints"] == [{"host": "app.example.test", "port": 443, "protocol": "tls", "starttls": None,
                                   "found_by": "cli"}]
        assert str(P.tls_handshakes(False)) in m["traffic"]["what_it_does"]
    P.RATE.set(None)


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
