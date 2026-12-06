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


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
