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


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
