<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/cnsa-scan-logo-dark.svg">
    <img src="assets/cnsa-scan-logo.svg" alt="cnsa-scan" width="460">
  </picture>
</p>

> **Beta.** Feedback welcome. Open an issue if a rating looks wrong.

# cnsa-scan: Post-Quantum Readiness Scanner

One script that finds where your organization uses cryptography, rates each item against NSA CNSA 2.0 and CNSA 1.0, and writes a full report. It follows NSA PP-26-4956 *Immediate Actions to Push Toward Post-Quantum* (December 2026).

**Only scan systems you own or have written permission to scan.**

## Quick start (interactive)

The launchers check Python, create a private `.venv`, install dependencies, find OpenSSL 3.5+, and start a question-and-answer wizard.

```bash
# macOS / Linux
chmod +x run.sh
./run.sh
```

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

The wizard asks for permission confirmation, what to scan, and where to save the report. At the end it prints the same scan as a one-line command, so the team can repeat it in a scheduled job without questions. Then it offers to open the report.

You can also start the wizard directly with `python3 cnsa_scan.py` (no flags) or `python3 cnsa_scan.py -i`.

Flags still work through the launchers: `./run.sh --domain acme.com --org Acme`.

## What it checks

| Area | How | NSA step |
|---|---|---|
| TLS endpoints | Real handshakes with the `openssl` binary: TLS versions, PQC and classical key exchange groups, cipher suites, full certificate chain | 2, 3, 4 |
| SSH endpoints | Reads the server's offered algorithms (no login): PQC key exchange, host keys, ciphers | 4, 5 |
| Certificate files | Finds .pem/.crt/.cer/.der files, rates key, signature, expiry; flags unencrypted private keys (content is not read). Certificates you issue yourself that live longer than 90 days are flagged too: a stolen key stays usable until expiry | 3, 4 |
| Source code and configs | Pattern match for RSA, P-256, SHA-1, SHA-256/384/512, AES-128/256, 3DES, old TLS (Python, Go, Java, .NET, Node, nginx, Apache, OpenSSL), SSH algorithms, ML-KEM, ML-DSA. Reads extensionless files such as `sshd_config`, `Dockerfile` and shell scripts. Finds private keys in code, config and `.env` files, including PEM keys base64-encoded into one variable, and says whether each one is committed to git | 2, 4, 5 |
| Binaries, packages, firmware | `--bin-dir`: ELF, PE, Mach-O, firmware images, JAR/APK/WAR contents. Finds crypto library versions (OpenSSL, mbed TLS, wolfSSL, BoringSSL, liboqs), algorithm names in strings, embedded certificates, and private keys shipped inside the build | 4, 5 |
| AWS (optional) | Read-only: ACM certs, Private CA, load balancer TLS policies, API Gateway, CloudFront, and IAM access keys older than 90 days or held by the root user (needs `iam:ListUsers`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `iam:GetAccountSummary`; no secret is read) | 2, 3, 4 |

## How it finds endpoints

You can combine any of these. All results go into the same scan, and the report shows where each endpoint came from.

| Option | Source | Good for |
|---|---|---|
| `--domain acme.com` | Certificate Transparency logs (crt.sh) | External surface, forgotten subdomains |
| `--cidr 10.0.0.0/24` | TCP check on common TLS/SSH ports | Internal networks |
| `--aws` | Load balancers, CloudFront, API Gateway, Route 53 | Cloud |
| `--targets file.txt` | Your own list (CMDB, DNS export, nmap) | Anything else |

Target file format, one per line:

```
www.acme.com
api.acme.com:8443
ssh://bastion.acme.com
smtp://mail.acme.com          # STARTTLS
postgres://db.internal:5432   # STARTTLS
10.0.4.20:636
```

Ports 25, 587, 110, 143, 21, 5432, 3306, 389 and 5222 use STARTTLS by default. Port 22 is SSH. A network sweep also detects SSH on other ports from its banner.

## Install

```bash
pip install cryptography          # required
pip install boto3                 # only for --aws
```

**OpenSSL 3.5 or newer is required to test PQC key exchange.** With an older version the scan still runs, but it marks PQC as "not tested".

```bash
openssl version                   # need 3.5+
# macOS
brew install openssl@3
# Linux: check that your distro package is 3.5+, or build OpenSSL 3.5 from source
```

macOS ships LibreSSL at `/usr/bin/openssl`. Point the script to Homebrew's binary:

```bash
--openssl /opt/homebrew/opt/openssl@3/bin/openssl
```

## Run

```bash
# Public surface of a domain
python3 cnsa_scan.py --domain acme.com --skip-unresolved --org "Acme"

# Internal network + cert store + code repo
python3 cnsa_scan.py --cidr 10.10.0.0/22 --cert-dir /etc/ssl --code-dir ~/src/payments --org "Acme"

# AWS, two regions, with a named profile
python3 cnsa_scan.py --aws --aws-region us-east-1 --aws-region us-west-2 --aws-profile audit --org "Acme"

# Everything
python3 cnsa_scan.py --targets hosts.txt --domain acme.com --aws --cert-dir ./certs --code-dir ./repo --out acme-dec
```

Useful options: `--quick` (skip cipher tests, about 3x faster), `--workers 16`, `--timeout 5`, `--max-hosts`.

### Tell the security team before you scan

Automated attacks now arrive as fast bursts of handshakes, and security teams are told to block exactly
that. A scan of someone else's network should not look like one. Write the plan first, send it, then run
the same command without `--manifest-only`:

```bash
python3 cnsa_scan.py --domain acme.com --cidr 10.10.0.0/22 --rate 5 --source-ip 203.0.113.5 --manifest-only
```

`scan-manifest.json` lists every endpoint, the networks and ports to sweep, the source IP, the rate,
and what the traffic is: TLS and SSH handshakes only, no logins. `--manifest-only` does the crt.sh and
AWS lookups but touches no endpoint and runs no sweep. `--rate 5` caps new connections at 5 per second
across all workers; a full TLS test makes up to 28 handshakes per endpoint. Every normal run also writes
the manifest, with start and finish times, next to the report.

## Issue your own CNSA 2.0 certificates

Public certificate authorities cannot issue ML-DSA certificates yet, and browsers cannot verify them.
Neither limit applies where you own the client as well as the server, so an internal service can be
fully CNSA 2.0 today. `init-ca` creates that PKI:

```bash
# A private root plus a server certificate, all ML-DSA-87
python3 cnsa_scan.py init-ca --dir cnsa-pki --host internal.acme.com --name "Acme Internal Root"

# More names, or an IP
python3 cnsa_scan.py init-ca --dir cnsa-pki --host api.internal.acme.com --host 10.0.4.9

# Renew against the same root
python3 cnsa_scan.py init-ca --dir cnsa-pki --host internal.acme.com --force
```

It writes `ca.crt`, `ca.key` (mode 600), the server pair, and a `NOTES.md` with the nginx lines, the
commands to install the root on Linux, macOS, Windows, Python and Node, a one-command handshake
test, and a cron line that renews the server certificate monthly. Server certificates last 90 days
by default (`--days`), so a stolen server key stops working within a quarter. Served with `-groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384`, the result is
ML-KEM-1024, ML-DSA-87 and AES-256-GCM end to end.

Needs OpenSSL 3.5 or later for ML-DSA. **No browser verifies an ML-DSA certificate today**, even from
a root the machine trusts, so use this for service-to-service traffic, not in front of a browser.
Clients are bound by the TLS library they link against, not by the `openssl` in your PATH.

Exit code: `2` if any critical finding, `1` if any high, `0` otherwise. This lets you use it in CI or a weekly cron job.

## Output (in the --out folder)

| File | Use |
|---|---|
| `report.html` | Main report: score, top issues, **what to do next**, plan by NSA step, all findings (filterable), full inventory, limits. Open in a browser, print to PDF. |
| `findings.csv` | Work list, sorted in roadmap order. `Do next` and `Lane` say which lane each finding is in, `Blocked on` is filled in when nothing can be done yet, `Owner` and `Status` are empty for your tracking. |
| `inventory.csv` | NSA step 1 list. Fill in `Owner`, `Make/Model/Patch`, `Can upgrade?`, `Plan` to build the step 6 mitigation plan. |
| `cbom.json` | CycloneDX 1.6 Cryptographic Bill of Materials, for tools that read CBOM. |
| `scan-manifest.json` | What was scanned, from which IP, how fast, and when. For the target's security team. |

## What to do next

The report sorts every finding into six lanes, by what the work is rather than by algorithm, and
prints them in the order the work has to happen:

| Lane | What it is |
|---|---|
| 1. Change a setting | The server already supports something better and nothing breaks. Hours of work. Start here. |
| 2. Change a setting, check clients first | The same edit, but it can shut out old clients. Check your client mix, then ship. |
| 3. Fix it in source | Code and configuration in your own repositories. Goes out with your next release. |
| 4. Upgrade the software first | The endpoint cannot do better until its TLS stack moves. Lane 5 waits on this. |
| 5. Reissue certificates and keys | After the upgrade lane, so a new certificate lands on a stack that can serve it. |
| 6. Waiting on someone else | Vendors, managed platforms and the public ecosystem. Track it, do not staff it. |

Lanes are not priorities. Lane 4 blocks lane 5: an endpoint whose TLS library has no ML-KEM cannot
use a new certificate yet, so issuing one first wastes the change window.

One rule runs through all of it: **key exchange before signatures**. Only confidentiality is
retroactive. Traffic captured today gets read years later, while a weak signature can only be abused
once the machine exists. Anyone who starts with certificates has started at the wrong end.

The scan prints the same lanes on the console when it finishes, so you can see where to start
without opening the report.

## How ratings work

| Rating | Meaning | Examples | Severity |
|---|---|---|---|
| CNSA 2.0 | Quantum safe, NSA approved | SecP384r1MLKEM1024, ML-KEM-1024, ML-DSA-87 | pass |
| PQC, not CNSA 2.0 | Quantum safe, smaller parameters | X25519MLKEM768, ML-DSA-65, mlkem768x25519-sha256 | low |
| CNSA 1.0 | Approved today, not quantum safe | P-384, RSA-3072+, SHA-384, AES-256 | medium |
| Not approved | Below CNSA 1.0 | RSA-2048, P-256, X25519, Ed25519, SHA-256 signatures, AES-128 | high |
| Broken | Must go now | TLS 1.0/1.1, SHA-1, MD5, 3DES, RSA key transport, DSA | critical |

A TLS endpoint with no PQC key exchange gets a **high** finding. Recorded traffic can be decrypted later (harvest now, decrypt later), so key exchange comes first.

### Blocked on the ecosystem

Some gaps against CNSA 2.0 have no fix available to anyone today. They are reported under **Blocked on
the ecosystem**, kept out of the severity counts, and given the reason instead of a fix:

| Item | Why nothing closes it |
|---|---|
| A publicly trusted certificate already on P-384 or RSA-3072 with SHA-384 | No public CA issues ML-DSA certificates. The CA/Browser Forum has not adopted a ballot permitting them and no browser verifies them. |
| The CA and root certificates in a public chain | They are the certificate authority's, not yours. Only the CA can change its own algorithms. |
| A browser-facing endpoint negotiating X25519MLKEM768 | Browsers offer nothing larger, so ML-KEM-1024 cannot be negotiated however the server is configured. |

A weak leaf certificate is **not** blocked, because public CAs do issue P-384 today. Nor is anything on
a private root, which is yours to reissue: see `init-ca` above.

The readiness score (0 to 100) is the average of all asset ratings. Where blocked items exist, the
report shows a second score beside it with those assets left out, so progress your team can actually
make is visible. Use both to track progress between scans, not as a compliance grade.

## Limits

* **A clean result is not proof.** What it finds is real enough to act on, but files it did not read (see the Coverage table in the report) or patterns no rule matches can still hold weak crypto.
* Binary and firmware results come from strings and embedded certificates only. Compressed or encrypted firmware and crypto with no readable names are missed.
* HSMs, VPN appliances, Wi-Fi, smart cards, and IPsec/IKE are not scanned. Ask vendors for written PQC statements.
* Private keys are found by their PEM header, also when base64-encoded once more. Keys in PKCS#12 (`.pfx`, `.p12`), Java keystores, raw DER or a cloud KMS are not seen. Keys under test, fixture or example paths are reported as low, not ignored.
* Code results come from pattern matching and include false positives. For deep analysis, use CBOMkit or sonar-cryptography.
* AWS load balancer ratings use policy names. The live TLS scan of the same endpoint is the ground truth.
* Removing X25519 and P-256 from public websites can break old clients. Check your client mix first.

## Test

```bash
python3 test_pq_rules.py
```
