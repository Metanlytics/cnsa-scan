# Security and responsible use

## Scan only what you are allowed to scan
Use cnsa-scan only on systems you own or have written permission to test. The wizard asks you to confirm this before every scan.

## What the scanner does on the network
* TLS: standard TLS handshakes, the same kind a web browser makes, with different protocol and algorithm settings.
* SSH: reads the server's public algorithm list. It never logs in.
* No exploits, no password guessing, no payloads.

## Reporting a bug in cnsa-scan
Open a private security advisory on GitHub (Security tab, "Report a vulnerability"). Please do not open a public issue for security bugs.
