# Security policy

## Supported versions

Chrono IKEPass (`ikepass`) is pre-release. Until 1.0, only the latest release receives security fixes.

| Version | Supported |
|---|---|
| 0.1.x (latest) | Yes |
| Older | No |

## Reporting a vulnerability

Please do not open a public issue for security problems.

TODO (maintainers): add the private reporting channel before publication, for example GitHub
private vulnerability reporting for this repository and/or a security contact address with a
PGP key or other encrypted channel.

Include what you can of: the affected version or commit, the configuration involved (with secrets
removed), steps to reproduce, and the impact you expect. We aim to acknowledge reports within
5 working days and to agree on a disclosure date with you; credit is given unless you prefer not.

## Scope

In scope: the ikepass binary and container image, the generated device profiles and scripts, and
the configuration examples in `contrib/` and `packaging/`.

Out of scope, but welcome as hardening suggestions: issues that need root on the ikepass host
(docs/threat-model.md R5), weaknesses inherent to EAP-MSCHAPv2 (threat-model §7), and problems in
FreeRADIUS, strongSwan or the identity provider themselves (report those upstream).

The design assumptions and accepted residual risks are in docs/threat-model.md.
