# Detection Notes

Field notes from hands-on detection engineering: Kerberos abuse, Sigma rule authoring, and the path from a local lab reproduction to an upstream pull request.

Everything here was reproduced in an isolated lab (Windows Server 2022 domain `corp.test`, KVM; Kali; impacket). No production data, no real credentials. Use only against systems you own or are authorized to test.

## Articles

Releases: [v1.1.0](https://github.com/shichen521/detection-notes/releases/tag/v1.1.0).

| # | Title | What's inside |
|---|---|---|
| 01 | [Kerberoasting: the crypto](articles/01-kerberoasting-crypto.md) | Why `$krb5tgs$23$` is offline-crackable: K/K3 derivation, RC4-HMAC usage=3, verification loop |
| 02 | [Silver ticket detection blind spot](articles/02-silver-ticket-detection.md) | Forging a TGS with a service account key, why the KDC never sees it, and the cross-source correlation that catches it |
| 03 | [Kerberos S4U2Self abuse and detection](articles/03-s4u2self-detection.md) | Protocol transition abuse from a low-priv account; the 4769 `TransitedServices` signal; a Sigma rule |
| 04 | [Getting a rule upstream](articles/04-rule-to-upstream-pr.md) | The real walls between "runs locally" and "merged in SigmaHQ": CI approval, rule semantics, token permissions |
| 05 | [Kerberos delegation abuse and detection](articles/05-kerberos-delegation-detection.md) | Unconstrained vs constrained vs RBCD: config-change telemetry (5136 attributes) and ticket anomalies (4769 transited services), with stated blind spots |
| 06 | [DCSync: replication API abuse](articles/06-dcsync-detection.md) | `DsGetNCChanges` over DRSUAPI, the three replication rights/GUIDs, 4662 subject allow-list, machine-account lookalikes, blind spots |
| 07 | [Running SigmaHQ validation locally](articles/07-offline-sigma-validation.md) | What the CI does, how to reproduce it with `sigma check -c` + `sigma convert`, four setup traps (flag, pipeline, ATT&CK cache, writable cache) |

## Rules published upstream

- SigmaHQ [#6732](https://github.com/SigmaHQ/sigma/pull/6732) — Kubernetes audit: anonymous impersonation and anonymous privileged writes
- SigmaHQ [#6736](https://github.com/SigmaHQ/sigma/pull/6736) — Windows Security: service ticket request with transited services (S4U)
- PayloadsAllTheThings [#881](https://github.com/swisskyrepo/PayloadsAllTheThings/pull/881) — TE.CL Content-Length precision note and detection guidance

## Draft rules (locally validated)

- [`rules/win_security_dcsync_replication.yml`](rules/win_security_dcsync_replication.yml) — 4662 DCSync by a non-DC account (three replication GUIDs, subject allow-list). Validated with the upstream SigmaHQ validation config: 0 errors / 0 issues; converts to Splunk:
  `EventCode=4662 (ObjectType IN (...)) NOT (SubjectUserName IN ("DC01$","DC02$"))`.

## License

Articles: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Code snippets: MIT.
| [08](articles/08-k8s-audit-blindspots.md) | Six K8s audit blind spots: trailing `None`, nodes/proxy read-only myth, subresources, per-rule omitStages, impersonation field, volume risk |
