# Kerberos S4U2Self abuse and detection

> Reproduced on 2026-12-07 in a self-built Windows Server 2022 domain `corp.test`; events come from the DC's real `Security.evtx`.

## What S4U2Self is

Kerberos S4U (Service-for-User) has two parts:

- **S4U2Self**: service A requests a service ticket for user U *to A itself*, without U's password. Classic web-SSO pattern.
- **S4U2Proxy**: service A uses that ticket to request a ticket for U *to service B*.

S4U2Self is legitimate, but it separates *authentication* from *representation*: any service account with **TRUSTED_TO_AUTH_FOR_DELEGATION** (protocol transition) can get tickets on behalf of arbitrary users without them being present.

## Abuse chain

```
low-priv acct ──(1) get TGT ──────────────▶ KDC
low-priv acct ──(2) get ST for svc SPN ───▶ KDC
low-priv acct ──(3) S4U2Self, impersonate=Administrator ──▶ KDC
KDC ──(4) returns Administrator's ST with non-empty TransitedServices ──▶ attacker
```

Step (3) leaves a **4769** on the DC. The fields that matter:

| Field | Normal | S4U2Self abuse |
|---|---|---|
| `ServiceName` | target service SPN | the abused service account's SPN |
| `TransitedServices` | `-` (empty) | **non-empty** (records the proxy chain) |
| `TicketOptions` | typically `0x40810000` | forwardable/proxiable bits set |
| `TargetUserName` | the requester | **the impersonated user** |

Our lab event (impacket `getST.py -impersonate Administrator`):

```
EventID=4769
TargetUserName=Administrator
ServiceName=HTTP/dc01.corp.test
TransitedServices=HTTP/dc01.corp.test
TicketOptions=0x40810000
```

Before the experiment the same account's 4769s had `TransitedServices=-`. **That is the minimal detection signal.**

## Sigma rule

Submitted upstream as SigmaHQ [#6736](https://github.com/SigmaHQ/sigma/pull/6736):

```yaml
title: Kerberos Service Ticket Request With Transited Services
logsource: { product: windows, service: security }
detection:
  selection:
    EventID: 4769
    TransitedServices|exists: true
  filter:
    TransitedServices: ['-', '']
  condition: selection and not filter
level: medium
```

Splunk conversion (`sigma convert -t splunk --without-pipeline`):

```
EventID=4769 TransitedServices=* NOT (TransitedServices IN ("-", ""))
```

## False positives and tuning

- **Legitimate proxying**: Exchange, SharePoint, SCCM service accounts are configured for protocol transition by default; non-empty `TransitedServices` is normal → exclude known `ServiceName`s, or weight by "service account + impersonated high-priv user".
- **Frequency**: legitimate proxying is concentrated on a few service accounts. A low-privileged personal account showing S4U2Self is a strong signal.
- **Correlate with 4768**: same `TargetUserName`, 4768 followed by several 4769 with non-empty `TransitedServices` in a short window → privilege-escalation chain.

## Remediation

1. Audit every account with protocol transition / delegation: `Get-ADUser -Filter {TrustedToAuthForDelegation -eq $true}`.
2. Do not configure protocol transition unless required; when required, use **constrained delegation + service allow-list**.
3. Put high-privilege accounts in **Protected Users** (rejects non-delegatable tickets).
4. Alert on 4769 with non-empty `TransitedServices` where `TargetUserName` is in Domain Admins.

## Reproducibility

- Environment: Windows Server 2022 DC (KVM, 2 vCPU / 2 GB), domain `corp.test`; impacket 0.13.1 on Kali.
- Command: `getST.py -spn HTTP/dc01.corp.test -impersonate Administrator 'corp.test/svc_sql:<password>'`.
- Evidence: 4769 records in the DC's real Security.evtx; the rule fires on both real and synthetic events.
- Limitation: only S4U2Self was reproduced; S4U2Proxy needs an extra SPN and constrained-delegation config.
