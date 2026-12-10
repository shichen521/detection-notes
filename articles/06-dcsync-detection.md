# DCSync: Detecting the Replication API Abuse Behind Most Domain Takeovers

**TL;DR** — DCSync is not a tool, it is a legitimate Windows domain replication API (`DRSUAPI`, `DsGetNCChanges`) called by a non-DC account that holds one of three replication rights on the domain object. Detections that only look for `mimikatz`/`secretsdump` command lines miss it entirely; the durable signal is a `4662` "Control Access" event whose Object Type is one of the replication GUIDs and whose Subject is *not* a domain controller machine account.

---

## 1. What the attacker actually does

To dump `krbtgt`, every user hash, and every trust secret, the attacker does not need to touch `ntds.dit` on disk. They ask a real DC to replicate the directory to *them*, using the same protocol a second DC would use:

- `DRSUAPI` binding on `\pipe\lsarpc`-style named pipe / TCP,
- `DsGetNCChanges` with a destination DRA entry,
- the DC happily returns the NDR-encoded replication payload,
- `secretsdump.py` / `lsadump::dcsync` decode it offline.

Because the traffic is ordinary authenticated replication traffic, network devices see "a member server talking DRSUAPI to a DC" — indistinguishable from a new DC, unless the source account is checked.

## 2. The rights that make it possible

DCSync requires at least:

| Right | GUID |
| --- | --- |
| Replicating Directory Changes | `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` |
| Replicating Directory Changes All | `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` |
| Replicating Directory Changes In Filtered Set | `89e95b76-444d-4c62-991a-0facbeda640c` |

`Get-Changes` alone can still leak some attributes; `Get-Changes-All` is the one that returns password material. The third right matters for filtered replication scenarios (e.g., filtered attribute sets).

Those rights are normally held by:

- Domain Controllers (via `Enterprise Domain Controllers`),
- Domain Admins / Enterprise Admins,
- backup / monitoring service accounts that were over-granted (a very common finding),
- **attacker-created accounts** that copied a DC's rights.

## 3. Audit plumbing you need before the detection works

`4662` is a DS Access event; it only appears when the domain object has an audit SACL for *Directory Service Access*. Two layers matter:

1. **Advanced Audit Policy** → `DS Access → Audit Directory Service Access` (success **and** failure).
2. **SACL on the domain NC head object** (`dc=corp,dc=local`) must include `Replicating Directory Changes*` and the account types you care about.

If the SACL is missing, 4662 for replication is simply not generated — the detection is blind, not clean.

## 4. The detection logic

Baseline event:

```text
EventID 4662
Object Type       ∈ {1131f6aa-…, 1131f6ad-…, 89e95b76-…}
Object Name       = <domain NC>
Access Mask       & 0x40 (Control Access)   (practical filter)
SubjectUserSid    != <known DC machine accounts>
```

Key operational refinements:

- **Resolve machine accounts.** Subject `CORP-DC02$` is expected; `CORP-DC02$` from a host that is not in `Domain Controllers` OU is not.
- **Filter the replication noise.** DC-to-DC replication and Azure AD Connect can trigger these events legitimately. Keep an allow-list of *accounts* (SIDs), not of hosts.
- **Beware `Object Type` name rendering.** 4662 often shows `%{guid}` instead of a friendly name; match on the GUID values.
- **KQL skeleton:**

```kusto
SecurityEvent
| where EventID == 4662
| where ObjectType has_any ("1131f6aa", "1131f6ad", "89e95b76")
| where SubjectUserSid !in (allowlist_dc_accounts)
| summarize args0=make_set(SubjectUserName), count() by bin(TimeGenerated, 1h)
```

- **The lookalike to catch in 2024–2026:** a freshly created computer account (`BADPC01$`) that is made a "DC" — either moved into `Domain Controllers` or granted replication rights directly — then performs DCSync. Your allow-list must be built from the current `Domain Controllers` group membership and monitored for *additions*, not assembled once.

## 5. Benign causes to enumerate first

- DC-to-DC replication (expected subject set = current DCs).
- `Azure AD Connect` sync account (rights on specific OUs; usually not `Get-Changes-All`).
- Backup products (Veeam, Commvault) that use VSS/DS APIs — often have replication rights; verify vendor guidance.
- Monitoring agents performing AD health checks.

## 6. Gaps where 4662 is silent

- Attackers who obtain `krbtgt` **via a DC compromise** (e.g., `ntds.dit` copy or `lsass` dump) never call `DRSUAPI` on the DC — no 4662.
- DCSync from one DC to another using a compromised DC's own credentials looks like normal replication unless the source host is anomalous.
- Some environments only audit failures for DS Access — success events are the ones you need.

## 7. Validation recipe (lab)

1. Create a test user `dcsync-svc`, grant `Replicating Directory Changes All` on the domain head (PowerShell/`dsacls`), and enable DS Access success auditing.
2. Run `secretsdump.py -just-dc-user krbtgt CORP/dcsync-svc:Pass@10.0.0.10`.
3. Confirm 4662 with `Object Type 1131f6ad-…`, `Subject: dcsync-svc`, `Access Mask 0x40`.
4. Re-run with a DC machine account — confirm the allow-list suppresses it.
5. Remove the grant; confirm the event stops.

A Sigma encoding of the same three-part logic (GUID, subject allow-list, Access Mask) is the natural next step and will be proposed upstream once the current PR queue clears.

## 8. What to do when it fires

Snapshot the DC, preserve `Security.evtx`, revoke the offending account's rights and sessions, rotate `krbtgt` **twice** if the event indicates successful replication, and hunt for the account's creation path — DCSync rarely happens without a prior privilege path (Kerberoast → crack → DA, or GPO abuse, or `ms-DS-MachineAccountQuota` abuse).

---

*Lab-only. All hostnames, SIDs, and timings above are synthetic; no customer data was used.*
