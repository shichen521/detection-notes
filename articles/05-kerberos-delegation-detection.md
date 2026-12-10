# Detecting Kerberos delegation abuse

Delegation is a legitimate Windows feature that lets a service act as a user
against another service: a web app reading files on a user's behalf, a
middle-tier service calling a database. To an attacker with control of a
delegating account it is also a quiet way to become a high-value user — and
unlike password theft, no credential is cracked or dumped, so the usual
"impossible travel" and "bad password" signals never fire.

This note covers the three mechanisms and the telemetry that separates
administration from abuse. It is detection-first: every rule below is scoped to
what an event ID actually contains, and the limits section says where it fails.

## The three mechanisms

**Unconstrained delegation.** An account with `TRUSTED_FOR_DELEGATION`
(`userAccountControl` bit `0x80000`) asks the KDC for a forwardable TGT, and
the KDC hands over a TGT for every user who authenticates to that service. The
service can then impersonate those users anywhere in the domain. Historically
granted to web servers and SQL boxes; modern guidance is to remove it except on
DCs and tightly controlled jump hosts. The abuse path is: compromise the host,
extract tickets from LSASS, reuse them — nothing in the Kerberos logs looks
wrong because the tickets are valid.

**Constrained delegation.** `msDS-AllowedToDelegateTo` on a service account
lists the SPNs it may delegate to, and the protocol uses S4U2Self (get a ticket
to itself on a user's behalf) plus S4U2Proxy (use that ticket to request a
service ticket for an allowed target). The KDC will only issue the second hop
for SPNs on the list. Abuse: attacker controls a constrained-delegating service
account and uses it against its allowed targets; scope is limited but often
lands on a DC service.

**Resource-based constrained delegation (RBCD).** The target computer object
carries `msDS-AllowedToActOnBehalfOfOtherIdentity`, a security descriptor
naming accounts that may delegate *to this machine*. An attacker who can write
that attribute — for example by creating a computer account via
`ms-DS-MachineAccountQuota` and then writing the descriptor on a victim — can
make their own machine able to impersonate any user to the victim.

The common thread: the attack is either a *configuration change* or a *ticket
request that used delegation*. Those are two different data sources, and a
mature detection covers both.

## Telemetry to collect

| Signal | Event | Where |
|--------|-------|-------|
| Account control flags changed | 4738 (user), 4742 (computer) | DC, `Audit User Account Management` |
| Direct 0x80000 set on an object | 5136 (`userAccountControl` attribute) | DC, directory service access audit |
| Delegation SPN list changed | 5136 (`msDS-AllowedToDelegateTo`) | DC, directory service access audit |
| RBCD descriptor changed | 5136 (`msDS-AllowedToActOnBehalfOfOtherIdentity`) | DC, directory service access audit |
| Service ticket issued | 4769 | DC, `Audit Kerberos Service Ticket Operations` |
| TGT issued | 4768 | DC, `Audit Kerberos Authentication Service` |
| Target-side logon | 4624 type 3, Kerberos | target host |

Two notes before writing rules. First, 5136 only appears when the domain
controller's audit policy enables directory service access auditing, and the
attribute must be in the SACL — many environments log "object changed" but not
the attribute value. Validate before trusting it. Second, 4769 is generated on
the KDC, not on the target, so the client address in the event is the ticket
requestor's address; that is often the delegating service, not the impersonated
user.

## Rule sketches

**Delegation flag set.** Alert on 4738/5136 where a non-DC, non-service
account gains `TRUSTED_FOR_DELEGATION`, especially from a workstation or a user
account. In the 4738 `UserAccountControl` field the flag is `0x80000`; the
numeric field is decimal, so compare after conversion rather than as text.
Expect noise from admin scripts that rewrite the whole attribute — scope by
actor and target type.

**Constrained delegation list changed.** Alert on 5136 where
`msDS-AllowedToDelegateTo` is written, and join to the actor. Legitimate
delegation changes are change-managed; anything else is worth a look, and the
delta tells you which SPN the account may now reach.

**RBCD descriptor changed.** Alert on 5136 where
`msDS-AllowedToActOnBehalfOfOtherIdentity` is written. This is the highest
value rule of the three: normal administration rarely edits this attribute,
and the write is the attack. The value is a binary security descriptor; if your
pipeline can parse it, extract the trustee SID and flag trustees that are user
workstations or freshly created computer accounts.

**Delegated ticket request.** Alert on 4769 where the `Transited Services`
field is not `-` — that field is populated when a ticket has transited a
delegation hop — and either the requesting host is not a known delegating
service or the target SPN is sensitive (`LDAP/` on a DC, `CIFS/` on a DC,
`HOST/` on a management host). S4U2Proxy requests show up here; S4U2Self alone
does not, because it is a ticket to the service itself.

**Target-side impersonation.** Alert on 4624 type 3 with Kerberos on
high-value servers where the user is a privileged account but the source
workstation is unusual. This is the noisy correlation rule; treat it as a
prioritizer for the tickets above, not as the primary detection.

## False positives and how to bound them

- Web applications and load balancers legitimately delegate: baseline the
  delegating host, the SPN it reaches, and the user population it serves.
- Ticket volume is bursty: compare against the same hour of the same weekday,
  not a flat threshold.
- Account-management automation rewrites `userAccountControl` wholesale;
  filter by actor identity, not by "who changed the flag".
- Existing delegation is not a change event. An attacker who finds a
  pre-existing unconstrained host never touches the directory. Inventory
  delegation configuration quarterly and alert on *usage* patterns instead.

## What this does not catch

Tickets can be forged offline (golden/silver tickets) without a 4769 for the
forged service; abuse of a *pre-existing* delegation host leaves no directory
change; and environments without KDC auditing have no 4769 stream at all.
Delegation detection is strongest as configuration monitoring plus ticket
anomalies, and it needs both to be useful.

## Lab reproduction (RBCD path)

The lab domain is `corp.test` with a Windows Server 2022 DC, one member server
`WEB01`, and impacket on Kali. The steps below are the standard RBCD chain; they
assume the attacker controls a machine account and can write the victim's RBCD
attribute (default `ms-DS-MachineAccountQuota` allows creating one).

```bash
# 1. create an attacker-controlled computer account
addcomputer.py -computer-name 'EVIL$' -computer-pass 'Passw0rd123'   -dc-ip 10.10.10.10 corp.test/attacker:Password1

# 2. write RBCD on the victim so EVIL$ may delegate to it
rbcd.py -delegate-from 'EVIL$' -delegate-to 'WEB01$' -action write   -dc-ip 10.10.10.10 corp.test/attacker:Password1

# 3. request a service ticket as an administrator, via S4U2Self + S4U2Proxy
getST.py -spn cifs/web01.corp.test -impersonate Administrator   -dc-ip 10.10.10.10 'corp.test/EVIL$:Passw0rd123'
```

With directory service access auditing and the delegation attributes in the
SACL, step 2 produces a 5136 on `WEB01$` for
`msDS-AllowedToActOnBehalfOfOtherIdentity`. Step 3 produces a 4769 on the DC
whose `Transited Services` field is populated, and a 4624 type 3 Kerberos logon
on `WEB01` for `Administrator` from the attacker host. The detection rules above
fire on all three; the ticket event alone is the one that survives a forged
RBCD write, so keep both.

What the lab does not show: environments with `ms-DS-MachineAccountQuota` set to
zero block step 1 (the attack then needs an existing writable computer account),
and SACL gaps hide step 2 entirely while step 3 still fires.

## Collection checklist

1. Enable directory service access auditing on DCs and include the delegation
   attributes in SACLs.
2. Enable Kerberos service ticket operations auditing and forward 4769/4768
   to the SIEM.
3. Inventory existing delegation: `TRUSTED_FOR_DELEGATION` accounts,
   `msDS-AllowedToDelegateTo` lists, and every computer object with an RBCD
   descriptor.
4. Baseline `Transited Services` by requesting host and target SPN.
5. Start with the RBCD write rule — it has the best signal-to-noise ratio — and
   add the ticket rules once the baseline exists.
