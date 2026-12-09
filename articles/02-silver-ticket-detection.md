# Silver ticket: forging a TGS with a service key

## Why it works

A service validates a ticket with **its own** key: it checks `sname` matches its SPN, then decrypts `Ticket.enc-part` and verifies the HMAC. The KDC is not involved in that check. So if you hold a service account's key (Kerberoast crack, service compromise, config leak), you can mint a ticket for **any identity** against that service without a TGS-REQ — and nothing is logged on the DC.

| | Golden ticket | Silver ticket |
|---|---|---|
| Signing key | `krbtgt` | a service account |
| Access | any service in the domain (can re-exchange) | only that SPN's service |
| KDC logs | 4768/4769 anomalies, krbtgt rotation | **none** — no TGS request happens |
| Detection | krbtgt usage, ticket lifetime anomalies | service-side 4770 with no matching 4769; cross-source time-window correlation |

## Lab: forge and verify

`silver-ticket.sh` builds a `Ticket` + `EncTicketPart` for `MSSQLSvc/db.corp.test:1433`, sets `cname=Administrator`, encrypts with the service key, and then validates it the way the service would — including the negative control (a key derived from a wrong password must fail).

Expected output:

```
key_len=32 salt=CORP.TESTsvc_sql
ticket_len=308
decoded: realm=CORP.TEST sname=MSSQLSvc/db.corp.test:1433 etype=18 cname=Administrator sname_ok=True
PASS negative: wrong key rejected (InvalidChecksum)
PASS silver: forged ticket accepted by the service key (impersonating Administrator)
AD_SILVER_TICKET: PASS
```

Three things to notice: `cname` is whatever you wrote; the verifier only uses the service key; a key from a different password fails with `InvalidChecksum` — security rests entirely on the key not leaking.

## Why detection is hard

The forged ticket produces **no KDC event**. Any rule keyed on 4769 will never fire. Detection must correlate:

- service-side 4624/4770 (or application auth logs) showing a ticket was used, against
- DC 4769 in the same time window for the same account + SPN + source.

Absence of the matching 4769 is the signal. This is expensive (requires both sources, synchronized clocks, and the service-side log), which is exactly why silver tickets are a blind spot and why service accounts need long random passwords and minimal privilege.

## Rule-authoring note

This is also why a "TGS request" rule cannot cover silver tickets. In our corpus run, the four AD rules reached precision=1.000 / recall=1.000 on 13 attacks + 11 benign events, yet **none of them caught the forged-ticket scenario** — the data simply is not there. The lesson: pick the detection data source before writing the rule.
