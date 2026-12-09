# Kerberoasting: the crypto

## Goal

Read a TGS-REP blob (`$krb5tgs$23$`) and explain, at the byte level, why a service account ticket can be cracked offline while an AS-REP ticket requires a different attack.

## Mechanics

- `K = MD4(UTF16LE(password))` — the NT hash of the service account.
- `K3 = HMAC-MD5(K, LE32(3))` — RC4-HMAC derives the encryption key from the key usage value. For TGS-REP the usage is **3**.
- Ciphertext: `edata = RC4(K3, plaintext)`; integrity: `checksum = HMAC-MD5(K3, plaintext)`.
- Cracking a candidate password: derive `K3` from the guess, decrypt `edata` to get `plaintext`, recompute `HMAC-MD5(K3, plaintext)` and compare with the embedded checksum. A match means the guess is correct.

Two facts make the attack work: RC4-HMAC has a fast verification primitive (one HMAC-MD5 per guess), and any domain user can request a service ticket for any SPN, which returns ciphertext encrypted with the service account's key.

## Lab

`python3 kerberoast_crack.py` — a self-contained implementation (no KDC): builds a `$krb5tgs$23$` blob, then cracks it.

Expected:

```
cracked: Summer2026!
wrong rejected: True
RESULT: PASS
```

Limitations: this is a self-consistent implementation using the documented construction, not a capture from a live KDC. AES tickets (`$krb5tgs$18$`) use PBKDF2 + AES and have no comparable fast verification, which is why the RC4/eType-23 path is the one that ends up in hashcat `-m 13100`.

## Detection

- Event 4769 with `TicketEncryptionType = 0x17` (RC4) for an SPN that should negotiate AES — the classic eType downgrade smell.
- Volume of 4769 from one principal across many distinct SPNs in a short window (SPN scanning / bulk roasting).
- 4768 with `PreAuthType=0` is the AS-REP roasting sibling, not Kerberoasting; keep them separate.

## Takeaways

- The service account's NT hash is the crown jewel; a 25+ char random password for service accounts removes the offline-crack viability without changing anything else.
- Prefer AES (eType 17/18) for accounts you cannot rotate yet.
