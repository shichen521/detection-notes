# Getting a detection rule upstream

> Written from real submissions (2026-12-07..09): two SigmaHQ rules (Kubernetes audit + Kerberos S4U) and a PayloadsAllTheThings doc PR. Every wall between "it runs locally" and "it's merged" is recorded below.

## 0. The walls, in order

1. **CI approval** — for first-time contributors every workflow sits at `action_required`; nothing runs until a maintainer clicks approve. Re-pushing just resets the queue.
2. **Rule semantics** — field names must match the existing ruleset (`TransitedServices`, not `transited_services`). `sigma check` and `convert` will both pass a wrong-cased field; the reviewer won't.
3. **Token permissions** — a fine-grained PAT is read-only against upstream by default. Opening a PR needs `Pull requests: write` *and* the repo in the token's repository list, which is usually impossible for repos you don't own. **Fork in the web UI and open the PR from the fork is the reliable path.**

## 1. Local validation (necessary, not sufficient)

```bash
sigma check rules/windows/builtin/security/win_security_kerberos_s4u_delegation.yml
sigma convert -t splunk --without-pipeline \
  rules/windows/builtin/security/win_security_kerberos_s4u_delegation.yml
```

Expected conversion:

```
EventID=4769 TransitedServices=* NOT (TransitedServices IN ("-", ""))
```

Pitfall: `sigma check` fetches MITRE ATT&CK data by default; offline it fails with
`Failed to load MITRE ATT&CK data: <urlopen error [WinError 10054]>`. Options: `--without-pipeline`, pre-cached data, or a local validation config that drops the `attacktag` validator (the project's CI uses `--validation-config tests/sigma_cli_conf.yml`).

## 2. Rule checklist (what SigmaHQ reviewers look at)

| Element | Requirement | Common reject |
|---|---|---|
| `id` | UUIDv4, unique in the repo | copy-paste duplicate id |
| `status` | `test` for a new rule | `stable` |
| `logsource` | exact product + service | `service: security` written as `service: windows` |
| `detection` | field names consistent with existing rules | self-invented `transited_services` |
| `falsepositives` | at least one concrete scenario | `Unknown` |
| `tags` | `attack.tXXXX` lowercase, dotted | uppercase / hyphens |
| `level` | matches impact | always `critical` |

## 3. Three ways to open the PR

1. **API** (only if the token has write on the upstream): `POST /git/refs` → `PUT /contents/...` → `POST /pulls`. In our test, fork refs/contents accepted writes (201) but upstream `/pulls` returned `403 Resource not accessible by personal access token` — missing `Pull requests: write` and repo not in the list.
2. **Web fork** (recommended): `https://github.com/<you>/<repo>/compare/master...<branch>?expand=1` → Create pull request.
3. **`gh` CLI**: `gh pr create --repo SigmaHQ/sigma --head you:branch` — same token limits apply.

## 4. The first-contribution CI gate

Four workflows (Goodlog / Validate / Rule Tests / Regression) all show `action_required`. That means **waiting for maintainer approval**, not failure. While waiting, the productive moves are: tighten `falsepositives`, add `references` (blog/vendor docs), and run the local checks above.

## 5. Status at time of writing (2026-12-09)

- SigmaHQ [#6732](https://github.com/SigmaHQ/sigma/pull/6732) — K8s anonymous impersonation + anonymous privileged write: open, mergeable, 4 CI checks `action_required`, 0 comments.
- SigmaHQ [#6736](https://github.com/SigmaHQ/sigma/pull/6736) — Windows 4769 `TransitedServices`: open, mergeable, 4 CI checks `action_required`, 0 comments.
- PayloadsAllTheThings [#881](https://github.com/swisskyrepo/PayloadsAllTheThings/pull/881) — TE.CL Content-Length note: open, +4 lines, CI pending.

Lesson: **start from a rule that already exists in the repo** (e.g. the 4768 AS-REP rule for the 4769 sibling), mirror its fields and structure — that is the cheapest review.

## 6. Reusable checklist

- [ ] Local `sigma check` + `convert` both pass
- [ ] Field-by-field diff against a similar rule in the same directory
- [ ] Unique id, `status: test`, concrete `falsepositives`
- [ ] One rule per PR (don't pack several)
- [ ] After opening: wait for approval, don't re-trigger
- [ ] Record PR link + CI state in your own tracker
