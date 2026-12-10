# Running SigmaHQ's Validation Line Locally (When CI Is Still Waiting for Approval)

**TL;DR** — A SigmaHQ PR can sit in `action_required` for days while a maintainer approves the workflow run. You can still prove your rule is sane: install `sigma-cli`, copy the repo's `tests/sigma_cli_conf.yml`, run `sigma check --fail-on-error --fail-on-issues -c ...`, and convert the rule to a real backend. This note records the exact working setup, the four setup traps, and what the local result does **not** prove.

---

## 1. Why replicate at all

The upstream CI is two layers:

1. **GitHub workflow approval** — first-time contributors' runs wait for a maintainer (`action_required`, 0 check-runs). No amount of local work changes that.
2. **The actual checks** — pySigma parses the rule, validators in `tests/sigma_cli_conf.yml` run (ATT&CK tags, logsource field names, filename prefix, duplicate IDs, etc.), then `sigma check` converts the rule to backends.

Layer 2 is reproducible locally. Layer 1 is not — and shouldn't be faked.

## 2. Working setup (Windows, Python 3.13)

```powershell
python -m venv .venv-sigma
.venv-sigma\Scripts\pip install sigma-cli==4.1.2 pySigma-validators-sigmahq==0.21.0
```

Check the versions you actually got; validator behavior changes between releases. `sigma --version` should show the CLI version and plugin list.

Copy the validation config from the repository (it lives at `tests/sigma_cli_conf.yml`):

```powershell
# The repo's validation config, unmodified
copy tests\sigma_cli_conf.yml .\sigma_cli_conf.yml
```

Run validation on a single rule:

```powershell
sigma check .\rules\win_security_dcsync_replication.yml `
  -c .\sigma_cli_conf.yml --fail-on-error --fail-on-issues
```

The result to look for:

```text
Found 0 errors, 0 condition errors and 0 issues.
No rule errors found.
No condition errors found.
No validation issues found.
```

Then prove the rule is convertible, not just syntactically valid:

```powershell
sigma convert -t splunk -p splunk_windows .\rules\win_security_dcsync_replication.yml
# source="WinEventLog:Security" EventCode=4662 (ObjectType IN (...)) NOT (SubjectUserName IN ("DC01$","DC02$"))
```

## 3. The four traps (all hit in practice)

### 3.1 `--config` is not a valid `sigma check` option

`sigma check` takes `-c/--validation-config`, not `--config`. Passing the wrong flag fails before any rule is parsed:

```text
Error: No such option '--config'.
```

### 3.2 Backends need an explicit processing pipeline

`sigma convert -t splunk rule.yml` fails with `Processing pipeline required by backend!`. List the installed ones and pick the right one:

```powershell
sigma list pipelines splunk
# splunk_windows, splunk_sysmon_acceleration, splunk_cim
```

`-p splunk_windows` adds the `WinEventLog:Security` source mapping; without it the backend refuses to convert.

### 3.3 ATT&CK data download is blocked in some networks

Validators resolve `attack.tXXXX` tags through a downloaded ATT&CK STIX bundle. On a network where `raw.githubusercontent.com` is blocked, the validator can hang or fail with `unable to open database file` from its disk cache. Two workarounds used here:

- seed the technique cache from a local STIX bundle (the ATT&CK enterprise JSON) before running the CLI;
- redirect both the pySigma disk cache and the validators' cache directory to a writable path (see 3.4).

A note: if your mini fixture only contains a handful of techniques, validators will flag perfectly valid tags (e.g. `attack.t1003.006`) as *invalid*. Seed the real objects or accept the false positive — don't "fix" the rule by downgrading the tag.

### 3.4 `~/.cache` is not always writable

Sandboxed Windows environments can raise `PermissionError: [WinError 5]` when validators create `~/.cache/pysigma`. Redirect the cache dirs inside the workspace before the CLI loads validators. In practice this means a tiny wrapper that monkey-patches:

- `sigma.data.mitre_attack._cache` / `mitre_d3fend._cache` (diskcache instances), and
- `sigma.validators.sigmahq.data.*.set_cache_dir(...)`,

then calls `sigma.cli.main.main()`. A ~40-line `patched-sigma.py` is enough; no changes to the rule.

### 3.5 Filename prefix is enforced

`SigmaHQFilenamePrefixIssue` fires when the file name does not start with the logsource prefix (`win_security_` for `product: windows, service: security`). Rename rather than suppress:

```text
rules/dcsync_rule.yml → rules/win_security_dcsync_replication.yml
```

## 4. What the local run proves — and what it doesn't

Proves:

- the rule parses as Sigma v2;
- the validators in the repo's config pass (ATT&CK tags, field names, prefix, duplicates);
- the rule converts to the backend you tested (Splunk here);
- there are no condition errors (correlation/selection logic).

Does **not** prove:

- the maintainers will run CI (that's their call);
- the rule's detection quality in a real environment (FP rate, missing fields, sysmon vs security-channel semantics);
- that a future validator version won't flag it.

Treat the local run as *evidence for the PR conversation*, not as a substitute for review.

## 5. Reproducing the check for this repo's draft rule

```powershell
# from the repo root, after the setup above
sigma check .\rules\win_security_dcsync_replication.yml `
  -c .\sigma_cli_conf.yml --fail-on-error --fail-on-issues
sigma convert -t splunk -p splunk_windows .\rules\win_security_dcsync_replication.yml
```

Expected: `0 errors, 0 condition errors and 0 issues`, and a Splunk query with `EventCode=4662` plus the three replication GUIDs.

---

*Local validation only; all identifiers and hosts are synthetic.*
