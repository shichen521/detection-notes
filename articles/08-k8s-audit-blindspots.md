# Kubernetes audit logs: six blind spots that survive a good policy

*A companion to [k8s-audit-detections](https://github.com/shichen521/k8s-audit-detections). Most of these are wrong "fixes" people apply to a policy that was already correct; the fixes make visibility worse.*

## 1. `level: None` at the bottom "to save space"

A trailing rule with no filters and `level: None` swallows every event that reached it. If it sits above a broad write rule, all writes disappear at `Metadata`. If the policy has no fallback and the rule is last, the practical effect is the same for the paths it silently matches. Policies are first-match; "bottom" of the file is not a comment section.

Check: count the rules that can match your top-10 event types; if any `None` rule matches them, you lost them.

## 2. Read-only `get` on `nodes/proxy`

`kubectl get --raw /api/v1/nodes/<node>/proxy/logs/...` is a `get` on the `nodes/proxy` subresource: authorization treats it as read, execution treats it as arbitrary code execution in any container on that node. The audit event shows `objectRef.resource: nodes`, `subresource: proxy`, `verb: get`, level `Metadata` under a common policy. The fix is a rule that raises `nodes/proxy` to `Request`, not that it is read-only.

## 3. Subresources you did not enumerate

`pods` does not cover `pods/exec`, `pods/attach`, `pods/portforward`; `deployments` does not cover `deployments/scale`. Anything that needs `RequestResponse` or `Request` must name the subresource explicitly (`resources: [pods/exec]`). The mirror mistake: `resourceNames` matches only single-object requests, so a rule scoped to one secret name will miss list operations on the same resource.

## 4. `omitStages` read from the wrong place

Per the audit policy spec, `omitStages` is a rule field. A policy-level list is only a fallback for rules that do not set their own. If you put `omitStages: [RequestReceived]` at the top level and add a rule that relies on the request stage (e.g. because you dropped the response for a different reason), that rule quietly loses the request body. The simulator and its `test_rule_level_omit_stages_drops_matching_stage` exist because we shipped exactly this bug once.

## 5. Audit logging is not detection coverage

- `level: None` does not mean "no event body"; it means no event.
- `Metadata` loses `requestObject` — enough for "who did what", not for "with which body".
- `Request` loses `responseObject` — you see the write, not the resulting state.
- The API server writes audit events after authorization and admission; requests blocked by admission can still appear, and requests denied before audit can be invisible.
- Audit rules match the *request path* (`user.username` for impersonation), not the effective user; `impersonatedUser.username` is a separate field. A rule keyed only on `user.username` misses every impersonated action made from a legitimate admin account.

## 6. Telemetry volume is an availability risk

`RequestResponse` on `secrets` or `configmaps` cluster-wide generates large logs; the audit sink must be sized and rotated deliberately. `audit.webhook` backends that block can stall the API server. The policy is a production change, not a logging tweak — treat it like one (staging rollout, know the rollback path).

## Operational checklist

The repo now carries `docs/review-checklist.md` for reviewing a policy before rollout, plus `sim/` (first-match simulator), `fuzz` (gap finder), and `queries/` (four detection rules). All artifacts are lab-tested; none of this is a claim about a specific production cluster.
