# Synthetic policy gate example

These inputs are synthetic and undeployed. The declared role/provider ARNs do
not authenticate AWS ownership or demonstrate token issuance or role assumption.

`trust-policy.json` initially admits only production main. `contract.json`
approves exactly that full provider/audience/subject tuple. `inventory.json`
generates six contexts: production main, feature branch, tag, environment,
pull request, and experimental main. Only the first tuple is approved.

After Block 10 initialization is merged, propose changes to **the policy** to
exercise the gate. Copying the organization wildcard policy from
`testdata/policies/org-wildcard-stringlike.json` introduces experimental `/5`
and should fail with exit 1. Restoring the narrow policy or using the supported
experimental Deny prevents that new violation.

The gate reads `gate.json`, contract and inventory from the PR's **base** Git
revision, builds the helper/evaluator from that revision, and reads the proposed
policy from the exact head revision. A proposed approving contract, smaller
inventory, changed helper, or changed workflow cannot replace those controls.
Control changes fail with “control change requires separate review” while
retaining usable analysis using base controls.

Preserve the intentionally vulnerable regression fixtures in `testdata/`.
Edit these dedicated examples instead. Configuration paths are canonical
repository-relative strings; spaces are allowed.

See [CI documentation](../../docs/ci.md) for rollout, artifacts, failure behavior,
local demonstrations, and the limits of an ordinary PR-defined workflow.
