# AGENTS.md

## Commands
- Build: `go build -o bin/ghostid ./cmd/ghostid` (Windows: `bin/ghostid.exe`)
- Verify: `gofmt -l .` (expect no output), `go vet ./...`, `go test ./...`
- Offline check: `GOPROXY=off GOTOOLCHAIN=local go test -count=1 ./...`
- Optional matcher fuzzing: `go test -run '^$' -fuzz=FuzzLike -fuzztime=10s ./internal/policy`
- On Windows, if `go` is not on PATH, use `C:\Program Files\Go\bin\go.exe`.

## Conventions
- Standard library only. No network calls, credentials, or SDKs.
- Policy logic lives in `internal/policy`. `cmd/ghostid` only handles arguments, files, output and exit codes.
- Exact contracts, role binding and candidate reporting live in `internal/check`; reuse `policy.Identity` and `policy.Evaluate`. Strict JSON decoding lives in `internal/input`, shared by every input parser.
- Terraform saved-plan parsing, exact current-resource selection and extraction live in `internal/terraformplan`. Use only the selected hashicorp/aws managed aws_iam_role's change.after values; never fall back to before, prior_state, planned_values or expressions. Reuse the strict decoder, policy parser, role binding and checker. No Terraform/provider execution or new IAM semantics.
- Check-plan uses a separate versioned envelope: adapter issues or checker indeterminate force overall indeterminate, with usable checker findings retained. Unavailable extraction has check=null; do not fabricate candidate counts, policy pointers or successful planned binding. Keep outer-plan and decoded-policy pointer spaces distinct. Exact classifications/provenance are in `docs/terraform-plans.md`.
- Inventory parsing and pure candidate generation live in `internal/generate`. Generation depends only on explicit inventory data, never policy/contract contents or inferred approval. Reuse `policy.Identity`, the shared decoder, and the unchanged provider-shape predicate.
- Generate in repository/context/audience source order, deduplicate full identity tuples retaining first occurrence, and cap expansion at 10,000 rows before deduplication with overflow-safe counting. Emit only a raw identity array; generation errors use inventory pointers. Exact inventory/mode/encoding rules are in `docs/inventories.md`.
- Contract approval compares the entire identity tuple, case-sensitive and untrimmed. Contracts are an upper bound on access: denied approved identities are not violations. Validate all check inputs before reporting rows.
- Check status precedence is indeterminate before violation before no violation; retain every row and all known violations. Counts refer to supplied rows, including duplicates. The exact schema and role-label limitations are in `docs/contracts.md`.
- Pure fixed-input policy comparison lives in `internal/diff`. Evaluate both policies with the same checker, parsed contract and candidate occurrences. Compare recorded decisions/statuses; never deduplicate candidates, rematch, compare reason prose, or merge before/after pointer spaces. Preserve complete side results and reject inconsistent alignment. Rules and schema are in `docs/diff.md`.
- Diff status precedence is indeterminate before new violation before no new violation. Exit 1 gates only new definite violations; persistent after-policy violations stay visible without triggering it. Both transition fields are indeterminate if either side is unknown. Diff text reuses separate recorded CheckText reports; no Terraform comparison mode or changing intent.
- Pure text reporting lives in `internal/report`; join recorded match evidence to parsed policy literals by exact source pointers. Never re-evaluate, parse English reasons or interpret subjects. Buffer complete reports, retain all candidates and known violations, escape input strings with ASCII Go quoting, and fail on unresolved required evidence. The layout is in `docs/reporting.md`.
- Combine condition alternatives with OR and provider/clauses within each statement with AND for both effects. Any matching Deny overrides all Allows; otherwise any matching Allow admits the context, and no matching Allow rejects it. Claim coverage is local to each statement.
- Preserve source array order and pointer indices in evidence. Validate all recognized statements and alternatives before making a supported decision.
- The supported subset and classification rules are defined in `docs/supported-semantics.md`. Keep code, tests and that doc consistent.
- Tests use independently written expected values (decisions, mismatched fields, pointer lists). Never derive expected values from the implementation's output, and don't assert on reason wording.
- Eval exits: 0 supported evaluation, 2 indeterminate, 3 error. Check/check-plan exits: 0 no violations among supplied candidates, 1 complete supported violations, 2 indeterminate with known violations retained, 3 usage/input/selection/binding/reporting error. Diff exits: 0 no new violations, 1 complete supported new violations, 2 indeterminate with known findings retained, 3 usage/input/binding/execution/reporting error. Generate exits: 0 success/help, 3 usage/input/cap/output error. Stdout carries JSON by default; check, check-plan and diff accept `--format text`, with identical verdict exits and empty stderr on successful analysis. Preserve existing command bytes/schemas; default and explicit JSON output must remain byte-identical.
