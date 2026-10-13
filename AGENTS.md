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
- Contract approval compares the entire identity tuple, case-sensitive and untrimmed. Contracts are an upper bound on access: denied approved identities are not violations. Validate all check inputs before reporting rows.
- Check status precedence is indeterminate before violation before no violation; retain every row and all known violations. Counts refer to supplied rows, including duplicates. The exact schema and role-label limitations are in `docs/contracts.md`.
- Combine condition alternatives with OR and provider/clauses within each statement with AND for both effects. Any matching Deny overrides all Allows; otherwise any matching Allow admits the context, and no matching Allow rejects it. Claim coverage is local to each statement.
- Preserve source array order and pointer indices in evidence. Validate all recognized statements and alternatives before making a supported decision.
- The supported subset and classification rules are defined in `docs/supported-semantics.md`. Keep code, tests and that doc consistent.
- Tests use independently written expected values (decisions, mismatched fields, pointer lists). Never derive expected values from the implementation's output, and don't assert on reason wording.
- Eval exits: 0 supported evaluation, 2 indeterminate, 3 error. Check exits: 0 no violations among supplied candidates, 1 complete supported violations, 2 indeterminate with known violations retained, 3 error. Stdout carries only the JSON result.
