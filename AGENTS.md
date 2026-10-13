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
- Combine condition alternatives with OR and provider/clauses within each statement with AND for both effects. Any matching Deny overrides all Allows; otherwise any matching Allow admits the context, and no matching Allow rejects it. Claim coverage is local to each statement.
- Preserve source array order and pointer indices in evidence. Validate all recognized statements and alternatives before making a supported decision.
- The supported subset and classification rules are defined in `docs/supported-semantics.md`. Keep code, tests and that doc consistent.
- Tests use independently written expected values (decisions, mismatched fields, pointer lists). Never derive expected values from the implementation's output, and don't assert on reason wording.
- Exit codes: 0 supported evaluation, 2 indeterminate, 3 error. Stdout carries only the JSON result.
