# GhostID

GhostID is an offline security CLI for GitHub Actions OIDC federation into AWS
IAM roles. Its central question is whether a role's actual trust configuration
admits an identity outside the set the organization explicitly approved.

**Status: Block 2.** The current command takes one trust policy and one supplied
identity context, and reports whether that context matches a narrowly supported
trust-policy subset, including combined `StringEquals` and `StringLike` clauses
on GitHub `aud` and `sub`. Authorization contracts, identity generation and AWS
verification are planned for later blocks and are not implemented.

It uses only the Go standard library and needs no network access or credentials.

## Build

Requires Go 1.23 or later.

```sh
# macOS / Linux
go build -o bin/ghostid ./cmd/ghostid

# Windows (PowerShell)
go build -o bin/ghostid.exe ./cmd/ghostid
```

## Usage

```
ghostid eval --policy <trust-policy.json> --identity <identity.json>
```

An identity context is a synthetic JSON object. It is not a JWT:

```json
{
  "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
  "aud": "sts.amazonaws.com",
  "sub": "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
}
```

## Examples

The fixtures live in `testdata/`. In PowerShell, use `.\bin\ghostid.exe` and
`$LASTEXITCODE` in place of `./bin/ghostid` and `$?`.

```sh
# Exact match: decision "matches_trust", exit 0
./bin/ghostid eval --policy testdata/policies/prod-main.json --identity testdata/identities/prod-main.json; echo $?

# Different repository: decision "does_not_match_trust" (sub check false), exit 0
./bin/ghostid eval --policy testdata/policies/prod-main.json --identity testdata/identities/experimental-main.json; echo $?

# Broaden to the organization on main: decision "matches_trust", exit 0
./bin/ghostid eval --policy testdata/policies/org-wildcard-stringlike.json --identity testdata/identities/experimental-main.json; echo $?

# Narrow again to production, any branch: decision "does_not_match_trust", exit 0
./bin/ghostid eval --policy testdata/policies/prod-any-branch-stringlike.json --identity testdata/identities/experimental-main.json; echo $?

# Unsupported StringNotLike operator: decision "indeterminate", exit 2
./bin/ghostid eval --policy testdata/policies/stringnotlike.json --identity testdata/identities/experimental-main.json; echo $?

# Non-ASCII supplied value in a wildcard clause: decision "indeterminate", exit 2
./bin/ghostid eval --policy testdata/policies/prod-any-branch-stringlike.json --identity testdata/identities/prod-unicode-branch.json; echo $?

# Malformed policy: diagnostic on stderr, empty stdout, exit 3
./bin/ghostid eval --policy testdata/policies/malformed.json --identity testdata/identities/prod-main.json; echo $?
```

Example output for the second command:

```json
{
  "decision": "does_not_match_trust",
  "scope": "supplied_identity",
  "statement": "/Statement/0",
  "reason": "supplied context differs from the statement in: sub StringEquals",
  "checks": [
    { "field": "providerArn", "pointer": "/Statement/0/Principal/Federated", "match": true },
    { "field": "aud", "operator": "StringEquals", "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:aud", "match": true },
    { "field": "sub", "operator": "StringEquals", "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub", "match": false }
  ]
}
```

(The actual output is the same JSON with each check spread over several lines.)

The same experimental context is rejected by the exact production subject,
admitted by `repo:ghostid-lab/*:ref:refs/heads/main`, and rejected again by
`repo:ghostid-lab/production-deploy:ref:refs/heads/*`. Each condition check names
its operator. If a claim appears under both operators, both clauses must match.

`StringLike` is case-sensitive and matches the entire string: `*` matches zero
or more characters and `?` matches one. Wildcard patterns and their supplied
values must be ASCII. Literal Unicode without wildcards compares exactly;
non-ASCII wildcard cases are `indeterminate` with no checks.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Supported evaluation completed (`matches_trust` or `does_not_match_trust`) |
| 2 | `indeterminate`: the policy or a supplied wildcard value is outside the supported subset |
| 3 | Input or execution error: malformed JSON, duplicate keys, invalid types, missing fields, unreadable files, bad arguments |

Results always go to stdout as JSON. Diagnostics always go to stderr.

## What a result means

- `matches_trust` is a trust-policy match for the one supplied context. It is
  potential access only. It does not prove that a GitHub job can obtain that
  context, that AWS role assumption succeeds, or that any resource is reachable.
- `does_not_match_trust` covers only the supplied context. Other identities may
  still match.
- Matching a broad pattern does not enumerate the identities it admits.
- `indeterminate` is neither safe nor vulnerable. No decision was made.

The exact supported subset, the classification rules and their limits are in
[docs/supported-semantics.md](docs/supported-semantics.md).

## Development

```sh
gofmt -l .
go vet ./...
go test ./...
GOPROXY=off GOTOOLCHAIN=local go test -count=1 ./...

# Optional matcher fuzzing
go test -run '^$' -fuzz=FuzzLike -fuzztime=10s ./internal/policy
```

The CLI tests build the real binary and check its exit codes, stdout and stderr.
