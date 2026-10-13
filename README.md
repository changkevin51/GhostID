# GhostID

GhostID is an offline security CLI for GitHub Actions OIDC federation into AWS
IAM roles. Its central question is whether a role's actual trust configuration
admits an identity outside the set the organization explicitly approved.

**Status: Block 1.** The current command takes one trust policy and one supplied
identity context, and reports whether that context matches a narrowly supported
trust-policy subset. Authorization contracts, identity generation and AWS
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

# Org-wide StringLike subject: decision "indeterminate", exit 2
./bin/ghostid eval --policy testdata/policies/org-wildcard-stringlike.json --identity testdata/identities/experimental-main.json; echo $?

# Malformed policy: diagnostic on stderr, empty stdout, exit 3
./bin/ghostid eval --policy testdata/policies/malformed.json --identity testdata/identities/prod-main.json; echo $?
```

Example output for the second command:

```json
{
  "decision": "does_not_match_trust",
  "scope": "supplied_identity",
  "statement": "/Statement/0",
  "reason": "supplied context differs from the statement in: sub",
  "checks": [
    { "field": "providerArn", "pointer": "/Statement/0/Principal/Federated", "match": true },
    { "field": "aud", "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:aud", "match": true },
    { "field": "sub", "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub", "match": false }
  ]
}
```

(The actual output is the same JSON with each check spread over several lines.)

The third command is the motivating case. The policy's `StringLike` pattern
`repo:ghostid-lab/*` would admit the experimental repository, but Block 1 does
not evaluate `StringLike`, so it reports exactly which constructs it cannot
evaluate rather than guessing:

```json
"unsupported": [
  { "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub", "reason": "required \"token.actions.githubusercontent.com:sub\" is missing" },
  { "pointer": "/Statement/0/Condition/StringLike", "reason": "condition operator \"StringLike\" is not supported" }
]
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Supported evaluation completed (`matches_trust` or `does_not_match_trust`) |
| 2 | `indeterminate`: the policy uses constructs outside the supported subset |
| 3 | Input or execution error: malformed JSON, duplicate keys, invalid types, missing fields, unreadable files, bad arguments |

Results always go to stdout as JSON. Diagnostics always go to stderr.

## What a result means

- `matches_trust` is a trust-policy match for the one supplied context. It is
  potential access only. It does not prove that a GitHub job can obtain that
  context, that AWS role assumption succeeds, or that any resource is reachable.
- `does_not_match_trust` covers only the supplied context. Other identities may
  still match.
- `indeterminate` is neither safe nor vulnerable. No decision was made.

The exact supported subset, the classification rules and their limits are in
[docs/supported-semantics.md](docs/supported-semantics.md).

## Development

```sh
go vet ./...
go test ./...
```

The CLI tests build the real binary and check its exit codes, stdout and stderr.
