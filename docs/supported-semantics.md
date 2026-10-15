# Supported semantics

This is the authoritative policy subset for every core command. Blocks 1–4
defined it; later blocks reuse it unchanged and add no IAM semantics.

Block 10's [CI orchestration](ci.md) invokes the unchanged base-built evaluator.
It adds no IAM semantics, claims or proof beyond the fixed finite candidates.

Block 9's [raw policy comparison](diff.md) evaluates this same subset twice
under fixed approval and candidates. It adds no IAM semantics or universal
policy-relationship proof; unsupported outcomes remain indeterminate transitions.

`ghostid eval` answers one narrow question:

> Does this one supplied GitHub Actions identity context match this one AWS IAM
> role trust policy, given that the policy stays within the subset below?

Anything outside the subset is reported as `indeterminate`. It is never guessed.

Block 5 adds `ghostid check`, using this same evaluator for every supplied
candidate and an exact upper-bound approval contract for one declared role.
The policy subset and `eval` behavior below are unchanged. Contract/candidate
schemas, role binding, check reporting and its distinct exit codes are defined
in [contracts.md](contracts.md).

Block 6 adds offline candidate construction from an explicit inventory, described
in [inventories.md](inventories.md). It does not expand this policy subset or
change evaluator/check semantics, scopes, evidence or exit codes.

Block 7 adds optional `check --format text` presentation, documented in
[reporting.md](reporting.md). It displays recorded results with literal policy
values at their original pointers. JSON output and this supported subset remain
unchanged; text formatting does not evaluate or interpret subjects.

Block 8 adds [check-plan](terraform-plans.md) for one selected proposed role in
an exported Terraform saved plan. It reuses this policy subset and the exact
checker without changing raw-command output. Adapter availability and provenance
have their own documented classifications; they do not expand IAM semantics.

## Supported policy shape

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProductionDeploy",
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

- `Version` is exactly `"2012-10-17"`.
- `Statement` is one statement object or a nonempty array of statement objects.
  Every statement must independently meet the restrictions below. Object form
  retains `/Statement`; array items retain `/Statement/0`, `/Statement/1`, etc.
- `Sid` is optional. If present it must be a string, and it does not affect the decision.
- `Effect` is exactly the scalar string `"Allow"` or `"Deny"`, case-sensitive as
  specified by the [AWS Effect element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_effect.html).
- `Principal` is an object whose only key is `Federated`. The value is one string of
  the form `arn:<partition>:iam::<12-digit account>:oidc-provider/token.actions.githubusercontent.com`.
  A singleton array containing that string is also supported, with value pointer
  `<statement>/Principal/Federated/0`.
- `Action` is exactly the string `"sts:AssumeRoleWithWebIdentity"`, or a singleton
  array containing it. The array item's actual value pointer ends in `/Action/0`.
- `Condition` contains `StringEquals`, `StringLike`, or both. Each present
  operator is a nonempty object containing only the exact keys
  `token.actions.githubusercontent.com:aud` and
  `token.actions.githubusercontent.com:sub`, each with a scalar string or a
  nonempty flat array of strings, without `${`. Across the operators within
  each statement, each claim must appear at least once. Claims can be split
  between operators or repeated under both; repeated clauses all apply.
- No other policy or statement elements are present.

These equivalent representations follow the
[IAM policy grammar](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html)
and [Statement element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_statement.html).
Condition strings may be empty; condition arrays may not. Duplicate alternative
values are retained with their original indices. `Sid` remains optional and
ignored for matching; GhostID does not check its uniqueness or policy deployability.

For example, this condition supports an exact audience and an organization-wide
subject on `main`:

```json
"Condition": {
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
  },
  "StringLike": {
    "token.actions.githubusercontent.com:sub": "repo:ghostid-lab/*:ref:refs/heads/main"
  }
}
```

## Matching rules

When the policy and supplied wildcard values are fully supported, each
statement's provider and condition clauses are compared:

| Identity field | Policy location | Comparison |
|---|---|---|
| `providerArn` | `<statement>/Principal/Federated`, or its singleton `/0` item | exact equality |
| `aud` / `sub`, `StringEquals` | `<statement>/Condition/StringEquals/<key>`; array items append their indices | exact, case-sensitive |
| `aud` / `sub`, `StringLike` | `<statement>/Condition/StringLike/<key>`; array items append their indices | case-sensitive, whole-string wildcard matching |

- `StringEquals` compares exactly, including literal `*` and `?`.
- `StringLike` uses `*` for zero or more characters and `?` for one character,
  anywhere in the pattern. Matching is anchored at both ends. `/` and `:` do not
  act as separators. Every other character is literal, including `.`, brackets,
  backslashes, whitespace and control characters. This follows
  [AWS string condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
- Alternative values within one positive condition clause combine with OR.
  Every operator and key is combined with AND, including two clauses for the
  same claim, as described by
  [AWS condition logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html).
- There is no wildcard escape syntax in the supported subset. Backslash is
  literal. AWS uses `${*}` and `${?}` to represent literal wildcard characters;
  those [policy variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html)
  stay unsupported here.
- `sub` is treated as an opaque string. Repository, branch, environment and
  workflow are never extracted from it.
- Values are not trimmed, percent-decoded or normalized.

Each statement requires its own provider and every clause to match. Both effects
use the same applicability test; Deny does not negate positive conditions:

```text
clause match    = any alternative matches the one supplied claim
statement match = provider matches AND every clause matches
policy outcome  = matching Deny overrides every Allow
                  otherwise any matching Allow admits the context
                  otherwise no Allow matches
```

Every alternative and statement is evaluated for complete supported evidence.
Resolution happens only after all support checks and reports are complete.
An audience, subject, or provider
match from one statement cannot satisfy a requirement in another statement.
Policy value arrays are alternatives for scalar request claims; multivalued
request contexts and set operators remain unsupported.

Matching explicit denies take precedence, as explained in
[explicit and implicit denies](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_AccessPolicyLanguage_Interplay.html).

| Matching Allow | Matching Deny | Decision | Resolution |
|---|---|---|---|
| yes | no | `matches_trust` | `allow_match` |
| yes | yes | `does_not_match_trust` | `explicit_deny` |
| no | yes | `does_not_match_trust` | `explicit_deny` |
| no | no | `does_not_match_trust` | `no_allow_match` |

A Deny-only policy is supported. A nonmatching Deny creates no Allow. Denies
must meet every restriction listed above, including statement-local audience
and subject coverage. Denies without Condition, with only one covered claim,
wildcard Principal, NotPrincipal, NotAction, or unknown operators remain
indeterminate. Unconditional-deny and negative-operator semantics are not added.

### Unicode boundary

`StringEquals` and individual `StringLike` alternatives without `*` or `?`
compare exactly, including accepted non-ASCII text. Wildcard matching is
evaluated only when both the pattern and its supplied claim are ASCII:

- A non-ASCII wildcard pattern is unsupported during policy parsing at its
  scalar or array-item pointer.
- A non-ASCII supplied value for an ASCII wildcard pattern is unsupported during
  evaluation, at each recognized wildcard alternative's pointer. The result is
  `indeterminate`, with `unsupported` evidence and no flat or grouped checks,
  even if another literal alternative or statement would match, or the provider
  or another clause would fail. This boundary applies to both `aud` and `sub`.

This is an implementation limit. AWS describes `?` as matching one character,
but the cited documentation does not establish byte, code point or grapheme
semantics for Unicode. GhostID does not assume those semantics. The matcher
uses bytes, O(1) extra space and O(pattern length × value length) worst-case
time, without recursion, regular expressions or path matching.

### AWS policy acceptance

[AWS checks GitHub trust policies at creation and update](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html):
`sub` must be present and cannot be null or solely wildcards (`*` / `?`). GhostID
does not check whether AWS would accept a policy. A wildcard-only `StringLike`
subject such as `"*"` is evaluated using the matching rules above; a missing
claim is indeterminate under GhostID's coverage rule.

## Classification: supported, indeterminate, or error

Errors (exit 3) are limited to JSON-level failures and to JSON types that the
IAM grammar does not accept in the elements GhostID inspects. Everything else
outside the subset is `indeterminate` (exit 2), because it may be valid IAM that
GhostID simply does not evaluate.

| Location | Supported | Indeterminate | Error |
|---|---|---|---|
| document | object | – | non-object; malformed JSON, duplicate keys, trailing data |
| top-level keys | `Version`, `Statement` | any other key, including `Id` | – |
| `Version` | `"2012-10-17"` | other string; missing | non-string |
| `Statement` | one object; nonempty array of objects | empty array; missing | other types; any non-object array item |
| statement keys | `Sid`, `Effect`, `Principal`, `Action`, `Condition` | any other key (`Resource`, `NotAction`, `NotPrincipal`, misspellings) | – |
| `Sid` | any string | – | non-string |
| `Effect` | scalar `"Allow"` or `"Deny"` | other string (`"allow"`, `"deny"`, `"DENY"`, whitespace variants); missing | any non-string, including singleton arrays |
| `Principal` | object with only `Federated` | any string (e.g. `"*"`); other keys (`AWS`, `Service`, …); missing; missing `Federated` | array, number, boolean, null |
| `Federated` | string matching the GitHub OIDC provider ARN shape; singleton array of that string | other string; empty or multi-element array | object, number, boolean, null; non-string singleton item |
| `Action` | `"sts:AssumeRoleWithWebIdentity"`; singleton array of that string | other string; empty or multi-element array; missing | object, number, boolean, null; non-string singleton item |
| `Condition` | object with `StringEquals`, `StringLike`, or both; `aud` and `sub` each present across them | other operators; missing; either claim absent from all supported operators | non-object |
| `StringEquals` / `StringLike` | nonempty object with only exact `aud` / `sub` keys | empty object; other keys (including case variants) | non-object |
| `aud` / `sub` policy value | scalar string or nonempty flat string array; no `${`; wildcard `StringLike` alternatives must be ASCII | empty array; string containing `${`; non-ASCII wildcard pattern; number; boolean | null, object, nested array |
| supplied claim for a wildcard `StringLike` clause | ASCII string | accepted non-ASCII string (evaluation-time issue) | identity input failures below |

Conservative choices to be aware of:

- **The whole policy is validated before any comparison.** Policy issues take
  precedence; when none exist, all context-dependent wildcard Unicode checks
  run across every statement and alternative before comparisons. Policy issues
  are returned without merging context issues. Matches and mismatches cannot
  hide unsupported input. This includes matching Denies: neither effect can
  resolve the policy before these checks complete.
- **All reachable issues are reported**, sorted by JSON pointer, then reason
  when pointers are equal.
- **Claim coverage counts presence.** A recognized claim under either supported
  operator counts even when its value is unsupported, including an empty array.
  Coverage is local to each statement. A missing claim is reported at that
  statement's Condition pointer, with its name in the reason. If both are missing,
  two issues share that pointer and are ordered by reason. An empty supported
  block is also reported at its operator pointer.
- **Contents of unsupported constructs are not inspected.** Extra elements,
  other operators, unknown keys, and empty/multi-element Action or Federated
  arrays are each reported at their own location. Semantic type errors nested
  inside opaque constructs remain indeterminate; strict JSON failures anywhere
  remain errors. Recognized condition arrays and all statement objects are
  inspected, including statements with an unsupported Effect.
- **Errors take precedence over indeterminate.** If an inspected element has an
  invalid type, the result is an error even when other constructs are unsupported.
  When there are several type errors, the first encountered using sorted object
  keys and source array order is reported. A matching item never hides a later
  malformed item. Nested condition arrays are errors at the nested array's
  pointer and are not flattened.
- **Condition key names.** AWS treats key names case-insensitively, so
  `token.actions.githubusercontent.com:SUB` names the same key. GhostID supports
  only the exact lowercase spelling and reports any variant as unsupported rather
  than ignoring it.
- **Action spelling.** Only the exact string `sts:AssumeRoleWithWebIdentity` is
  supported, including its singleton array form. Other spellings and `sts:*`
  are indeterminate, at the actual scalar or singleton-item pointer.
- **Policy variables.** AWS substitutes `${...}` (including `${*}`, `${?}` and
  `${$}`) in string-condition values under version `2012-10-17`. Any `${` in
  `aud` or `sub` is indeterminate.
- **Number and boolean condition values.** The IAM grammar allows numeric and
  Boolean values without quotes. GhostID does not model that conversion, so they
  are indeterminate.
- **Federated principal shape.** AWS fills the
  `token.actions.githubusercontent.com:*` condition keys only for tokens from that
  provider. A different provider (GitLab, Cognito, a GitHub Enterprise custom
  issuer, a mixed-case host) paired with these keys cannot be evaluated by exact
  comparison, so it is indeterminate.
- **`Id` is unsupported.** It has no authorization effect, but GhostID accepts no
  extra elements.
- **Other condition operators stay unsupported.** This includes `StringNotLike`,
  `StringEqualsIgnoreCase`, `StringLikeIfExists`, `ForAnyValue:StringLike`,
  `ForAllValues:StringLike`, `Null`, `ArnLike` and case variants such as
  `stringlike`. Their contents are not inspected.

## JSON input rules (both files)

- Exactly one JSON value. Whitespace after it is allowed; any other trailing data
  is an error.
- Duplicate object keys are errors. Keys are compared after JSON unescaping, so
  `"sub"` and `"\u0073ub"` count as duplicates.
- A single leading UTF-8 byte order mark is ignored.
- Strings containing U+FFFD are rejected. Go's `encoding/json` silently replaces
  invalid UTF-8 and unpaired surrogate escapes with U+FFFD, so two different
  malformed strings could otherwise compare as equal.
- Nesting deeper than 64 levels is an error.

## Identity input

```json
{
  "providerArn": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
  "aud": "sts.amazonaws.com",
  "sub": "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
}
```

- All three fields are required, case-sensitive, nonempty strings. Unknown fields
  are errors.
- This is a synthetic evaluation context, not a JWT. Nothing is decoded,
  authenticated or verified. `providerArn` is supplied context, and GhostID does
  not check that such an OIDC provider exists or how it is configured.

## Output and exit codes

stdout carries exactly one JSON object.

| Field | Present | Meaning |
|---|---|---|
| `decision` | always | `matches_trust`, `does_not_match_trust` or `indeterminate` |
| `scope` | always | `supplied_identity`: the result covers only the supplied context |
| `statement` | exactly one parsed statement, including an indeterminate result | actual source pointer: `/Statement` or `/Statement/0` |
| `reason` | always | short explanation |
| `checks` | supported result with one statement | flat provider and condition checks |
| `statements` | supported result with multiple statements | source-ordered `{statement, effect, match, checks}` groups for every statement |
| `unsupported` | indeterminate results | `{pointer, reason}` entries sorted by pointer, then reason (byte-wise) |
| `resolution` | every supported result | `allow_match`, `explicit_deny`, or `no_allow_match` |
| `effect` | supported result with one statement | the statement's `Allow` or `Deny`; grouped reports instead contain their own effect |
| `denied_by` | explicit denial only | every matching Deny's original statement pointer, in source order |

Top-level `statement` and `checks` are omitted for multiple statements. A
supported multi-statement result reports all groups, including nonmatches; its
reason names matching Allow pointers for `allow_match`, every responsible Deny
pointer for `explicit_deny`, or says that no supported Allow matched. Deny-only
nonmatches use that same general no-Allow explanation. Indeterminate results
omit `checks`, `statements`, `effect`, `resolution`, and `denied_by`; missing or
empty Statement forms also omit `statement`. Input/execution errors emit no
result JSON.

`denied_by` includes separately located duplicate Denies and preserves numeric
source order, so `/Statement/2` precedes `/Statement/10`. Object form uses
`/Statement`. Matching Allows remain visible even when a Deny overrides them;
resolution never returns early after the first matching statement. `denied_by`
is omitted for both other resolutions, rather than emitted as an empty array.
New top-level fields follow the existing fields; grouped `effect` follows its
`statement` pointer. There is no top-level match boolean.

Every flat or grouped check has `field`, `pointer`, and `match` (including false).
Statement and check matches describe applicability, not permission granted. A
matching Deny may have all checks true while the policy decision is negative.

For example, the single-object `deny-experimental.json` fixture evaluated with
`experimental-main.json` produces this JSON (shown compactly):

```json
{
  "decision": "does_not_match_trust",
  "scope": "supplied_identity",
  "statement": "/Statement",
  "reason": "supplied context is denied by matching Deny statement(s): /Statement (trust-policy match only; not verified against AWS)",
  "checks": [
    { "field": "providerArn", "pointer": "/Statement/Principal/Federated", "match": true },
    { "field": "aud", "operator": "StringEquals", "pointer": "/Statement/Condition/StringEquals/token.actions.githubusercontent.com:aud", "match": true },
    { "field": "sub", "operator": "StringEquals", "pointer": "/Statement/Condition/StringEquals/token.actions.githubusercontent.com:sub", "match": true }
  ],
  "resolution": "explicit_deny",
  "effect": "Deny",
  "denied_by": ["/Statement"]
}
```

Condition checks add `operator`. Check order is provider first, audience clauses,
then subject clauses; within each claim, `StringEquals` precedes `StringLike`.
The provider pointer is the actual scalar or singleton-array item location, and
its check omits `operator` and `alternatives`.

Each condition check points to its condition key and reports the aggregate OR
outcome. Condition arrays, including singletons, add `alternatives`: every
`{pointer, match}` item in source order. For example, a release match against
production `main` and `release` has `match: true`, with alternative `/0` false
and `/1` true. Failed alternatives do not fail a passing clause. Duplicates keep
their original indices. Policy values are not echoed. Scalar condition checks
omit `alternatives`.

Allow-only inputs retain their decisions, existing relative field order, check
order and reason behavior, with additive Effect/resolution metadata. Strict
JSON consumers must accept the named additions. Statement objects differ in
their actual source pointers. The CLI command and scalar identity format remain
unchanged.

Pointers follow RFC 6901: `~` is written `~0` and `/` is written `~1`. Output is
deterministic: the same inputs give byte-identical stdout, regardless of key
order in the input files. Statement groups and alternative checks keep numeric
source order, so index 2 precedes index 10. Issue sorting remains lexicographic
by pointer, then reason. Reordering source arrays preserves decisions and
resolutions but can change pointers and evidence order; it does not promise
identical reports.

### Intentional changes from Block 2

Statement object/multiple-statement forms, condition-value arrays, and singleton
Action/Federated arrays are newly supported. Recognized arrays and statements
are now inspected instead of treated as opaque unsupported constructs.
Non-object statement items, non-string singleton Action/Federated items, and
null/object/nested-array condition items now produce input errors. Numeric,
boolean, and variable-bearing condition items remain indeterminate, reported
at their individual indices. Missing-claim coverage remains local to the
statement. This is subset validation, not validation of all AWS policy rules.

### Intentional changes from Block 3

Exact scalar `"Deny"` is now supported under the same structural restrictions as
Allow. A supported matching Deny changes resolution to `explicit_deny`, reports
every responsible pointer, and returns exit 0. Supported results add Effect and
resolution metadata. Other Effect strings remain indeterminate; non-string
Effects remain errors. Unsupported policies still omit all match evidence and
definitive metadata. Matcher, normalization and Unicode boundaries are unchanged.

| Exit code | Meaning |
|---|---|
| 0 | supported evaluation completed, including explicit denial and no matching Allow; also `-h` |
| 2 | `indeterminate` |
| 3 | input or execution error (malformed input, unreadable file, bad arguments); stdout is empty and the diagnostic goes to stderr |

## Scope of conclusions

- **`matches_trust` / `allow_match`** means only that the supplied context matches
  a supported Allow and no supported Deny. It does **not** establish that:
  - a real GitHub job can obtain that context;
  - any particular person can run such a job;
  - `sts:AssumeRoleWithWebIdentity` would succeed in AWS. Things outside the
    policy also matter, such as the OIDC provider's registration in IAM (for
    example its audience list) and token validity.
  - the resulting session can access any resource.

  It is potential access, not verified access or exploitability.
- **`does_not_match_trust`** applies only to the supplied context. `explicit_deny`
  identifies matching Denies; `no_allow_match` means no Allow matched. Other
  identities may still be admitted by the policy.
- **`indeterminate`** is not a safety verdict in either direction. An unsupported
  policy is neither safe nor vulnerable by virtue of being unsupported.
- Each run checks one identity. Finding no match proves nothing about the set of
  all identities the policy admits. Matching one identity against `StringLike`
  does not enumerate everything the pattern admits.

## GitHub subject formats (not interpreted by matching)

GitHub documents several `sub` formats, including:

- branch: `repo:ORG/REPO:ref:refs/heads/BRANCH`;
- tag: `repo:ORG/REPO:ref:refs/tags/TAG`;
- jobs that use an environment: `repo:ORG/REPO:environment:NAME`;
- pull requests: `repo:ORG/REPO:pull_request`;
- immutable subjects, the default for repositories created after July 15, 2026
  (and for opted-in, renamed or transferred ones; not on GitHub Enterprise Server):
  `repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH`;
- customized subject claims.

Fixture subjects are synthetic examples in their declared formats. A live
repository may use a different mode or custom template. The generator constructs
declared formats; policy and contract comparison still treat subjects as opaque
strings and draw no reachability conclusions from their structure.

## Worked `eval` examples

Run these from the repository root after building `bin/ghostid`. They use the
synthetic fixtures in `testdata/`; the editable end-to-end walkthrough is the
[playground](../examples/playground/README.md).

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
  ],
  "resolution": "no_allow_match",
  "effect": "Allow"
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

### Alternatives and multiple statements

Values inside one condition array are alternatives (OR). Distinct condition
clauses combine with AND. Each statement checks its own provider, audience, and
subject. A matching Deny overrides every Allow; otherwise any matching Allow
admits the context.

```sh
# One allowed subject rejects release: does_not_match_trust, exit 0
./bin/ghostid eval --policy testdata/policies/prod-main.json --identity testdata/identities/prod-release.json; echo $?

# A later value alternative admits release: matches_trust, exit 0
./bin/ghostid eval --policy testdata/policies/prod-main-release.json --identity testdata/identities/prod-release.json; echo $?

# A later Allow statement admits experimental: matches_trust, exit 0
./bin/ghostid eval --policy testdata/policies/prod-or-experimental.json --identity testdata/identities/experimental-main.json; echo $?

# Mixing the audience from one statement with the subject from another fails
./bin/ghostid eval --policy testdata/policies/cross-statement-audiences.json --identity testdata/identities/experimental-main.json; echo $?

# A matching Allow plus a matching Deny: explicit_deny, exit 0
./bin/ghostid eval --policy testdata/policies/allow-plus-deny.json --identity testdata/identities/prod-main.json; echo $?

# A matching Allow plus unsupported semantics: indeterminate, exit 2
./bin/ghostid eval --policy testdata/policies/allow-plus-unsupported.json --identity testdata/identities/prod-main.json; echo $?
```

The release example's subject check reports the aggregate OR outcome and both
original alternative indices:

```json
{
  "field": "sub",
  "operator": "StringEquals",
  "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub",
  "match": true,
  "alternatives": [
    { "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub/0", "match": false },
    { "pointer": "/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub/1", "match": true }
  ]
}
```

One statement retains the flat `statement` and `checks` fields. Multiple
statements instead use `statements`, with a `statement` pointer, `effect`, `match`, and
complete `checks` for each group. The experimental example reports Statement 0
as false and Statement 1 as true; the top-level decision is `matches_trust`.
All groups and alternatives appear in source order, including failed and
duplicate alternatives. Scalar checks omit `alternatives`.

The entire policy and every recognized wildcard alternative must be supported
before a decision is made. A matching alternative or statement cannot hide a
variable, malformed item, unsupported Deny, or non-ASCII wildcard case elsewhere.
Indeterminate results omit checks, groups, and definitive Effect/resolution metadata.

### Explicit Deny and resolution

A Deny uses the same supported provider, action and complete audience/subject
conditions as an Allow. Its conditions match normally; they are not inverted.

| Resolution | Decision | Meaning |
|---|---|---|
| `explicit_deny` | `does_not_match_trust` | at least one Deny matches |
| `allow_match` | `matches_trust` | an Allow matches and no Deny matches |
| `no_allow_match` | `does_not_match_trust` | neither effect matches |

Every supported result includes `resolution`. Single-statement results add
top-level `effect`; grouped results label each statement's effect. Explicit
denial adds `denied_by` with every matching Deny's source pointer, including
duplicates at separate locations. All statement evidence remains visible,
including matching Allows overridden by a Deny. A statement's `match` describes
applicability, so every check in a matching Deny can be true even though the
policy decision is negative. A Deny-only policy is supported and cannot admit a
context by itself.

```sh
# Experimental matches the broad Allow, but the exact Deny overrides it
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental.json --identity testdata/identities/experimental-main.json; echo $?

# Production still matches the Allow: allow_match, exit 0
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental.json --identity testdata/identities/prod-main.json; echo $?

# Reversing the statements preserves the decision: explicit_deny, exit 0
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental-reversed.json --identity testdata/identities/experimental-main.json; echo $?

# Another organization matches neither statement: no_allow_match, exit 0
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental.json --identity testdata/identities/other-org-main.json; echo $?

# Unsupported Deny condition prevents a resolution: indeterminate, exit 2
./bin/ghostid eval --policy testdata/policies/org-main-except-experimental-unsupported.json --identity testdata/identities/experimental-main.json; echo $?
```

The first command reports `denied_by: ["/Statement/1"]`; the reversed policy
reports `["/Statement/0"]`. Both retain a matching Allow in grouped evidence.
Incomplete Denies, unconditional Denies and negative operators remain outside
the supported subset. Policy and Unicode support checks precede resolution.

## References

- [AWS condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html)
- [AWS condition element (key-name case-insensitivity)](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html)
- [AWS condition logic with multiple keys or values](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html)
- [AWS policy variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html)
- [AWS IAM JSON policy grammar](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html)
- [AWS Statement element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_statement.html)
- [AWS Effect element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_effect.html)
- [AWS explicit and implicit denies](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_AccessPolicyLanguage_Interplay.html)
- [AWS OIDC federation condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif)
- [AWS policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [AWS GitHub trust policy checks and examples](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html)
- [GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)
- [GitHub OIDC with AWS](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)


The [Block 11 Terraform lab](https://github.com/changkevin51/GhostID/blob/main/lab/terraform/README.md) constructs HCL-authoritative
policies with fixed contract/inventory inputs and prepares genuine account-free
saved plans. Its developer helper is separate from the public CLI; optional cloud
deployment and OIDC/STS verification require separate work.


Block 12's [controlled OIDC lab](live-verification.md) is separate developer
verification. Public command schemas/semantics remain unchanged. Only qualified
hosted observations and closing readbacks can establish live verification;
account-free tests do not. Its workflow template does not change CI permissions.
