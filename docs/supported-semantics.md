# Supported semantics (Blocks 1–2)

`ghostid eval` answers one narrow question:

> Does this one supplied GitHub Actions identity context match this one AWS IAM
> role trust policy, given that the policy stays within the subset below?

Anything outside the subset is reported as `indeterminate`. It is never guessed.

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
- `Statement` is an array with exactly one statement object.
- `Sid` is optional. If present it must be a string, and it does not affect the decision.
- `Effect` is exactly `"Allow"`.
- `Principal` is an object whose only key is `Federated`. The value is one string of
  the form `arn:<partition>:iam::<12-digit account>:oidc-provider/token.actions.githubusercontent.com`.
- `Action` is exactly the string `"sts:AssumeRoleWithWebIdentity"`.
- `Condition` contains `StringEquals`, `StringLike`, or both. Each present
  operator is a nonempty object containing only the exact keys
  `token.actions.githubusercontent.com:aud` and
  `token.actions.githubusercontent.com:sub`, each with one string value and no
  `${`. Across the operators, each claim must appear at least once. Claims can
  be split between operators or repeated under both; repeated clauses all apply.
- No other policy or statement elements are present.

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

When the policy and supplied wildcard values are fully supported, the provider
and every condition clause are compared:

| Identity field | Policy location | Comparison |
|---|---|---|
| `providerArn` | `/Statement/0/Principal/Federated` | exact equality |
| `aud` | `/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:aud` | exact, case-sensitive |
| `sub` | `/Statement/0/Condition/StringEquals/token.actions.githubusercontent.com:sub` | exact, case-sensitive |
| `aud` / `sub` | the corresponding `/Statement/0/Condition/StringLike/<key>` | case-sensitive, whole-string wildcard matching |

- `StringEquals` compares exactly, including literal `*` and `?`.
- `StringLike` uses `*` for zero or more characters and `?` for one character,
  anywhere in the pattern. Matching is anchored at both ends. `/` and `:` do not
  act as separators. Every other character is literal, including `.`, brackets,
  backslashes, whitespace and control characters. This follows
  [AWS string condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
- Every operator and key is combined with AND, including two clauses for the
  same claim, as described by
  [AWS condition logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html).
- There is no wildcard escape syntax in the supported subset. Backslash is
  literal. AWS uses `${*}` and `${?}` to represent literal wildcard characters;
  those [policy variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html)
  stay unsupported here.
- `sub` is treated as an opaque string. Repository, branch, environment and
  workflow are never extracted from it.
- Values are not trimmed, percent-decoded or normalized.

The result is `matches_trust` only if the provider and every clause match.

### Unicode boundary

`StringEquals` and `StringLike` patterns without `*` or `?` compare exactly,
including accepted non-ASCII text. Wildcard matching is evaluated only when
both the pattern and its supplied claim are ASCII:

- A non-ASCII wildcard pattern is unsupported during policy parsing.
- A non-ASCII supplied value for an ASCII wildcard pattern is unsupported during
  evaluation, at that clause's pointer. The result is `indeterminate`, with
  `unsupported` evidence and no `checks`, even if the provider or another clause
  would fail.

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
| `Statement` | array with exactly one object | single object; array with ≠1 items; missing | other types; one-item array whose item is not an object |
| statement keys | `Sid`, `Effect`, `Principal`, `Action`, `Condition` | any other key (`Resource`, `NotAction`, `NotPrincipal`, misspellings) | – |
| `Sid` | any string | – | non-string |
| `Effect` | `"Allow"` | other string (`"Deny"`, `"allow"`); missing | non-string |
| `Principal` | object with only `Federated` | any string (e.g. `"*"`); other keys (`AWS`, `Service`, …); missing; missing `Federated` | array, number, boolean, null |
| `Federated` | string matching the GitHub OIDC provider ARN shape | other string; array | object, number, boolean, null |
| `Action` | `"sts:AssumeRoleWithWebIdentity"` | other string; array; missing | object, number, boolean, null |
| `Condition` | object with `StringEquals`, `StringLike`, or both; `aud` and `sub` each present across them | other operators; missing; either claim absent from all supported operators | non-object |
| `StringEquals` / `StringLike` | nonempty object with only exact `aud` / `sub` keys | empty object; other keys (including case variants) | non-object |
| `aud` / `sub` policy value | string without `${`; wildcard `StringLike` pattern must be ASCII | string containing `${`; non-ASCII wildcard pattern; array; number; boolean | null, object |
| supplied claim for a wildcard `StringLike` clause | ASCII string | accepted non-ASCII string (evaluation-time issue) | identity input failures below |

Conservative choices to be aware of:

- **The whole policy is validated before any comparison.** Policy issues take
  precedence; when none exist, all context-dependent wildcard Unicode checks
  run before comparisons. Matches and mismatches cannot hide unsupported input.
- **All reachable issues are reported**, sorted by JSON pointer, then reason
  when pointers are equal.
- **Claim coverage counts presence.** A recognized claim under either supported
  operator counts even when its value is unsupported. A missing claim is reported
  at `/Statement/0/Condition`, with its name in the reason. If both are missing,
  two issues share that pointer and are ordered by reason. An empty supported
  block is also reported at its operator pointer.
- **Contents of unsupported constructs are not inspected.** Extra elements,
  other operators, array values, multi-statement arrays and a single-object
  `Statement` are each reported at their own location. A type error nested inside
  one of them is therefore reported as indeterminate, not as an error.
- **Errors take precedence over indeterminate.** If an inspected element has an
  invalid type, the result is an error even when other constructs are unsupported.
  When there are several type errors, the first one in sorted-key order is
  reported.
- **Condition key names.** AWS treats key names case-insensitively, so
  `token.actions.githubusercontent.com:SUB` names the same key. GhostID supports
  only the exact lowercase spelling and reports any variant as unsupported rather
  than ignoring it.
- **Action spelling.** Only the exact string `sts:AssumeRoleWithWebIdentity` is
  supported. Other spellings, `sts:*` and arrays are indeterminate.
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
| `statement` | when `Statement` is a one-element array | JSON pointer of the evaluated statement |
| `reason` | always | short explanation |
| `checks` | supported results | `providerArn` first, then `aud` clauses, then `sub` clauses; each has `field`, `pointer` and `match`; condition checks also have `operator` |
| `unsupported` | indeterminate results | `{pointer, reason}` entries sorted by pointer, then reason (byte-wise) |

Within each claim, `StringEquals` precedes `StringLike`. Each check carries its
actual clause pointer; the provider check omits `operator`. A Block 1-shaped
policy still produces three checks in the same order, with `operator` added on
the `aud` / `sub` entries. Indeterminate results omit `checks`.

Pointers follow RFC 6901: `~` is written `~0` and `/` is written `~1`. Output is
deterministic: the same inputs give byte-identical stdout, regardless of key
order in the input files.

| Exit code | Meaning |
|---|---|
| 0 | supported evaluation completed (`matches_trust` or `does_not_match_trust`); also `-h` |
| 2 | `indeterminate` |
| 3 | input or execution error (malformed input, unreadable file, bad arguments); stdout is empty and the diagnostic goes to stderr |

## Scope of conclusions

- **`matches_trust`** means only that the supplied context satisfies the
  supported trust-policy conditions. It does **not** establish that:
  - a real GitHub job can obtain that context;
  - any particular person can run such a job;
  - `sts:AssumeRoleWithWebIdentity` would succeed in AWS. Things outside the
    policy also matter, such as the OIDC provider's registration in IAM (for
    example its audience list) and token validity.
  - the resulting session can access any resource.

  It is potential access, not verified access or exploitability.
- **`does_not_match_trust`** applies only to the supplied context. Other identities
  may still match the policy.
- **`indeterminate`** is not a safety verdict in either direction. An unsupported
  policy is neither safe nor vulnerable by virtue of being unsupported.
- Each run checks one identity. Finding no match proves nothing about the set of
  all identities the policy admits. Matching one identity against `StringLike`
  does not enumerate everything the pattern admits.

## GitHub subject formats (not interpreted)

GitHub documents several `sub` formats, including:

- branch: `repo:ORG/REPO:ref:refs/heads/BRANCH`;
- tag: `repo:ORG/REPO:ref:refs/tags/TAG`;
- jobs that use an environment: `repo:ORG/REPO:environment:NAME`;
- pull requests: `repo:ORG/REPO:pull_request`;
- immutable subjects, the default for repositories created after July 15, 2026
  (and for opted-in, renamed or transferred ones; not on GitHub Enterprise Server):
  `repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH`;
- customized subject claims.

The fixture subjects are synthetic, name-based strings. A new live repository may
emit a different format. GhostID compares strings and draws no conclusions from
their structure.

## References

- [AWS condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html)
- [AWS condition element (key-name case-insensitivity)](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html)
- [AWS condition logic with multiple keys or values](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html)
- [AWS policy variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html)
- [AWS IAM JSON policy grammar](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html)
- [AWS OIDC federation condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif)
- [AWS policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
- [AWS GitHub trust policy checks and examples](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html)
- [GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)
- [GitHub OIDC with AWS](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)
