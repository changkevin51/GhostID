# Synthetic Terraform plan exports

Every JSON file here is a small, hand-constructed offline example shaped from
[HashiCorp's JSON format](https://developer.hashicorp.com/terraform/internals/json-format).
These files are **not real Terraform or AWS exports** and contain no credentials.
The unconsumed `_ghostid_fixture` property records this provenance. Embedded
policies reuse the existing raw policy fixtures without changing their meaning.

| Fixture | Selected current resource / purpose |
|---|---|
| `narrow.json` | Broad before, exact production main after |
| `broad.json` | Exact before, organization main wildcard after |
| `deny-corrected.json` | Broad before, broad plus experimental Deny after |
| `unknown-policy.json` | Known before and placeholder after; policy unknown marker overrides both |
| `unknown-policy-no-value.json` | Unknown policy with no after attribute; no policy pointer is emitted |
| `unsupported-policy.json` | Known StringNotLike policy flows into ordinary checker indeterminate rows |
| `create-unknown-arn.json` | Create with known broad policy and unknown final ARN |
| `errored-broad.json` | Planning error plus a retained concrete checker violation |
| `malformed-policy.json` | Invalid embedded JSON, an input error |
| `arn-mismatch.json` | Known planned ARN differs from the declared contract role |
| `multiple-resources.json` | Requested narrow role is second; first role is broad and must not be selected |
| `module-role.json` | Exact nested-module/instance address |
| `deposed-current.json` | Deposed record first, current narrow record second |
| `sensitive-policy.json` | Sensitive policy placeholder is never parsed or displayed |
| `sensitive-arn.json` | Sensitive ARN placeholder is never bound or displayed |

Unless otherwise stated, select `aws_iam_role.deploy` and declare
`arn:aws:iam::123456789012:role/production-deploy`.
`module-role.json` requires the exact address
`module.delivery[0].module.roles.aws_iam_role.deploy["production"]`.

No Terraform installation, provider installation, cloud account, or network
request is needed to use these fixtures. Real exported plans may contain
sensitive data; keep them out of version control.
