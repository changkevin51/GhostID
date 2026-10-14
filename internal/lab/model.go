// Package lab collects reproducible local artifacts. It contains no IAM evaluator.
package lab

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/generate"
	"github.com/changkevin51/ghostid/internal/input"
	"github.com/changkevin51/ghostid/internal/policy"
)

const TerraformVersion = "1.16.5"
const ProviderVersion = "6.68.0"
const ResourceAddress = "module.lab.aws_iam_role.this"

var parameterKeys = []string{
	"account_id", "region", "role_name", "role_path", "github_owner", "approved_repo",
	"experimental_repo", "main_branch", "subject_format", "owner_id",
	"approved_repo_id", "experimental_repo_id", "provider_mode", "existing_provider_arn",
}

type Options struct {
	Vars, GhostID, Out, Terraform, LabRoot string
	Bundle, Mode, ProviderMirror, Plan     string
}

type Bundle struct {
	Version         int               `json:"version"`
	Parameters      map[string]string `json:"parameters"`
	RoleArn         string            `json:"role_arn"`
	ResourceAddress string            `json:"resource_address"`
	Policies        map[string]string `json:"policies"`
	Contract        string            `json:"contract"`
	Inventory       string            `json:"inventory"`
}

type Hash struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type Exits struct {
	Init     *int `json:"init"`
	Plan     *int `json:"plan"`
	Show     *int `json:"show"`
	Generate *int `json:"generate"`
}

type Manifest struct {
	Version          int               `json:"version"`
	SourceKind       string            `json:"source_kind"`
	TerraformVersion string            `json:"terraform_version"`
	ProviderVersion  string            `json:"provider_version,omitempty"`
	RoleArn          string            `json:"role_arn,omitempty"`
	ResourceAddress  string            `json:"resource_address,omitempty"`
	Parameters       map[string]string `json:"parameters,omitempty"`
	TrustMode        string            `json:"trust_mode,omitempty"`
	Sources          []Hash            `json:"sources"`
	Artifacts        []Hash            `json:"artifacts"`
	GhostIDSHA256    string            `json:"ghostid_sha256,omitempty"`
	ParentSHA256     string            `json:"parent_bundle_sha256,omitempty"`
	GuardConnections int64             `json:"guard_connections"`
	Exits            Exits             `json:"exits"`
}

func strict(data []byte, dst any) error {
	if _, err := input.Decode(data); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}

// Parameters are validated by Terraform. This boundary retains their original
// JSON types and rejects extra root flags rather than accepting tfvars coercions.
func validateVars(data []byte) error {
	v, err := input.Decode(data)
	if err != nil {
		return err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("tfvars: expected an object")
	}
	for k := range m {
		if k != "lab" && k != "trust_mode" {
			return fmt.Errorf("tfvars: unknown root field %q", k)
		}
	}
	l, ok := m["lab"].(map[string]any)
	if !ok || len(l) == 0 {
		return fmt.Errorf("tfvars: lab must be a nonempty object")
	}
	for k, v := range l {
		if !slices.Contains(parameterKeys, k) {
			return fmt.Errorf("tfvars: unknown lab field %q", k)
		}
		if _, ok := v.(string); !ok {
			return fmt.Errorf("tfvars: lab.%s must retain a JSON string value", k)
		}
	}
	if v, exists := m["trust_mode"]; exists {
		s, ok := v.(string)
		if !ok || !mode(s) {
			return fmt.Errorf("tfvars: invalid trust_mode")
		}
	}
	return nil
}

func mode(s string) bool { return s == "narrow" || s == "broad" || s == "corrected" }

func validateBundle(b Bundle) error {
	if b.Version != 1 || b.ResourceAddress != ResourceAddress || len(b.Parameters) == 0 || len(b.Policies) != 3 {
		return fmt.Errorf("bundle: missing or inconsistent version, parameters, resource or policies")
	}
	for key := range b.Parameters {
		if !slices.Contains(parameterKeys, key) {
			return fmt.Errorf("bundle: unknown resolved parameter %q", key)
		}
	}
	for _, key := range []string{"account_id", "region", "role_name", "role_path", "github_owner", "approved_repo", "experimental_repo", "main_branch", "subject_format", "provider_mode"} {
		if b.Parameters[key] == "" {
			return fmt.Errorf("bundle: missing resolved parameter %q", key)
		}
	}
	for _, key := range []string{"narrow", "broad", "corrected"} {
		p, err := policy.ParsePolicy([]byte(b.Policies[key]))
		if err != nil {
			return fmt.Errorf("bundle policy %s: %w", key, err)
		}
		if len(p.Unsupported) != 0 {
			return fmt.Errorf("bundle policy %s: unsupported policy", key)
		}
	}
	c, err := check.ParseContract([]byte(b.Contract))
	if err != nil {
		return fmt.Errorf("bundle contract: %w", err)
	}
	if err := check.BindRole(c, b.RoleArn); err != nil {
		return fmt.Errorf("bundle role: %w", err)
	}
	if _, err := generate.ParseInventory([]byte(b.Inventory)); err != nil {
		return fmt.Errorf("bundle inventory: %w", err)
	}
	return nil
}

func validateRenderedDirectory(root string, m Manifest) error {
	data, err := loadArtifacts(root, m)
	if err != nil {
		return err
	}
	return validateRenderedData(data, m)
}

func validateRenderedData(data map[string][]byte, m Manifest) error {
	b := Bundle{Version: 1, Parameters: m.Parameters, RoleArn: m.RoleArn, ResourceAddress: m.ResourceAddress, Policies: map[string]string{}}
	for _, k := range []string{"narrow", "broad", "corrected"} {
		b.Policies[k] = string(data["policy-"+k+".json"])
	}
	b.Contract, b.Inventory = string(data["contract.json"]), string(data["inventory.json"])
	if err := validateBundle(b); err != nil {
		return err
	}
	if _, err := check.ParseCandidates(data["candidates.json"]); err != nil {
		return err
	}
	if string(data["role.txt"]) != m.RoleArn+"\n" {
		return fmt.Errorf("bundle: role.txt disagrees with manifest")
	}
	if string(data["resource.txt"]) != m.ResourceAddress+"\n" {
		return fmt.Errorf("bundle: resource.txt disagrees with manifest")
	}
	return nil
}

// The output must be a wholly known, nonsensitive Terraform string. No before,
// expressions, console output or alternate output is used as a fallback.
func extractBundle(data []byte) (Bundle, error) {
	v, err := input.Decode(data)
	if err != nil {
		return Bundle{}, err
	}
	m, ok := v.(map[string]any)
	if !ok || m["terraform_version"] != TerraformVersion || m["errored"] == true {
		return Bundle{}, fmt.Errorf("render: invalid/errored saved-plan export or Terraform version")
	}
	values, _ := m["planned_values"].(map[string]any)
	outputs, _ := values["outputs"].(map[string]any)
	out, _ := outputs["bundle_json"].(map[string]any)
	changes, _ := m["output_changes"].(map[string]any)
	change, _ := changes["bundle_json"].(map[string]any)
	s, ok := out["value"].(string)
	if !ok || out["sensitive"] != false || out["type"] != "string" ||
		change["after_unknown"] != false || change["after_sensitive"] != false || change["after"] != s {
		return Bundle{}, fmt.Errorf("render: bundle_json must be a known nonsensitive string")
	}
	var b Bundle
	if err := strict([]byte(s), &b); err != nil {
		return Bundle{}, fmt.Errorf("bundle: %w", err)
	}
	if err := validateBundle(b); err != nil {
		return Bundle{}, err
	}
	return b, nil
}

func marshal(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func sortedHashes(h []Hash) {
	sort.Slice(h, func(i, j int) bool { return h[i].Path < h[j].Path })
}
