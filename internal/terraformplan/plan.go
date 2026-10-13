package terraformplan

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/changkevin51/ghostid/internal/input"
	"github.com/changkevin51/ghostid/internal/policy"
)

const awsProvider = "registry.terraform.io/hashicorp/aws"

type Issue struct {
	Code    string `json:"code"`
	Pointer string `json:"pointer"`
	Reason  string `json:"reason"`
}

type Source struct {
	Kind            string `json:"kind"`
	PlanPath        string `json:"plan_path"`
	FormatVersion   string `json:"format_version"`
	ResourceAddress string `json:"resource_address"`
	ResourcePointer string `json:"resource_pointer,omitempty"`
	PolicyPointer   string `json:"policy_pointer,omitempty"`
	RoleBinding     string `json:"role_binding,omitempty"`
}

type Extraction struct {
	Source   Source
	Policy   *policy.Policy
	ARN      string
	Bindable bool
	Issues   []Issue
}

// Parse selects a current resource from a plan export, never prior or planned values.
func Parse(data []byte, address string) (Extraction, error) {
	v, err := input.Decode(data)
	if err != nil {
		return Extraction{}, err
	}
	m, err := object(v, "")
	if err != nil {
		return Extraction{}, err
	}
	version, err := text(m, "format_version", "")
	if err != nil {
		return Extraction{}, err
	}
	major, minor, ok := strings.Cut(version, ".")
	if !ok || !decimal(major) || !decimal(minor) {
		return Extraction{}, fmt.Errorf("/format_version: expected canonical major.minor decimal string")
	}
	e := Extraction{Source: Source{Kind: "terraform_plan", FormatVersion: version, ResourceAddress: address}}
	if errored, present := m["errored"]; present {
		b, ok := errored.(bool)
		if !ok {
			return Extraction{}, input.TypeError("/errored", "boolean", errored)
		}
		if b {
			e.issue("plan_errored", "/errored", "Terraform reported a planning error; selected findings do not complete the analysis")
		}
	}
	if major != "1" {
		e.issue("unsupported_format_version", "/format_version", "Terraform JSON format major version is outside the adapter subset")
		return finish(e), nil
	}
	entries, ok := m["resource_changes"].([]any)
	if !ok {
		return Extraction{}, fmt.Errorf("/resource_changes: expected a plan resource_changes array; state-only exports are not supported")
	}
	selected, at, err := selectResource(entries, address)
	if err != nil {
		return Extraction{}, err
	}
	e.Source.ResourcePointer = at
	mode, err := text(selected, "mode", at)
	if err != nil {
		return Extraction{}, err
	}
	if mode != "managed" {
		return Extraction{}, fmt.Errorf("%s/mode: selected resource must be managed, not a data source", at)
	}
	typ, err := text(selected, "type", at)
	if err != nil {
		return Extraction{}, err
	}
	if typ != "aws_iam_role" {
		return Extraction{}, fmt.Errorf("%s/type: selected resource must be aws_iam_role", at)
	}
	provider, err := text(selected, "provider_name", at)
	if err != nil {
		return Extraction{}, err
	}
	if provider != awsProvider {
		e.issue("unsupported_provider", at+"/provider_name", "selected role provider is outside the hashicorp/aws adapter subset")
		return finish(e), nil
	}
	change, err := object(selected["change"], at+"/change")
	if err != nil {
		return Extraction{}, err
	}
	supported, err := actions(change["actions"], at+"/change/actions")
	if err != nil {
		return Extraction{}, err
	}
	if !supported {
		e.issue("unsupported_actions", at+"/change/actions", "planned action sequence is outside the adapter subset")
	}
	if err := e.proposed(change, at+"/change"); err != nil {
		return Extraction{}, err
	}
	return finish(e), nil
}

func selectResource(entries []any, address string) (map[string]any, string, error) {
	var selected map[string]any
	var selectedAt string
	seen := map[string]bool{}
	for i, entry := range entries {
		at := "/resource_changes/" + strconv.Itoa(i)
		m, err := object(entry, at)
		if err != nil {
			return nil, "", err
		}
		currentAddress, err := text(m, "address", at)
		if err != nil {
			return nil, "", err
		}
		deposed := ""
		if _, present := m["deposed"]; present {
			deposed, err = text(m, "deposed", at)
			if err != nil {
				return nil, "", err
			}
		}
		if currentAddress != address {
			continue
		}
		if seen[deposed] {
			return nil, "", fmt.Errorf("%s/address: duplicate selected address/deposed identifier", at)
		}
		seen[deposed] = true
		if deposed == "" {
			selected, selectedAt = m, at
		}
	}
	if selected == nil {
		return nil, "", fmt.Errorf("/resource_changes: requested current resource was not found")
	}
	return selected, selectedAt, nil
}

func actions(v any, at string) (bool, error) {
	a, ok := v.([]any)
	if !ok {
		return false, input.TypeError(at, "nonempty string array", v)
	}
	if len(a) == 0 {
		return false, fmt.Errorf("%s: actions must not be empty", at)
	}
	names := make([]string, len(a))
	for i, item := range a {
		s, ok := item.(string)
		itemAt := input.Pointer(at, strconv.Itoa(i))
		if !ok {
			return false, input.TypeError(itemAt, "string", item)
		}
		if s == "" {
			return false, fmt.Errorf("%s: action must not be empty", itemAt)
		}
		names[i] = s
	}
	if slices.Equal(names, []string{"delete"}) {
		return false, fmt.Errorf("%s: delete-only selection has no proposed surviving role", at)
	}
	return slices.Equal(names, []string{"no-op"}) || slices.Equal(names, []string{"create"}) || slices.Equal(names, []string{"update"}) || slices.Equal(names, []string{"delete", "create"}) || slices.Equal(names, []string{"create", "delete"}), nil
}

func (e *Extraction) proposed(change map[string]any, at string) error {
	policyFlags, arnFlags, err := e.markers(change, at)
	if err != nil {
		return err
	}
	var after map[string]any
	if v, present := change["after"]; present && v != nil {
		after, err = object(v, at+"/after")
		if err != nil {
			return err
		}
	}
	policyAt := at + "/after/assume_role_policy"
	value, present := after["assume_role_policy"]
	if present {
		e.Source.PolicyPointer = policyAt
	}
	if !arnFlags.sensitive && !arnFlags.opaque {
		e.Bindable = true
		if !arnFlags.unknown && after["arn"] != nil {
			e.ARN, err = text(after, "arn", at+"/after")
			if err != nil {
				return err
			}
		}
	}
	switch {
	case policyFlags.sensitive:
		e.issue("sensitive_policy", at+"/after_sensitive/assume_role_policy", "proposed trust policy is marked sensitive; ingestion is unsupported")
	case policyFlags.opaque:
	case policyFlags.unknown:
		e.issue("policy_unknown", at+"/after_unknown/assume_role_policy", "proposed trust policy is unknown")
	case !present || value == nil:
		e.issue("policy_unavailable", policyAt, "proposed trust policy is missing or null")
	default:
		s, ok := value.(string)
		if !ok {
			return input.TypeError(policyAt, "nonempty JSON string", value)
		}
		if s == "" {
			return fmt.Errorf("%s: policy string must not be empty", policyAt)
		}
		p, err := policy.ParsePolicy([]byte(s))
		if err != nil {
			return fmt.Errorf("%s: decoded policy JSON: %w", policyAt, err)
		}
		e.Policy = &p
	}
	if arnFlags.sensitive {
		e.issue("sensitive_role_arn", at+"/after_sensitive/arn", "proposed role ARN is marked sensitive; ingestion is unsupported")
	}
	return nil
}

func (e *Extraction) issue(code, at, reason string) {
	e.Issues = append(e.Issues, Issue{Code: code, Pointer: at, Reason: reason})
}

func finish(e Extraction) Extraction {
	slices.SortFunc(e.Issues, func(a, b Issue) int {
		return cmp.Or(strings.Compare(a.Pointer, b.Pointer), strings.Compare(a.Code, b.Code), strings.Compare(a.Reason, b.Reason))
	})
	for _, issue := range e.Issues {
		if issue.Code != "plan_errored" {
			e.Policy = nil
			break
		}
	}
	return e
}

func decimal(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func object(v any, at string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, input.TypeError(at, "object", v)
	}
	return m, nil
}

func text(m map[string]any, key, base string) (string, error) {
	at := input.Pointer(base, key)
	s, ok := m[key].(string)
	if !ok {
		return "", input.TypeError(at, "nonempty string", m[key])
	}
	if s == "" {
		return "", fmt.Errorf("%s: string must not be empty", at)
	}
	return s, nil
}
