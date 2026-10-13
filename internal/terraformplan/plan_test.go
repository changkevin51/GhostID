package terraformplan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

const (
	target       = "aws_iam_role.deploy"
	role         = "arn:aws:iam::123456789012:role/production-deploy"
	provider     = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	prod         = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	experimental = "repo:ghostid-lab/experimental:ref:refs/heads/main"
	policyAt     = "/resource_changes/0/change/after/assume_role_policy"
)

func read(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func record(t *testing.T, policyName string) map[string]any {
	return map[string]any{"address": target, "mode": "managed", "type": "aws_iam_role", "provider_name": awsProvider, "change": map[string]any{
		"actions": []any{"update"}, "before": map[string]any{"arn": role, "assume_role_policy": string(read(t, "policies", "prod-main.json"))},
		"after": map[string]any{"arn": role, "assume_role_policy": string(read(t, "policies", policyName))}, "after_unknown": map[string]any{}, "after_sensitive": map[string]any{},
	}}
}

func plan(entries ...any) map[string]any {
	return map[string]any{"format_version": "1.2", "terraform_version": "descriptive only", "resource_changes": entries}
}
func change(m map[string]any) map[string]any { return m["change"].(map[string]any) }
func after(m map[string]any) map[string]any  { return change(m)["after"].(map[string]any) }

func checked(t *testing.T, e Extraction) (Result, error) {
	t.Helper()
	c, err := check.ParseContract(read(t, "contracts", "prod-main.json"))
	if err != nil {
		t.Fatal(err)
	}
	ids, err := check.ParseCandidates(read(t, "candidates", "prod-and-experimental.json"))
	if err != nil {
		t.Fatal(err)
	}
	return Evaluate(e, c, ids, "plan.json")
}

func requireIssue(t *testing.T, e Extraction, code, pointer string) {
	t.Helper()
	if len(e.Issues) != 1 || e.Issues[0].Code != code || e.Issues[0].Pointer != pointer || e.Issues[0].Reason == "" {
		t.Fatalf("issues = %+v; want %s at %s", e.Issues, code, pointer)
	}
}

func TestProposedPolicies(t *testing.T) {
	for _, tc := range []struct {
		fixture, raw, status                      string
		counts                                    check.Counts
		rowStatus, decision, resolution, subValue string
	}{
		{"narrow.json", "prod-main.json", "no_violations_found", check.Counts{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, "not_admitted", "does_not_match_trust", "no_allow_match", prod},
		{"broad.json", "org-wildcard-stringlike.json", "violations_found", check.Counts{Checked: 2, ApprovedAccess: 1, Violations: 1}, "violation", "matches_trust", "allow_match", "repo:ghostid-lab/*:ref:refs/heads/main"},
		{"deny-corrected.json", "org-main-except-experimental.json", "no_violations_found", check.Counts{Checked: 2, ApprovedAccess: 1, NotAdmitted: 1}, "not_admitted", "does_not_match_trust", "explicit_deny", "repo:ghostid-lab/*:ref:refs/heads/main"},
		{"unsupported-policy.json", "stringnotlike.json", "indeterminate", check.Counts{Checked: 2, Indeterminate: 2}, "indeterminate", "indeterminate", "", prod},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			e, err := Parse(read(t, "plans", tc.fixture), target)
			if err != nil {
				t.Fatal(err)
			}
			if e.Policy == nil || len(e.Issues) != 0 || e.Source.ResourcePointer != "/resource_changes/0" || e.Source.PolicyPointer != policyAt {
				t.Fatalf("extraction = %+v", e)
			}
			st := e.Policy.Statements[0]
			if st.Provider != provider || st.Pointer != "/Statement/0" || st.Clauses[1].Values[0].Text != tc.subValue {
				t.Fatalf("selected policy literals = %+v", st)
			}
			r, err := checked(t, e)
			if err != nil {
				t.Fatal(err)
			}
			if string(r.Status) != tc.status || r.Check == nil || r.Check.Counts != tc.counts || r.Source.RoleBinding != "planned_arn_matched" || r.Version != 1 || r.Scope != "selected_resource" || r.RoleArn != role {
				t.Fatalf("result = %+v", r)
			}
			row := r.Check.Candidates[1]
			if row.Pointer != "/1" || row.Identity != (policy.Identity{ProviderArn: provider, Aud: "sts.amazonaws.com", Sub: experimental}) || row.Approved || string(row.Status) != tc.rowStatus || string(row.Evaluation.Decision) != tc.decision || string(row.Evaluation.Resolution) != tc.resolution {
				t.Fatalf("experimental row = %+v", row)
			}
			if tc.rowStatus == "violation" && !reflect.DeepEqual(row.Violation.AllowedBy, []string{"/Statement/0"}) {
				t.Fatal("Allow evidence lost")
			}
			if tc.resolution == "explicit_deny" && !reflect.DeepEqual(row.Evaluation.DeniedBy, []string{"/Statement/1"}) {
				t.Fatal("Deny evidence lost")
			}
			// Supplemental parity, after the independent status/count/literal assertions.
			p, err := policy.ParsePolicy(read(t, "policies", tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			c, _ := check.ParseContract(read(t, "contracts", "prod-main.json"))
			ids, _ := check.ParseCandidates(read(t, "candidates", "prod-and-experimental.json"))
			want := check.Evaluate(p, c, ids)
			if !reflect.DeepEqual(*r.Check, want) {
				t.Fatal("nested checker report differs from raw-policy checking")
			}
		})
	}
}

func TestAfterOnly(t *testing.T) {
	for _, tc := range []struct{ before, after, status string }{
		{"prod-main.json", "org-wildcard-stringlike.json", "violations_found"},
		{"org-wildcard-stringlike.json", "prod-main.json", "no_violations_found"},
	} {
		m := record(t, tc.after)
		change(m)["before"] = map[string]any{"arn": "arn:aws:iam::123456789012:role/wrong-before", "assume_role_policy": string(read(t, "policies", tc.before))}
		root := plan(m)
		root["prior_state"] = map[string]any{"arn": "wrong", "assume_role_policy": string(read(t, "policies", tc.before))}
		root["planned_values"] = map[string]any{"conflicting_policy": string(read(t, "policies", tc.before))}
		root["configuration"] = map[string]any{"expression": "never evaluated"}
		e, err := Parse(encode(t, root), target)
		if err != nil {
			t.Fatal(err)
		}
		r, err := checked(t, e)
		if err != nil || string(r.Status) != tc.status || r.Source.RoleBinding != "planned_arn_matched" {
			t.Fatalf("proposed result %s, error %v", r.Status, err)
		}
	}
}

func TestUnknownPolicy(t *testing.T) {
	for _, placeholder := range []any{string(read(t, "policies", "prod-main.json")), string(read(t, "policies", "org-wildcard-stringlike.json")), "not JSON", 42, nil, map[string]any{"unusable": true}} {
		m := record(t, "prod-main.json")
		after(m)["assume_role_policy"] = placeholder
		change(m)["after_unknown"] = map[string]any{"assume_role_policy": true}
		e, err := Parse(encode(t, plan(m)), target)
		if err != nil {
			t.Fatal(err)
		}
		requireIssue(t, e, "policy_unknown", "/resource_changes/0/change/after_unknown/assume_role_policy")
		r, err := checked(t, e)
		if err != nil || e.Policy != nil || r.Check != nil || r.Status != check.Indeterminate {
			t.Fatal("unknown policy became a checker result")
		}
	}
	for _, name := range []string{"unknown-policy.json", "unknown-policy-no-value.json"} {
		e, err := Parse(read(t, "plans", name), target)
		if err != nil {
			t.Fatal(err)
		}
		if name == "unknown-policy-no-value.json" && e.Source.PolicyPointer != "" {
			t.Fatal("missing policy pointer was fabricated")
		}
		r, err := checked(t, e)
		if err != nil || r.Check != nil || r.Status != check.Indeterminate {
			t.Fatal("before policy was reused")
		}
	}
}

func TestAvailabilityAndMetadata(t *testing.T) {
	for _, kind := range []string{"missing policy", "null policy", "missing after", "null after"} {
		m := record(t, "prod-main.json")
		switch kind {
		case "missing policy":
			delete(after(m), "assume_role_policy")
		case "null policy":
			after(m)["assume_role_policy"] = nil
		case "missing after":
			delete(change(m), "after")
		case "null after":
			change(m)["after"] = nil
		}
		e, err := Parse(encode(t, plan(m)), target)
		if err != nil {
			t.Fatal(err)
		}
		requireIssue(t, e, "policy_unavailable", policyAt)
		if e.Policy != nil {
			t.Fatal("unavailable policy became an empty policy")
		}
		if kind != "null policy" && e.Source.PolicyPointer != "" {
			t.Fatal("absent policy location fabricated")
		}
	}
	for _, key := range []string{"after_unknown", "after_sensitive"} {
		for _, marker := range []any{true, false, map[string]any{"arn": map[string]any{}}, map[string]any{"assume_role_policy": []any{true}}} {
			m := record(t, "prod-main.json")
			change(m)[key] = marker
			e, err := Parse(encode(t, plan(m)), target)
			if err != nil {
				t.Fatal(err)
			}
			if e.Policy != nil || len(e.Issues) != 1 || e.Issues[0].Code != "unsupported_metadata" {
				t.Fatalf("unsupported marker shape lost: %+v", e)
			}
		}
	}
	for _, kind := range []string{"absent", "empty", "false leaves", "unrelated unknown"} {
		m := record(t, "prod-main.json")
		switch kind {
		case "absent":
			delete(change(m), "after_unknown")
			delete(change(m), "after_sensitive")
		case "false leaves":
			change(m)["after_unknown"] = map[string]any{"arn": false, "assume_role_policy": false}
			change(m)["after_sensitive"] = map[string]any{"arn": false, "assume_role_policy": false}
		case "unrelated unknown":
			change(m)["after_unknown"] = map[string]any{"name": true, "tags": map[string]any{"x": true}}
			change(m)["after_sensitive"] = map[string]any{"unrelated": map[string]any{"secret": true}}
		}
		e, err := Parse(encode(t, plan(m)), target)
		if err != nil || e.Policy == nil || len(e.Issues) != 0 {
			t.Fatalf("known policy unavailable in %s: %+v %v", kind, e, err)
		}
	}
}

func TestBindingAndSensitiveValues(t *testing.T) {
	for _, kind := range []string{"missing", "null", "unknown with before", "unknown with placeholder"} {
		m := record(t, "org-wildcard-stringlike.json")
		switch kind {
		case "missing":
			delete(after(m), "arn")
		case "null":
			after(m)["arn"] = nil
		case "unknown with before":
			delete(after(m), "arn")
			change(m)["after_unknown"] = map[string]any{"arn": true}
		case "unknown with placeholder":
			after(m)["arn"] = "bad placeholder"
			change(m)["after_unknown"] = map[string]any{"arn": true}
		}
		e, err := Parse(encode(t, plan(m)), target)
		if err != nil {
			t.Fatal(err)
		}
		r, err := checked(t, e)
		if err != nil || r.Source.RoleBinding != "declared_role_only" || r.Status != check.ViolationsFound || len(r.Issues) != 0 {
			t.Fatalf("declared binding = %+v %v", r, err)
		}
	}
	for _, arn := range []string{"bad", "arn:aws:iam::123456789012:role/other", role + " ", "arn:aws:iam::210987654321:role/production-deploy"} {
		m := record(t, "prod-main.json")
		after(m)["arn"] = arn
		e, err := Parse(encode(t, plan(m)), target)
		if err != nil {
			t.Fatal(err)
		}
		_, err = checked(t, e)
		if err == nil || !strings.Contains(err.Error(), "/change/after/arn") {
			t.Fatal("known binding mismatch accepted")
		}
	}
	m := record(t, "prod-main.json")
	pathRole := "arn:aws:iam::123456789012:role/team/production-deploy"
	after(m)["arn"] = pathRole
	e, err := Parse(encode(t, plan(m)), target)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Evaluate(e, check.Contract{RoleArn: pathRole}, []check.Candidate{{Pointer: "/0", Identity: policy.Identity{ProviderArn: provider, Aud: "sts.amazonaws.com", Sub: prod}}}, "plan.json")
	if err != nil || r.Source.RoleBinding != "planned_arn_matched" {
		t.Fatal("role path not supported")
	}
	for _, tc := range []struct{ file, code, pointer string }{
		{"sensitive-policy.json", "sensitive_policy", "/resource_changes/0/change/after_sensitive/assume_role_policy"},
		{"sensitive-arn.json", "sensitive_role_arn", "/resource_changes/0/change/after_sensitive/arn"},
	} {
		e, err := Parse(read(t, "plans", tc.file), target)
		if err != nil {
			t.Fatal(err)
		}
		requireIssue(t, e, tc.code, tc.pointer)
		r, err := checked(t, e)
		if err != nil || r.Check != nil || r.Status != check.Indeterminate {
			t.Fatal("sensitive consumed value evaluated")
		}
		data := encode(t, r)
		if strings.Contains(string(data), "SENSITIVE-") {
			t.Fatal("sensitive content leaked")
		}
		if tc.code == "sensitive_role_arn" && r.Source.RoleBinding != "" {
			t.Fatal("sensitive ARN got a successful binding label")
		}
	}
}

func TestActions(t *testing.T) {
	for _, names := range [][]any{{"no-op"}, {"create"}, {"update"}, {"create", "delete"}, {"delete", "create"}} {
		m := record(t, "prod-main.json")
		change(m)["actions"] = names
		e, err := Parse(encode(t, plan(m)), target)
		if err != nil || e.Policy == nil || len(e.Issues) != 0 {
			t.Fatalf("supported action unavailable: %v %+v %v", names, e, err)
		}
	}
	for _, names := range [][]any{{"read"}, {"forget"}, {"update", "create"}, {"no-op", "no-op"}} {
		m := record(t, "prod-main.json")
		change(m)["actions"] = names
		e, err := Parse(encode(t, plan(m)), target)
		if err != nil {
			t.Fatal(err)
		}
		requireIssue(t, e, "unsupported_actions", "/resource_changes/0/change/actions")
		if e.Policy != nil {
			t.Fatal("unsupported action was evaluated")
		}
	}
	m := record(t, "prod-main.json")
	change(m)["actions"] = []any{"read"}
	after(m)["assume_role_policy"] = 42
	if _, err := Parse(encode(t, plan(m)), target); err == nil || !strings.Contains(err.Error(), policyAt) {
		t.Fatal("unsupported actions hid a known malformed consumed policy")
	}
}

func TestExactSelection(t *testing.T) {
	for _, address := range []string{target, "aws_iam_role.deploy[0]", `aws_iam_role.deploy["production"]`, `module.delivery[0].module.roles.aws_iam_role.deploy["production"]`, "module.café.aws_iam_role.deploy"} {
		m := record(t, "prod-main.json")
		m["address"] = address
		m["previous_address"] = "different"
		other := map[string]any{"address": "aws_iam_role.other", "change": 42, "mode": nil, "provider_name": false}
		e, err := Parse(encode(t, plan(other, m)), address)
		if err != nil || e.Policy == nil || e.Source.ResourcePointer != "/resource_changes/1" || e.Source.ResourceAddress != address {
			t.Fatalf("exact selection failed: %+v %v", e, err)
		}
		for _, wrong := range []string{address + " ", strings.ToUpper(address), "different"} {
			if _, err := Parse(encode(t, plan(m)), wrong); err == nil {
				t.Fatal("address was normalized or previous address selected")
			}
		}
	}
	for _, name := range []string{"multiple-resources.json", "deposed-current.json"} {
		e, err := Parse(read(t, "plans", name), target)
		if err != nil {
			t.Fatal(err)
		}
		r, err := checked(t, e)
		if err != nil || r.Status != check.NoViolations || e.Source.ResourcePointer != "/resource_changes/1" {
			t.Fatalf("selected first role or deposed object: %+v %v", r, err)
		}
	}
	m := record(t, "prod-main.json")
	deposed := record(t, "org-wildcard-stringlike.json")
	deposed["deposed"] = "old"
	e, err := Parse(encode(t, plan(m, deposed)), target)
	if err != nil || e.Source.ResourcePointer != "/resource_changes/0" {
		t.Fatal("current/deposed pair rejected")
	}
	if _, err := Parse(encode(t, plan(deposed)), target); err == nil {
		t.Fatal("deposed-only resource accepted")
	}
	if _, err := Parse(encode(t, plan(m, record(t, "prod-main.json"))), target); err == nil {
		t.Fatal("duplicate current target accepted")
	}
	deposed2 := record(t, "prod-main.json")
	deposed2["deposed"] = "old"
	if _, err := Parse(encode(t, plan(m, deposed, deposed2)), target); err == nil {
		t.Fatal("duplicate target/deposed identifier accepted")
	}
}

func TestVersionAndErroredPlan(t *testing.T) {
	for _, version := range []string{"1.0", "1.2", "1.99", "1.999999999999999999999999999999999"} {
		m := record(t, "prod-main.json")
		root := plan(m)
		root["format_version"] = version
		root["new_minor_property"] = []any{false, 123}
		root["complete"] = false
		root["applyable"] = false
		root["terraform_version"] = map[string]any{"not consumed": true}
		e, err := Parse(encode(t, root), target)
		if err != nil || e.Policy == nil || e.Source.FormatVersion != version {
			t.Fatalf("minor compatibility failed: %+v %v", e, err)
		}
		r, err := checked(t, e)
		if err != nil || r.Status != check.NoViolations {
			t.Fatal("Terraform complete/applyable used as a security verdict")
		}
	}
	for _, version := range []string{"0.1", "2.0", "999999999999999999999999999999.1"} {
		e, err := Parse(encode(t, map[string]any{"format_version": version, "resource_changes": false}), target)
		if err != nil {
			t.Fatal(err)
		}
		requireIssue(t, e, "unsupported_format_version", "/format_version")
		r, err := checked(t, e)
		if err != nil || r.Check != nil || r.Status != check.Indeterminate || r.Source.ResourcePointer != "" || r.Source.PolicyPointer != "" || r.Source.RoleBinding != "" {
			t.Fatal("unsupported major fabricated provenance or check")
		}
	}
	e, err := Parse(read(t, "plans", "errored-broad.json"), target)
	if err != nil {
		t.Fatal(err)
	}
	r, err := checked(t, e)
	if err != nil || r.Status != check.Indeterminate || r.Check == nil || r.Check.Status != check.ViolationsFound || r.Check.Counts != (check.Counts{Checked: 2, ApprovedAccess: 1, Violations: 1}) || r.Check.Candidates[1].Violation == nil {
		t.Fatal("errored plan discarded concrete violation")
	}
	requireIssue(t, e, "plan_errored", "/errored")
}

func TestMalformedConsumedFields(t *testing.T) {
	tests := []struct {
		name, pointer string
		modify        func(map[string]any, map[string]any)
	}{
		{"missing version", "/format_version", func(root, m map[string]any) { delete(root, "format_version") }},
		{"state-only", "/resource_changes", func(root, m map[string]any) { delete(root, "resource_changes"); root["values"] = map[string]any{} }},
		{"null resources", "/resource_changes", func(root, m map[string]any) { root["resource_changes"] = nil }},
		{"empty resources", "/resource_changes", func(root, m map[string]any) { root["resource_changes"] = []any{} }},
		{"later item", "/resource_changes/1", func(root, m map[string]any) { root["resource_changes"] = []any{m, nil} }},
		{"later address", "/resource_changes/1/address", func(root, m map[string]any) { root["resource_changes"] = []any{m, map[string]any{"address": false}} }},
		{"later deposed", "/resource_changes/1/deposed", func(root, m map[string]any) {
			root["resource_changes"] = []any{m, map[string]any{"address": "other", "deposed": nil}}
		}},
		{"missing mode", "/mode", func(root, m map[string]any) { delete(m, "mode") }},
		{"data target", "/mode", func(root, m map[string]any) { m["mode"] = "data" }},
		{"wrong type", "/type", func(root, m map[string]any) { m["type"] = "aws_s3_bucket" }},
		{"missing provider", "/provider_name", func(root, m map[string]any) { delete(m, "provider_name") }},
		{"bad change", "/change", func(root, m map[string]any) { m["change"] = nil }},
		{"delete only", "/actions", func(root, m map[string]any) { change(m)["actions"] = []any{"delete"} }},
		{"empty actions", "/actions", func(root, m map[string]any) { change(m)["actions"] = []any{} }},
		{"non-string action", "/actions/1", func(root, m map[string]any) { change(m)["actions"] = []any{"update", 42} }},
		{"empty action", "/actions/0", func(root, m map[string]any) { change(m)["actions"] = []any{""} }},
		{"bad after", "/after", func(root, m map[string]any) { change(m)["after"] = []any{} }},
		{"empty policy", policyAt, func(root, m map[string]any) { after(m)["assume_role_policy"] = "" }},
		{"malformed embedded JSON", policyAt, func(root, m map[string]any) { after(m)["assume_role_policy"] = "{" }},
		{"null metadata", "/after_unknown", func(root, m map[string]any) { change(m)["after_unknown"] = nil }},
		{"null consumed marker", "/after_sensitive/arn", func(root, m map[string]any) { change(m)["after_sensitive"] = map[string]any{"arn": nil} }},
	}
	for _, version := range []any{nil, 1, "", "1", "1.2.3", "1.x", "01.2", "1.02", " 1.2", "1.2 ", "-1.0", "1.+2", "１.2"} {
		value := version
		tests = append(tests, struct {
			name, pointer string
			modify        func(map[string]any, map[string]any)
		}{"bad version", "/format_version", func(root, m map[string]any) { root["format_version"] = value }})
	}
	for _, value := range []any{true, 42, map[string]any{}, []any{}} {
		v := value
		tests = append(tests, struct {
			name, pointer string
			modify        func(map[string]any, map[string]any)
		}{"wrong policy type", policyAt, func(root, m map[string]any) { after(m)["assume_role_policy"] = v }})
		tests = append(tests, struct {
			name, pointer string
			modify        func(map[string]any, map[string]any)
		}{"wrong ARN type", "/after/arn", func(root, m map[string]any) { after(m)["arn"] = v }})
	}
	for _, value := range []any{nil, 1, "true", []any{}} {
		v := value
		tests = append(tests, struct {
			name, pointer string
			modify        func(map[string]any, map[string]any)
		}{"wrong errored type", "/errored", func(root, m map[string]any) { root["errored"] = v }})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := record(t, "prod-main.json")
			root := plan(m)
			tc.modify(root, m)
			e, err := Parse(encode(t, root), target)
			if err == nil || !strings.Contains(err.Error(), tc.pointer) || !reflect.DeepEqual(e, Extraction{}) {
				t.Fatalf("wanted input error at %s with zero extraction: %+v %v", tc.pointer, e, err)
			}
		})
	}
	m := record(t, "prod-main.json")
	m["provider_name"] = "example.test/other/aws"
	m["change"] = nil
	e, err := Parse(encode(t, plan(m)), target)
	if err != nil {
		t.Fatal(err)
	}
	requireIssue(t, e, "unsupported_provider", "/resource_changes/0/provider_name")
	if e.Policy != nil || e.Source.PolicyPointer != "" {
		t.Fatal("foreign provider schema was interpreted")
	}
}

func TestStrictBothLayers(t *testing.T) {
	outerCases := [][]byte{[]byte(`{"format_version":"1.2","format_version":"1.2"}`), []byte(`{} {}`), []byte(`[]`), []byte(`null`), []byte(`{`), []byte("{\"ignored\":\"\xff\"}"), []byte(`{"ignored":"\ud800"}`), []byte(`{"ignored":"\ufffd"}`), []byte(`{"ignored":` + strings.Repeat("[", 65) + `0` + strings.Repeat("]", 65) + `}`)}
	for _, data := range outerCases {
		if _, err := Parse(data, target); err == nil {
			t.Fatalf("outer strict failure accepted: %q", data)
		}
	}
	for _, inner := range []string{`{"Version":"2012-10-17","Version":"2012-10-17"}`, `{} {}`, `[]`, `null`, `{`, `{"Version":"\ud800"}`, `{"Version":"\ufffd"}`, `{"ignored":` + strings.Repeat("[", 65) + `0` + strings.Repeat("]", 65) + `}`} {
		m := record(t, "prod-main.json")
		after(m)["assume_role_policy"] = inner
		if _, err := Parse(encode(t, plan(m)), target); err == nil {
			t.Fatalf("inner strict failure accepted: %q", inner)
		}
	}
	m := record(t, "prod-main.json")
	after(m)["assume_role_policy"] = "\xef\xbb\xbf" + after(m)["assume_role_policy"].(string)
	e, err := Parse(append([]byte("\xef\xbb\xbf"), encode(t, plan(m))...), target)
	if err != nil || e.Policy == nil {
		t.Fatal("BOM not accepted in both layers")
	}
}

func TestDeterminism(t *testing.T) {
	e, err := Parse(read(t, "plans", "errored-broad.json"), target)
	if err != nil {
		t.Fatal(err)
	}
	r, err := checked(t, e)
	if err != nil {
		t.Fatal(err)
	}
	want := string(encode(t, r))
	for i := 0; i < 50; i++ {
		again, err := checked(t, e)
		if err != nil || string(encode(t, again)) != want {
			t.Fatal("repeated envelope changed")
		}
	}
	var object any
	if err := json.Unmarshal(read(t, "plans", "errored-broad.json"), &object); err != nil {
		t.Fatal(err)
	}
	reordered, err := Parse(encode(t, object), target)
	if err != nil {
		t.Fatal(err)
	}
	again, err := checked(t, reordered)
	if err != nil || string(encode(t, again)) != want {
		t.Fatal("object key order changed envelope")
	}
	if r.Issues == nil {
		t.Fatal("issues must always be an array")
	}
}
