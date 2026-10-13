package report

import (
	"encoding/json"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
	"github.com/changkevin51/ghostid/internal/terraformplan"
)

func planEnvelope(r check.Result) terraformplan.Result {
	return terraformplan.Result{Version: 1, Status: r.Status, Scope: "selected_resource", RoleArn: role, Source: terraformplan.Source{Kind: "terraform_plan", PlanPath: "plan with spaces.json", FormatVersion: "1.2", ResourceAddress: `module.roles.aws_iam_role.deploy["production"]`, ResourcePointer: "/resource_changes/1", PolicyPointer: "/resource_changes/1/change/after/assume_role_policy", RoleBinding: "planned_arn_matched"}, Issues: []terraformplan.Issue{}, Check: &r}
}

func TestPlanTextProvenanceAndIncomplete(t *testing.T) {
	p, checked := broad()
	r := planEnvelope(checked)
	r.Status = check.Indeterminate
	r.Issues = []terraformplan.Issue{{Code: "plan_errored", Pointer: "/errored", Reason: "synthetic diagnostic"}}
	data, err := PlanText(p, r, labels)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	contains(t, text, "GhostID check-plan\nstatus: indeterminate\nscope: selected_resource", `plan: "plan with spaces.json"`, `resource (requested): "module.roles.aws_iam_role.deploy[\"production\"]"`, `policy_pointer (outer plan attribute): "/resource_changes/1/change/after/assume_role_policy"`, "Selected-resource analysis incomplete; definite violations retained: 1.", `adapter issue: code="plan_errored" plan "/errored"`, "  GhostID check\n  status: violations_found", `candidate "/1": status=violation`, `allowed_by: policy "/Statement/0"`, "overall check-plan status: indeterminate\n")
	absent(t, text, "assume_role_policy/Statement", "PASS", "SAFE")
	// Even a clean nested check must not look like a clean overall command.
	p, checked = denied()
	r = planEnvelope(checked)
	r.Status = check.Indeterminate
	r.Issues = []terraformplan.Issue{{Code: "plan_errored", Pointer: "/errored", Reason: "synthetic"}}
	data, err = PlanText(p, r, labels)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, string(data), "status: indeterminate", "  status: no_violations_found", "overall check-plan status: indeterminate", `denied_by: policy "/Statement/1"`)
}

func TestPlanTextUnavailableAndEscaping(t *testing.T) {
	r := terraformplan.Result{Version: 1, Status: check.Indeterminate, Scope: "selected_resource", RoleArn: role, Source: terraformplan.Source{Kind: "terraform_plan", PlanPath: "plan\n\x1b[31m\u202e.json", FormatVersion: "2.0", ResourceAddress: "module.café[\"x\"]"}, Issues: []terraformplan.Issue{{Code: "unsupported_format_version", Pointer: "/format_version", Reason: "reason\n\t\u200b"}}}
	data, err := PlanText(policy.Policy{}, r, labels)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	contains(t, text, `plan: "plan\n\x1b[31m\u202e.json"`, `resource (requested): "module.caf\u00e9[\"x\"]"`, `reason="reason\n\t\u200b"`, "role_binding: unavailable", "candidate evaluation: unavailable (check=null)")
	absent(t, text, "resource_pointer", "policy_pointer", "counts:", "candidate \"", "resolution=", "allowed_by:", "denied_by:")
	for _, b := range data {
		if b >= 127 || (b < 32 && b != '\n') {
			t.Fatal("unsafe character in plan text")
		}
	}
}

func TestPlanTextBindingsAndDeterminism(t *testing.T) {
	p, checked := broad()
	r := planEnvelope(checked)
	r.Source.RoleBinding = "declared_role_only"
	data, err := PlanText(p, r, labels)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, string(data), "role_binding: declared_role_only", "final planned ARN/account is not established; no prior ARN fallback")
	before, _ := json.Marshal(r)
	for i := 0; i < 50; i++ {
		again, err := PlanText(p, r, labels)
		if err != nil || string(again) != string(data) {
			t.Fatal("repeated text changed")
		}
	}
	after, _ := json.Marshal(r)
	if string(before) != string(after) {
		t.Fatal("renderer modified envelope")
	}
}

func TestPlanTextInconsistency(t *testing.T) {
	for _, mutate := range []func(*terraformplan.Result){
		func(r *terraformplan.Result) { r.Version = 2 },
		func(r *terraformplan.Result) { r.Status = "bad\n" },
		func(r *terraformplan.Result) { r.Status = check.NoViolations },
		func(r *terraformplan.Result) { r.Source.PolicyPointer = "" },
		func(r *terraformplan.Result) { r.Source.ResourcePointer = "" },
		func(r *terraformplan.Result) { r.Source.RoleBinding = "bad\n" },
		func(r *terraformplan.Result) { r.Check.Candidates[1].Evaluation.Checks[2].Pointer = "/missing" },
	} {
		p, checked := broad()
		r := planEnvelope(checked)
		mutate(&r)
		data, err := PlanText(p, r, labels)
		if err == nil || data != nil {
			t.Fatalf("inconsistent report produced %q / %v", data, err)
		}
	}
	r := terraformplan.Result{Version: 1, Status: check.Indeterminate, Scope: "selected_resource", Source: terraformplan.Source{Kind: "terraform_plan"}}
	if data, err := PlanText(policy.Policy{}, r, labels); err == nil || data != nil {
		t.Fatal("missing evaluation and issues accepted")
	}
}
