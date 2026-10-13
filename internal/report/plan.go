package report

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
	"github.com/changkevin51/ghostid/internal/terraformplan"
)

func PlanText(p policy.Policy, r terraformplan.Result, sources Sources) ([]byte, error) {
	if r.Version != 1 || r.Scope != "selected_resource" || r.Source.Kind != "terraform_plan" {
		return nil, fmt.Errorf("inconsistent plan report version/scope/source")
	}
	switch r.Status {
	case check.NoViolations, check.ViolationsFound, check.Indeterminate:
	default:
		return nil, fmt.Errorf("unexpected plan status %s", quote(string(r.Status)))
	}
	if (len(r.Issues) > 0 || r.Check == nil || (r.Check != nil && r.Check.Status == check.Indeterminate)) && r.Status != check.Indeterminate {
		return nil, fmt.Errorf("incomplete plan report has definitive status")
	}
	if r.Check == nil && len(r.Issues) == 0 {
		return nil, fmt.Errorf("unavailable evaluation lacks adapter issues")
	}
	expected := check.Indeterminate
	if r.Check != nil && len(r.Issues) == 0 {
		expected = r.Check.Status
	}
	if r.Status != expected {
		return nil, fmt.Errorf("overall plan status contradicts nested completeness")
	}
	if r.Source.RoleBinding != "" && r.Source.ResourcePointer == "" {
		return nil, fmt.Errorf("role binding lacks selected-resource provenance")
	}
	if r.Check != nil && (r.Check.RoleArn != r.RoleArn || r.Source.PolicyPointer == "" || r.Source.ResourcePointer == "") {
		return nil, fmt.Errorf("nested check lacks consistent role/policy provenance")
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "GhostID check-plan\nstatus: %s\nscope: selected_resource\nroleArn (declared): %s\n", r.Status, quote(r.RoleArn))
	fmt.Fprintf(&buf, "plan: %s\nformat_version: %s\nresource (requested): %s\n", quote(r.Source.PlanPath), quote(r.Source.FormatVersion), quote(r.Source.ResourceAddress))
	if r.Source.ResourcePointer != "" {
		fmt.Fprintf(&buf, "resource_pointer (outer plan): %s\n", quote(r.Source.ResourcePointer))
	}
	if r.Source.PolicyPointer != "" {
		fmt.Fprintf(&buf, "policy_pointer (outer plan attribute): %s\n", quote(r.Source.PolicyPointer))
	}
	switch r.Source.RoleBinding {
	case "planned_arn_matched":
		buf.WriteString("role_binding: planned_arn_matched (planned ARN equals the declared contract role; deployed ownership unverified)\n")
	case "declared_role_only":
		buf.WriteString("role_binding: declared_role_only (final planned ARN/account is not established; no prior ARN fallback)\n")
	case "":
		buf.WriteString("role_binding: unavailable\n")
	default:
		return nil, fmt.Errorf("unexpected role binding %s", quote(r.Source.RoleBinding))
	}
	if r.Status == check.Indeterminate {
		if r.Check == nil {
			buf.WriteString("summary: Selected-resource analysis incomplete; candidate evaluation unavailable.\n")
		} else {
			fmt.Fprintf(&buf, "summary: Selected-resource analysis incomplete; definite violations retained: %d.\n", r.Check.Counts.Violations)
		}
	} else if r.Status == check.ViolationsFound {
		buf.WriteString("summary: Concrete static counterexamples found for the selected proposed role.\n")
	} else {
		buf.WriteString("summary: No violations found among supplied candidates for the selected proposed role.\n")
	}
	buf.WriteString("limits: One selected proposed resource and finite supplied candidates only; no whole-plan, deployment, token issuance, reachability or verified AWS-access conclusion.\n")
	for _, issue := range r.Issues {
		fmt.Fprintf(&buf, "adapter issue: code=%s plan %s reason=%s\n", quote(issue.Code), quote(issue.Pointer), quote(issue.Reason))
	}
	if r.Check == nil {
		buf.WriteString("candidate evaluation: unavailable (check=null); no candidate counts or trust decisions were produced.\n")
	} else {
		buf.WriteString("references: policy pointers below refer to the DECODED JSON string at policy_pointer, not traversable child pointers in the outer plan. Contract and candidate pointers retain their own input files.\n")
		sources.Policy = "decoded assume_role_policy JSON"
		nested, err := CheckText(p, *r.Check, sources)
		if err != nil {
			return nil, err
		}
		buf.WriteString("\nnested check (candidate evaluation only; overall check-plan status remains above):\n")
		for _, line := range strings.Split(strings.TrimSuffix(string(nested), "\n"), "\n") {
			fmt.Fprintf(&buf, "  %s\n", line)
		}
	}
	fmt.Fprintf(&buf, "overall check-plan status: %s\n", r.Status)
	return buf.Bytes(), nil
}
