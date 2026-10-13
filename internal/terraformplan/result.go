package terraformplan

import (
	"fmt"

	"github.com/changkevin51/ghostid/internal/check"
)

type Result struct {
	Version int           `json:"version"`
	Status  check.Status  `json:"status"`
	Scope   string        `json:"scope"`
	RoleArn string        `json:"roleArn"`
	Source  Source        `json:"source"`
	Issues  []Issue       `json:"issues"`
	Check   *check.Result `json:"check"`
}

// Evaluate receives completely parsed contract/candidates after declared-role binding.
func Evaluate(e Extraction, c check.Contract, candidates []check.Candidate, planPath string) (Result, error) {
	if err := check.BindRole(c, c.RoleArn); err != nil {
		return Result{}, err
	}
	r := Result{Version: 1, Scope: "selected_resource", RoleArn: c.RoleArn, Source: e.Source, Issues: append([]Issue{}, e.Issues...), Status: check.Indeterminate}
	r.Source.PlanPath = planPath
	if e.Bindable {
		if e.ARN != "" {
			if err := check.BindRole(c, e.ARN); err != nil {
				return Result{}, fmt.Errorf("%s/change/after/arn: planned ARN must be valid and equal the declared contract role", e.Source.ResourcePointer)
			}
			r.Source.RoleBinding = "planned_arn_matched"
		} else {
			r.Source.RoleBinding = "declared_role_only"
		}
	}
	if e.Policy != nil {
		checked := check.Evaluate(*e.Policy, c, candidates)
		r.Check = &checked
		if len(r.Issues) == 0 {
			r.Status = checked.Status
		}
	}
	return r, nil
}
