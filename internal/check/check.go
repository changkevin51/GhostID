package check

import "github.com/changkevin51/ghostid/internal/policy"

type Status string

const (
	NoViolations    Status = "no_violations_found"
	ViolationsFound Status = "violations_found"
	Indeterminate   Status = "indeterminate"
)

type CandidateStatus string

const (
	ApprovedAccess         CandidateStatus = "approved_access"
	ViolationFound         CandidateStatus = "violation"
	NotAdmitted            CandidateStatus = "not_admitted"
	CandidateIndeterminate CandidateStatus = "indeterminate"
)

type Counts struct {
	Checked        int `json:"checked"`
	ApprovedAccess int `json:"approved_access"`
	Violations     int `json:"violations"`
	NotAdmitted    int `json:"not_admitted"`
	Indeterminate  int `json:"indeterminate"`
}

type Violation struct {
	RoleArn         string   `json:"roleArn"`
	ContractPointer string   `json:"contract_pointer"`
	AllowedBy       []string `json:"allowed_by"`
	Reason          string   `json:"reason"`
}

type CandidateResult struct {
	Pointer    string          `json:"pointer"`
	Identity   policy.Identity `json:"identity"`
	Approved   bool            `json:"approved"`
	Status     CandidateStatus `json:"status"`
	Evaluation policy.Result   `json:"evaluation"`
	Violation  *Violation      `json:"violation,omitempty"`
}

type Result struct {
	Status     Status            `json:"status"`
	Scope      string            `json:"scope"`
	RoleArn    string            `json:"roleArn"`
	Counts     Counts            `json:"counts"`
	Candidates []CandidateResult `json:"candidates"`
}

// Evaluate checks parsed inputs after role binding and complete input validation.
func Evaluate(p policy.Policy, c Contract, candidates []Candidate) Result {
	approved := make(map[policy.Identity]bool, len(c.Approved))
	for _, id := range c.Approved {
		approved[id] = true
	}
	r := Result{Scope: "supplied_candidates", RoleArn: c.RoleArn}
	for _, candidate := range candidates {
		evaluation := policy.Evaluate(p, candidate.Identity)
		row := CandidateResult{Pointer: candidate.Pointer, Identity: candidate.Identity, Approved: approved[candidate.Identity], Evaluation: evaluation}
		switch evaluation.Decision {
		case policy.Indeterminate:
			row.Status = CandidateIndeterminate
			r.Counts.Indeterminate++
		case policy.DoesNotMatchTrust:
			row.Status = NotAdmitted
			r.Counts.NotAdmitted++
		case policy.MatchesTrust:
			if row.Approved {
				row.Status = ApprovedAccess
				r.Counts.ApprovedAccess++
			} else {
				row.Status = ViolationFound
				r.Counts.Violations++
				row.Violation = &Violation{RoleArn: c.RoleArn, ContractPointer: "/approvedIdentities", AllowedBy: matchingAllows(evaluation), Reason: "supplied identity is admitted by the supported trust policy but no approved full tuple matches (static analysis; not verified against AWS)"}
			}
		}
		r.Counts.Checked++
		r.Candidates = append(r.Candidates, row)
	}
	r.Status = resolve(r.Counts)
	return r
}

func resolve(counts Counts) Status {
	if counts.Indeterminate > 0 {
		return Indeterminate
	}
	if counts.Violations > 0 {
		return ViolationsFound
	}
	return NoViolations
}

func matchingAllows(r policy.Result) []string {
	if r.Statement != "" {
		return []string{r.Statement}
	}
	var pointers []string
	for _, st := range r.Statements {
		if st.Effect == "Allow" && st.Match {
			pointers = append(pointers, st.Statement)
		}
	}
	return pointers
}
