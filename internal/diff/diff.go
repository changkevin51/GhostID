package diff

import (
	"fmt"
	"strconv"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

type Status string

const (
	NoNewViolations    Status = "no_new_violations_found"
	NewViolationsFound Status = "new_violations_found"
	Indeterminate      Status = "indeterminate"
)

type AccessChange string

const (
	AccessAdded          AccessChange = "access_added"
	AccessRemoved        AccessChange = "access_removed"
	UnchangedAdmitted    AccessChange = "unchanged_admitted"
	UnchangedNotAdmitted AccessChange = "unchanged_not_admitted"
	AccessIndeterminate  AccessChange = "indeterminate"
)

type ViolationChange string

const (
	NewViolation           ViolationChange = "new_violation"
	ResolvedViolation      ViolationChange = "resolved_violation"
	PersistentViolation    ViolationChange = "persistent_violation"
	NoViolation            ViolationChange = "no_violation"
	ViolationIndeterminate ViolationChange = "indeterminate"
)

type Sources struct {
	BeforePolicy string `json:"before_policy"`
	AfterPolicy  string `json:"after_policy"`
	Contract     string `json:"contract"`
	Identities   string `json:"identities"`
}

type Counts struct {
	Compared             int `json:"compared"`
	AccessAdded          int `json:"access_added"`
	AccessRemoved        int `json:"access_removed"`
	UnchangedAdmitted    int `json:"unchanged_admitted"`
	UnchangedNotAdmitted int `json:"unchanged_not_admitted"`
	Indeterminate        int `json:"indeterminate"`
	NewViolations        int `json:"new_violations"`
	ResolvedViolations   int `json:"resolved_violations"`
	PersistentViolations int `json:"persistent_violations"`
	NoViolation          int `json:"no_violation"`
}

type Change struct {
	Pointer         string          `json:"pointer"`
	Identity        policy.Identity `json:"identity"`
	Approved        bool            `json:"approved"`
	AccessChange    AccessChange    `json:"access_change"`
	ViolationChange ViolationChange `json:"violation_change"`
}

type Result struct {
	Version int          `json:"version"`
	Status  Status       `json:"status"`
	Scope   string       `json:"scope"`
	RoleArn string       `json:"roleArn"`
	Sources Sources      `json:"sources"`
	Counts  Counts       `json:"counts"`
	Before  check.Result `json:"before"`
	After   check.Result `json:"after"`
	Changes []Change     `json:"changes"`
}

// Evaluate receives completely parsed inputs after declared-role binding.
func Evaluate(before, after policy.Policy, c check.Contract, candidates []check.Candidate, sources Sources) (Result, error) {
	if len(candidates) == 0 {
		return Result{}, fmt.Errorf("candidate array must not be empty")
	}
	if err := check.BindRole(c, c.RoleArn); err != nil {
		return Result{}, err
	}
	b := check.Evaluate(before, c, candidates)
	a := check.Evaluate(after, c, candidates)
	return compare(b, a, candidates, sources)
}

func compare(before, after check.Result, candidates []check.Candidate, sources Sources) (Result, error) {
	if len(candidates) == 0 || len(before.Candidates) != len(candidates) || len(after.Candidates) != len(candidates) {
		return Result{}, fmt.Errorf("checker rows do not align with supplied candidates")
	}
	r := Result{Version: 1, Scope: "supplied_candidates", RoleArn: before.RoleArn, Sources: sources, Before: before, After: after}
	for i, candidate := range candidates {
		b, a := before.Candidates[i], after.Candidates[i]
		if b.Pointer != candidate.Pointer || a.Pointer != candidate.Pointer || b.Identity != candidate.Identity || a.Identity != candidate.Identity {
			return Result{}, fmt.Errorf("candidate %d: checker identity or pointer differs from supplied occurrence", i)
		}
		access, violation := classify(b, a)
		change := Change{Pointer: candidate.Pointer, Identity: candidate.Identity, Approved: b.Approved, AccessChange: access, ViolationChange: violation}
		r.Changes = append(r.Changes, change)
		count(&r.Counts, change)
	}
	r.Status = resolve(r.Counts)
	if err := Validate(r); err != nil {
		return Result{}, err
	}
	return r, nil
}

func classify(before, after check.CandidateResult) (AccessChange, ViolationChange) {
	if before.Evaluation.Decision == policy.Indeterminate || after.Evaluation.Decision == policy.Indeterminate {
		return AccessIndeterminate, ViolationIndeterminate
	}
	access := UnchangedNotAdmitted
	b, a := before.Evaluation.Decision == policy.MatchesTrust, after.Evaluation.Decision == policy.MatchesTrust
	switch {
	case !b && a:
		access = AccessAdded
	case b && !a:
		access = AccessRemoved
	case b && a:
		access = UnchangedAdmitted
	}
	violation := NoViolation
	switch {
	case before.Status == check.NotAdmitted && after.Status == check.ViolationFound:
		violation = NewViolation
	case before.Status == check.ViolationFound && after.Status == check.NotAdmitted:
		violation = ResolvedViolation
	case before.Status == check.ViolationFound && after.Status == check.ViolationFound:
		violation = PersistentViolation
	}
	return access, violation
}

func count(c *Counts, row Change) {
	c.Compared++
	switch row.AccessChange {
	case AccessAdded:
		c.AccessAdded++
	case AccessRemoved:
		c.AccessRemoved++
	case UnchangedAdmitted:
		c.UnchangedAdmitted++
	case UnchangedNotAdmitted:
		c.UnchangedNotAdmitted++
	case AccessIndeterminate:
		c.Indeterminate++
	}
	switch row.ViolationChange {
	case NewViolation:
		c.NewViolations++
	case ResolvedViolation:
		c.ResolvedViolations++
	case PersistentViolation:
		c.PersistentViolations++
	case NoViolation:
		c.NoViolation++
	}
}

func resolve(c Counts) Status {
	if c.Indeterminate > 0 {
		return Indeterminate
	}
	if c.NewViolations > 0 {
		return NewViolationsFound
	}
	return NoNewViolations
}

// Validate checks recorded alignment and classifications, without matching policies.
func Validate(r Result) error {
	if r.Version != 1 || r.Scope != "supplied_candidates" || r.RoleArn == "" {
		return fmt.Errorf("inconsistent comparison version, scope or role")
	}
	if len(r.Changes) == 0 || len(r.Before.Candidates) != len(r.Changes) || len(r.After.Candidates) != len(r.Changes) {
		return fmt.Errorf("comparison rows do not align with both checker results")
	}
	for _, side := range []struct {
		name string
		r    check.Result
	}{{"before", r.Before}, {"after", r.After}} {
		if err := validateCheck(side.r, r.RoleArn); err != nil {
			return fmt.Errorf("%s: %w", side.name, err)
		}
	}
	var counts Counts
	for i, change := range r.Changes {
		b, a := r.Before.Candidates[i], r.After.Candidates[i]
		at := "/" + strconv.Itoa(i)
		if change.Pointer != at || b.Pointer != at || a.Pointer != at || change.Identity != b.Identity || change.Identity != a.Identity {
			return fmt.Errorf("candidate %d: misaligned pointers or full identities", i)
		}
		if change.Approved != b.Approved || change.Approved != a.Approved {
			return fmt.Errorf("candidate %d: inconsistent fixed approval membership", i)
		}
		access, violation := classify(b, a)
		if change.AccessChange != access || change.ViolationChange != violation {
			return fmt.Errorf("candidate %d: inconsistent transition classifications", i)
		}
		count(&counts, change)
	}
	if r.Counts != counts || r.Status != resolve(counts) {
		return fmt.Errorf("comparison counts or status contradict recorded transitions")
	}
	return nil
}

func validateCheck(r check.Result, role string) error {
	if r.Scope != "supplied_candidates" || r.RoleArn != role {
		return fmt.Errorf("checker scope or bound role differs")
	}
	var counts check.Counts
	for i, row := range r.Candidates {
		if err := validateCandidate(row, role); err != nil {
			return fmt.Errorf("candidate %d: %w", i, err)
		}
		counts.Checked++
		switch row.Status {
		case check.ApprovedAccess:
			counts.ApprovedAccess++
		case check.ViolationFound:
			counts.Violations++
		case check.NotAdmitted:
			counts.NotAdmitted++
		case check.CandidateIndeterminate:
			counts.Indeterminate++
		}
	}
	status := check.NoViolations
	if counts.Indeterminate > 0 {
		status = check.Indeterminate
	} else if counts.Violations > 0 {
		status = check.ViolationsFound
	}
	if r.Counts != counts || r.Status != status {
		return fmt.Errorf("checker counts or status contradict recorded rows")
	}
	return nil
}

func validateCandidate(row check.CandidateResult, role string) error {
	e := row.Evaluation
	if row.Identity.ProviderArn == "" || row.Identity.Aud == "" || row.Identity.Sub == "" || e.Scope != policy.Scope {
		return fmt.Errorf("invalid recorded identity or evaluation scope")
	}
	status := check.NotAdmitted
	switch e.Decision {
	case policy.Indeterminate:
		status = check.CandidateIndeterminate
		if len(e.Unsupported) == 0 || e.Resolution != "" || e.Effect != "" || len(e.Checks) != 0 || len(e.Statements) != 0 || len(e.DeniedBy) != 0 {
			return fmt.Errorf("inconsistent indeterminate evidence")
		}
	case policy.MatchesTrust:
		status = check.ViolationFound
		if row.Approved {
			status = check.ApprovedAccess
		}
		if e.Resolution != policy.AllowMatch || len(e.Unsupported) != 0 || len(e.DeniedBy) != 0 {
			return fmt.Errorf("inconsistent admission resolution")
		}
	case policy.DoesNotMatchTrust:
		if len(e.Unsupported) != 0 || (e.Resolution != policy.ExplicitDeny && e.Resolution != policy.NoAllowMatch) {
			return fmt.Errorf("inconsistent nonadmission resolution")
		}
		if (e.Resolution == policy.ExplicitDeny) != (len(e.DeniedBy) > 0) {
			return fmt.Errorf("nonadmission resolution contradicts denied_by")
		}
	default:
		return fmt.Errorf("unknown recorded policy decision")
	}
	if row.Status != status {
		return fmt.Errorf("candidate status contradicts decision or approval")
	}
	if status == check.ViolationFound {
		if row.Violation == nil || row.Violation.RoleArn != role || row.Violation.ContractPointer != "/approvedIdentities" || len(row.Violation.AllowedBy) == 0 {
			return fmt.Errorf("inconsistent recorded violation")
		}
	} else if row.Violation != nil {
		return fmt.Errorf("nonviolation contains violation evidence")
	}
	return nil
}
