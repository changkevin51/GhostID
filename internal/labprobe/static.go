package labprobe

import (
	"bytes"
	"context"
	"strconv"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
	"github.com/changkevin51/ghostid/internal/report"
)

func validateCheck(r check.Result, ids []check.Candidate, e Experiment, exit int) error {
	if r.Scope != "supplied_candidates" || r.RoleArn != e.Target.RoleArn || len(r.Candidates) != len(ids) {
		return fail("static_alignment", 3)
	}
	counts := check.Counts{}
	status := check.NoViolations
	for i, row := range r.Candidates {
		if row.Pointer != "/"+strconv.Itoa(i) || row.Pointer != ids[i].Pointer || row.Identity != ids[i].Identity || row.Evaluation.Scope != policy.Scope {
			return fail("static_alignment", 3)
		}
		v := row.Evaluation
		switch v.Decision {
		case policy.MatchesTrust:
			if v.Resolution != policy.AllowMatch || len(v.Unsupported) != 0 || len(v.DeniedBy) != 0 {
				return fail("static_resolution", 3)
			}
			if row.Approved {
				if row.Status != check.ApprovedAccess || row.Violation != nil {
					return fail("static_status", 3)
				}
				counts.ApprovedAccess++
			} else {
				if row.Status != check.ViolationFound || row.Violation == nil || row.Violation.RoleArn != r.RoleArn || row.Violation.ContractPointer != "/approvedIdentities" || len(row.Violation.AllowedBy) == 0 {
					return fail("static_status", 3)
				}
				counts.Violations++
			}
		case policy.DoesNotMatchTrust:
			if (v.Resolution != policy.NoAllowMatch && v.Resolution != policy.ExplicitDeny) || (v.Resolution == policy.ExplicitDeny) != (len(v.DeniedBy) > 0) || len(v.Unsupported) != 0 || row.Status != check.NotAdmitted || row.Violation != nil {
				return fail("static_resolution", 3)
			}
			counts.NotAdmitted++
		case policy.Indeterminate:
			if row.Status != check.CandidateIndeterminate || row.Violation != nil || len(v.Unsupported) == 0 || v.Resolution != "" || v.Effect != "" || len(v.Checks) != 0 || len(v.Statements) != 0 || len(v.DeniedBy) != 0 {
				return fail("static_resolution", 3)
			}
			counts.Indeterminate++
		default:
			return fail("static_decision", 3)
		}
		counts.Checked++
	}
	code := 0
	if counts.Violations > 0 {
		status = check.ViolationsFound
		code = 1
	}
	if counts.Indeterminate > 0 {
		status = check.Indeterminate
		code = 2
	}
	if counts != r.Counts || r.Status != status || exit != code {
		return fail("static_counts", 3)
	}
	return nil
}

func staticCheck(ctx context.Context, run runner, binary, home string, e Experiment, files map[string][]byte) (check.Result, []byte, []byte, int, error) {
	var result check.Result
	for _, name := range []string{"policy.json", "contract.json", "candidates.json"} {
		if err := put(home, name, files[name]); err != nil {
			return result, nil, nil, 3, err
		}
	}
	args := []string{"check", "--policy", "policy.json", "--contract", "contract.json", "--identities", "candidates.json", "--role", e.Target.RoleArn, "--format"}
	j := run(ctx, binary, append(append([]string{}, args...), "json"), isolatedEnv(home))
	t := run(ctx, binary, append(append([]string{}, args...), "text"), isolatedEnv(home))
	if j.err != nil {
		return result, nil, nil, 3, j.err
	}
	if t.err != nil {
		return result, nil, nil, 3, t.err
	}
	if j.exit == nil || t.exit == nil || *j.exit != *t.exit || *j.exit < 0 || *j.exit > 2 || len(j.errs) != 0 || len(t.errs) != 0 {
		return result, nil, nil, 3, fail("static_protocol", 3)
	}
	if err := strict(j.out, &result); err != nil {
		return result, nil, nil, 3, err
	}
	ids, err := check.ParseCandidates(files["candidates.json"])
	if err != nil {
		return result, nil, nil, 3, fail("candidate_input", 3)
	}
	if err := validateCheck(result, ids, e, *j.exit); err != nil {
		return result, nil, nil, 3, err
	}
	if err := validateText(result, files["policy.json"], t.out); err != nil {
		return result, nil, nil, 3, err
	}
	if len(t.out) == 0 || t.out[len(t.out)-1] != '\n' {
		return result, nil, nil, 3, fail("static_text_protocol", 3)
	}
	for _, c := range t.out {
		if c > 127 || c == '\r' {
			return result, nil, nil, 3, fail("static_text_protocol", 3)
		}
	}
	return result, j.out, t.out, *j.exit, nil
}

func validateText(r check.Result, pb, tb []byte) error {
	p, err := policy.ParsePolicy(pb)
	if err != nil {
		return fail("static_policy", 3)
	}
	b, err := report.CheckText(p, r, report.Sources{Policy: "policy.json", Contract: "contract.json", Identities: "candidates.json"})
	if err != nil || !bytes.Equal(b, tb) {
		return fail("static_evidence_protocol", 3)
	}
	return nil
}
