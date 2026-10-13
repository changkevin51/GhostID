package report

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/diff"
	"github.com/changkevin51/ghostid/internal/policy"
)

// DiffText displays recorded transitions and each side's original checker evidence.
func DiffText(before, after policy.Policy, r diff.Result) ([]byte, error) {
	if err := diff.Validate(r); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "GhostID diff\nstatus: %s\nscope: supplied_candidates\nroleArn (declared): %s\n", r.Status, quote(r.RoleArn))
	fmt.Fprintf(&buf, "before_policy: %s\nafter_policy: %s\ncontract: %s\nidentities: %s\n", quote(r.Sources.BeforePolicy), quote(r.Sources.AfterPolicy), quote(r.Sources.Contract), quote(r.Sources.Identities))
	c := r.Counts
	fmt.Fprintf(&buf, "access counts: compared=%d access_added=%d access_removed=%d unchanged_admitted=%d unchanged_not_admitted=%d indeterminate=%d\n", c.Compared, c.AccessAdded, c.AccessRemoved, c.UnchangedAdmitted, c.UnchangedNotAdmitted, c.Indeterminate)
	fmt.Fprintf(&buf, "violation counts: new_violations=%d resolved_violations=%d persistent_violations=%d no_violation=%d indeterminate=%d\n", c.NewViolations, c.ResolvedViolations, c.PersistentViolations, c.NoViolation, c.Indeterminate)
	fmt.Fprintf(&buf, "before check: status=%s definite_violations=%d\nafter check: status=%s definite_violations=%d\n", r.Before.Status, r.Before.Counts.Violations, r.After.Status, r.After.Counts.Violations)
	switch r.Status {
	case diff.NewViolationsFound:
		fmt.Fprintf(&buf, "summary: New definite violations introduced among supplied candidates: %d.\n", c.NewViolations)
	case diff.NoNewViolations:
		buf.WriteString("summary: No new violations found among supplied candidates.\n")
	case diff.Indeterminate:
		fmt.Fprintf(&buf, "summary: Comparison incomplete; definite new violations found among supplied candidates: %d.\n", c.NewViolations)
	}
	buf.WriteString("regression note: Only new definite violations trigger exit 1; a no-new result does not establish after-policy compliance.\n")
	if r.After.Counts.Violations > 0 {
		fmt.Fprintf(&buf, "remaining violations: after=%d persistent=%d (persistent violations do not trigger diff exit 1).\n", r.After.Counts.Violations, c.PersistentViolations)
	}
	buf.WriteString("limits: Fixed contract and finite supplied candidates only; no global policy relationship or proof of token issuance, workflow reachability, attacker control, AWS role assumption or resource access.\n")
	buf.WriteString("role note: Both raw policies are user-declared for this role; AWS ownership is unverified.\n")
	buf.WriteString("references: candidate=identities; contract=contract; before policy=before_policy; after policy=after_policy.\nstrings: ASCII Go-quoted literals; escapes preserve original strings.\n")
	for i, row := range r.Changes {
		fmt.Fprintf(&buf, "\ncandidate %s: approved=%t access_change=%s violation_change=%s\n", quote(row.Pointer), row.Approved, row.AccessChange, row.ViolationChange)
		fmt.Fprintf(&buf, "  providerArn: %s\n  aud: %s\n  sub: %s\n", quote(row.Identity.ProviderArn), quote(row.Identity.Aud), quote(row.Identity.Sub))
		writeDiffSide(&buf, "before", r.Before.Candidates[i])
		writeDiffSide(&buf, "after", r.After.Candidates[i])
	}
	for _, side := range []struct {
		name, path string
		p          policy.Policy
		r          check.Result
	}{{"before", r.Sources.BeforePolicy, before, r.Before}, {"after", r.Sources.AfterPolicy, after, r.After}} {
		nested, err := CheckText(side.p, side.r, Sources{Policy: side.path, Contract: r.Sources.Contract, Identities: r.Sources.Identities})
		if err != nil {
			return nil, fmt.Errorf("%s evidence: %w", side.name, err)
		}
		fmt.Fprintf(&buf, "\n%s evidence (policy=%s; policy pointers refer only to %s_policy):\n", side.name, quote(side.path), side.name)
		for _, line := range strings.Split(strings.TrimSuffix(string(nested), "\n"), "\n") {
			if line == "" {
				buf.WriteByte('\n')
			} else {
				fmt.Fprintf(&buf, "  %s\n", line)
			}
		}
	}
	fmt.Fprintf(&buf, "overall diff status: %s\n", r.Status)
	return buf.Bytes(), nil
}

func writeDiffSide(buf *bytes.Buffer, name string, row check.CandidateResult) {
	fmt.Fprintf(buf, "  %s: status=%s decision=%s", name, row.Status, row.Evaluation.Decision)
	if row.Evaluation.Decision != policy.Indeterminate {
		fmt.Fprintf(buf, " resolution=%s", row.Evaluation.Resolution)
	}
	buf.WriteByte('\n')
}
