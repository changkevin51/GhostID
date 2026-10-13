package report

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

type Sources struct {
	Policy     string
	Contract   string
	Identities string
}

// CheckText renders a parsed policy and its recorded checker result without evaluation.
func CheckText(p policy.Policy, r check.Result, sources Sources) ([]byte, error) {
	if r.Scope != "supplied_candidates" {
		return nil, fmt.Errorf("unexpected check scope %s", quote(r.Scope))
	}
	var summary string
	switch r.Status {
	case check.NoViolations:
		summary = "No violations found among supplied candidates."
	case check.ViolationsFound:
		summary = fmt.Sprintf("Concrete static counterexamples to the supplied approval contract: %d.", r.Counts.Violations)
	case check.Indeterminate:
		summary = fmt.Sprintf("Analysis incomplete; definite violations found among supplied candidates: %d.", r.Counts.Violations)
	default:
		return nil, fmt.Errorf("unexpected check status %s", quote(string(r.Status)))
	}
	statements := make(map[string]policy.Statement, len(p.Statements))
	for _, st := range p.Statements {
		if _, exists := statements[st.Pointer]; exists || st.Pointer == "" {
			return nil, fmt.Errorf("invalid or duplicate statement pointer %s", quote(st.Pointer))
		}
		statements[st.Pointer] = st
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "GhostID check\nstatus: %s\nscope: supplied_candidates\nroleArn (declared): %s\n", r.Status, quote(r.RoleArn))
	fmt.Fprintf(&buf, "policy: %s\ncontract: %s\nidentities: %s\n", quote(sources.Policy), quote(sources.Contract), quote(sources.Identities))
	fmt.Fprintf(&buf, "counts: checked=%d approved_access=%d violations=%d not_admitted=%d indeterminate=%d\n", r.Counts.Checked, r.Counts.ApprovedAccess, r.Counts.Violations, r.Counts.NotAdmitted, r.Counts.Indeterminate)
	fmt.Fprintf(&buf, "summary: %s\n", summary)
	buf.WriteString("limits: Static, finite-candidate analysis; no proof of token issuance, workflow reachability, attacker control, AWS role assumption or resource access.\n")
	buf.WriteString("role note: The declared role is a user-supplied label; policy ownership in AWS is unverified.\n")
	buf.WriteString("references: candidate=identities; contract=contract; policy=policy.\nstrings: ASCII Go-quoted literals; escapes preserve original strings.\n")
	for _, row := range r.Candidates {
		buf.WriteByte('\n')
		if err := renderRow(&buf, statements, row, r.RoleArn); err != nil {
			return nil, fmt.Errorf("candidate %s: %w", quote(row.Pointer), err)
		}
	}
	return buf.Bytes(), nil
}

func quote(s string) string { return strconv.QuoteToASCII(s) }

func renderRow(buf *bytes.Buffer, statements map[string]policy.Statement, row check.CandidateResult, role string) error {
	e := row.Evaluation
	if err := validateRow(row); err != nil {
		return err
	}
	fmt.Fprintf(buf, "candidate %s: status=%s approved=%t decision=%s", quote(row.Pointer), row.Status, row.Approved, e.Decision)
	if e.Decision != policy.Indeterminate {
		fmt.Fprintf(buf, " resolution=%s", e.Resolution)
	}
	fmt.Fprintf(buf, "\n  providerArn: %s\n  aud: %s\n  sub: %s\n", quote(row.Identity.ProviderArn), quote(row.Identity.Aud), quote(row.Identity.Sub))
	if row.Status == check.CandidateIndeterminate {
		buf.WriteString("  analysis: Incomplete; no trust admission or nonadmission decision was made.\n")
		for _, issue := range e.Unsupported {
			fmt.Fprintf(buf, "  unsupported: policy %s reason=%s\n", quote(issue.Pointer), quote(issue.Reason))
		}
		return nil
	}
	reports, err := statementReports(e)
	if err != nil {
		return err
	}
	allows, denies := matching(reports, "Allow"), matching(reports, "Deny")
	if !slices.Equal(e.DeniedBy, denies) {
		return fmt.Errorf("denied_by does not identify every recorded matching Deny")
	}
	if (e.Resolution == policy.AllowMatch && (len(allows) == 0 || len(denies) != 0)) || (e.Resolution == policy.NoAllowMatch && (len(allows) != 0 || len(denies) != 0)) {
		return fmt.Errorf("resolution contradicts recorded statement applicability")
	}
	if row.Status == check.ViolationFound {
		v := row.Violation
		if v.RoleArn != role || v.ContractPointer == "" || len(v.AllowedBy) == 0 || !slices.Equal(v.AllowedBy, allows) || len(denies) != 0 {
			return fmt.Errorf("inconsistent violation role, contract reference or allowed_by evidence")
		}
		buf.WriteString("  finding: Concrete static counterexample to the supplied approval contract.\n")
		fmt.Fprintf(buf, "  roleArn (declared): %s\n  contract %s: No exact approved providerArn AND aud AND sub tuple matched.\n", quote(v.RoleArn), quote(v.ContractPointer))
		writePointers(buf, "allowed_by", v.AllowedBy, false)
		for _, at := range v.AllowedBy {
			if err := renderStatement(buf, statements, reports, at, "Allow"); err != nil {
				return err
			}
		}
		buf.WriteString("  deny precedence: allow_match confirms no matching Deny overrides admission.\n")
	} else if e.Resolution == policy.ExplicitDeny {
		if len(e.DeniedBy) == 0 {
			return fmt.Errorf("explicit denial has no responsible Deny evidence")
		}
		for _, at := range allows {
			if st, ok := statements[at]; !ok || st.Effect != "Allow" {
				return fmt.Errorf("overridden Allow %s cannot be resolved", quote(at))
			}
		}
		writePointers(buf, "denied_by", e.DeniedBy, false)
		writePointers(buf, "overridden_allows", allows, true)
		for _, at := range e.DeniedBy {
			if err := renderStatement(buf, statements, reports, at, "Deny"); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRow(row check.CandidateResult) error {
	e := row.Evaluation
	if e.Scope != policy.Scope {
		return fmt.Errorf("unexpected evaluation scope %s", quote(e.Scope))
	}
	switch row.Status {
	case check.ApprovedAccess:
		if !row.Approved || e.Decision != policy.MatchesTrust || row.Violation != nil {
			return fmt.Errorf("inconsistent approved_access row")
		}
	case check.ViolationFound:
		if row.Approved || e.Decision != policy.MatchesTrust || row.Violation == nil {
			return fmt.Errorf("inconsistent violation row")
		}
	case check.NotAdmitted:
		if e.Decision != policy.DoesNotMatchTrust || row.Violation != nil {
			return fmt.Errorf("inconsistent not_admitted row")
		}
	case check.CandidateIndeterminate:
		if e.Decision != policy.Indeterminate || row.Violation != nil || len(e.Unsupported) == 0 || e.Resolution != "" || e.Effect != "" || len(e.Checks) != 0 || len(e.Statements) != 0 || len(e.DeniedBy) != 0 {
			return fmt.Errorf("inconsistent indeterminate evidence")
		}
		return nil
	default:
		return fmt.Errorf("unexpected candidate status %s", quote(string(row.Status)))
	}
	if len(e.Unsupported) != 0 {
		return fmt.Errorf("supported row contains unsupported issues")
	}
	switch e.Resolution {
	case policy.AllowMatch:
		if e.Decision != policy.MatchesTrust {
			return fmt.Errorf("allow_match has inconsistent decision")
		}
	case policy.ExplicitDeny, policy.NoAllowMatch:
		if e.Decision != policy.DoesNotMatchTrust {
			return fmt.Errorf("negative resolution has inconsistent decision")
		}
	default:
		return fmt.Errorf("unexpected resolution %s", quote(string(e.Resolution)))
	}
	return nil
}

func statementReports(e policy.Result) ([]policy.StatementResult, error) {
	var reports []policy.StatementResult
	if e.Statement != "" {
		if len(e.Statements) != 0 || len(e.Checks) == 0 || (e.Effect == "Allow" && e.Resolution == policy.ExplicitDeny) || (e.Effect == "Deny" && e.Resolution == policy.AllowMatch) {
			return nil, fmt.Errorf("inconsistent flat statement evidence")
		}
		reports = []policy.StatementResult{{Statement: e.Statement, Effect: e.Effect, Match: e.Resolution != policy.NoAllowMatch, Checks: e.Checks}}
	} else {
		if len(e.Checks) != 0 || e.Effect != "" || len(e.Statements) == 0 {
			return nil, fmt.Errorf("inconsistent grouped statement evidence")
		}
		reports = e.Statements
	}
	seen := make(map[string]bool, len(reports))
	for _, st := range reports {
		if st.Effect != "Allow" && st.Effect != "Deny" {
			return nil, fmt.Errorf("unexpected statement effect %s", quote(st.Effect))
		}
		if st.Statement == "" || seen[st.Statement] {
			return nil, fmt.Errorf("invalid or duplicate recorded statement %s", quote(st.Statement))
		}
		seen[st.Statement] = true
	}
	return reports, nil
}

func matching(reports []policy.StatementResult, effect string) []string {
	var pointers []string
	for _, st := range reports {
		if st.Effect == effect && st.Match {
			pointers = append(pointers, st.Statement)
		}
	}
	return pointers
}

func writePointers(buf *bytes.Buffer, label string, pointers []string, applicable bool) {
	fmt.Fprintf(buf, "  %s: ", label)
	if len(pointers) == 0 {
		buf.WriteString("none recorded.")
	}
	for i, at := range pointers {
		if i > 0 {
			buf.WriteString(", ")
		}
		fmt.Fprintf(buf, "policy %s", quote(at))
		if applicable {
			buf.WriteString(" (effect=Allow match=true)")
		}
	}
	buf.WriteByte('\n')
}
