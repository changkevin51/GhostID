package labprobe

import (
	"fmt"
	"html"
	"strconv"
	"strings"
)

func quoted(s string) string {
	return html.EscapeString(strings.ReplaceAll(strconv.QuoteToASCII(s), "`", "&#96;"))
}

func probeSummary(p Probe) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "GhostID lab case %s / %s\n\nExperiment: %s\n\nLab exit: %d. Comparison: %s.\n\n", quoted(p.Phase), quoted(p.Case), quoted(p.Experiment), p.Exit, quoted(p.Comparison.Status))
	b.WriteString("Case observations only. Closing readback, all six cases and verified cleanup are required for live verification.\n\n")
	if p.Static != nil {
		fmt.Fprintf(&b, "Static check: %s, exit %d. Candidate: %s.\n\n", p.Static.CheckStatus, p.Static.Exit, quoted(p.Static.Row.Pointer))
	}
	for _, a := range p.Attempts {
		fmt.Fprintf(&b, "Attempt %d: %s. Credentials issued: %t.\n\n", a.Number, quoted(a.Observation), a.CredentialsIssued)
	}
	if p.Static != nil && !p.Static.Row.Approved {
		for _, a := range p.Attempts {
			if a.Observation == "session_confirmed" {
				b.WriteString("**Confirmed outside-contract role assumption in a controlled repository. This finding remains even when the experiment behaves as expected.**\n\n")
				break
			}
		}
	}
	fmt.Fprintf(&b, "Source revision: %s. GhostID SHA-256: %s.\n\n", quoted(p.Provenance.SourceRevision), quoted(p.Provenance.GhostIDDigest))
	b.WriteString("Role assumption and session identity only; no resource-access or exhaustive-policy claim. Full sanitized evidence is in probe.json.\n")
	return []byte(b.String())
}

func suiteSummary(s Suite) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "GhostID controlled lab experiment\n\nExperiment: %s\n\nStatus: %s. Completion: %s. Lab exit: %d.\n\n", quoted(s.Experiment), s.Status, s.Completion, s.Exit)
	fmt.Fprintf(&b, "Required cases: %d. Observed: %d. Not run: %d. Agreements: %d. Discrepancies: %d. Inconclusive: %d.\n\n", s.Counts.Required, s.Counts.Observed, s.Counts.NotRun, s.Counts.Agreements, s.Counts.Discrepancies, s.Counts.Inconclusive)
	fmt.Fprintf(&b, "Confirmed outside-contract assumptions: %d. Cleanup: %s.\n\n", s.Counts.OutsideContract, s.Cleanup)
	if s.Counts.OutsideContract > 0 {
		b.WriteString("**The broad-policy outside-contract role assumption remains a finding. Expected experiment behavior does not establish policy compliance.**\n\n")
	}
	for _, c := range s.Cases {
		fmt.Fprintf(&b, "%s / %s: %s.\n\n", c.Phase, c.Case, c.Comparison.Status)
	}
	if s.SessionsExpire != nil {
		fmt.Fprintf(&b, "Latest observed session expiration: %s. Trust restoration does not claim issued sessions were revoked.\n\n", quoted(s.SessionsExpire.UTC().Format("2006-01-02T15:04:05Z")))
	}
	for _, code := range s.Errors {
		fmt.Fprintf(&b, "Collection issue: %s.\n\n", quoted(code))
	}
	b.WriteString("Controlled repositories, fixed intent and selected observations only. No resource access, third-party attacker control or exhaustive correctness claim.\n")
	out := []byte(b.String())
	if len(out) > 8192 {
		return []byte("GhostID lab collection incomplete; see full experiment.json. Summary size exceeded.\n")
	}
	return out
}

func snapshotSummary(s Snapshot) []byte {
	return []byte(fmt.Sprintf("GhostID lab readback\n\nExperiment: %s. Phase: %s. Capture: %s.\n\nRole: %s. RoleId: %s.\n\nCaptured: %s. Policy SHA-256: %s.\n\nSelected operator readback only; policy propagation for every STS endpoint is not certified.\n", quoted(s.Experiment), quoted(s.Phase), quoted(s.Capture), quoted(s.Role.Arn), quoted(s.Role.ID), quoted(s.Captured.Format("2006-01-02T15:04:05Z")), quoted(s.PolicyHash)))
}
