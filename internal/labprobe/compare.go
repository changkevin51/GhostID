package labprobe

import (
	"github.com/changkevin51/ghostid/internal/policy"
)

func compare(decision policy.Decision, observation string, qualified bool) Comparison {
	c := Comparison{Status: "inconclusive", ControlsValid: qualified, ProvenanceValid: qualified, Reasons: []string{}}
	if decision == policy.Indeterminate {
		c.Reasons = append(c.Reasons, "static_indeterminate")
		return c
	}
	if decision != policy.MatchesTrust && decision != policy.DoesNotMatchTrust {
		c.Reasons = append(c.Reasons, "static_decision_invalid")
		return c
	}
	if observation != "session_confirmed" && observation != "authorization_denied" {
		c.Reasons = append(c.Reasons, "observation_inconclusive")
		return c
	}
	if decision == policy.DoesNotMatchTrust && observation == "session_confirmed" || decision == policy.MatchesTrust && observation == "authorization_denied" {
		c.Status = "discrepancy"
		c.Reasons = append(c.Reasons, "prediction_observation_disagree")
		return c
	}
	if !qualified {
		c.Status = "pending_phase_validation"
		c.Reasons = append(c.Reasons, "closing_readback_required")
		return c
	}
	if observation == "session_confirmed" {
		c.Status = "admission_agreement"
	} else {
		c.Status = "nonadmission_consistent"
	}
	return c
}

func probeVerdict(p Probe, control bool) int {
	if p.Static == nil || p.ClaimedToken == nil || len(p.Attempts) == 0 {
		return 2
	}
	if p.Static.Row.Evaluation.Decision == policy.Indeterminate {
		return 2
	}
	last := p.Attempts[len(p.Attempts)-1]
	for _, a := range p.Attempts {
		if a.Reason == "token_file_cleanup" {
			return 3
		}
		if a.Observation == "protocol_error" {
			return 3
		}
		if compare(p.Static.Row.Evaluation.Decision, a.Observation, false).Status == "discrepancy" {
			return 1
		}
	}
	if last.Observation != "session_confirmed" && last.Observation != "authorization_denied" {
		return 2
	}
	if p.Case == "approved" && last.Observation != "session_confirmed" {
		return 1
	}
	if p.Case == "experimental" && !control {
		return 2
	}
	expected := "session_confirmed"
	if p.Case == "experimental" && p.Phase != "broad" {
		expected = "authorization_denied"
	}
	if last.Observation != expected {
		return 1
	}
	return 0
}
