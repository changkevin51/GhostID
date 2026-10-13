package policy

import "strings"

type Decision string

const (
	MatchesTrust      Decision = "matches_trust"
	DoesNotMatchTrust Decision = "does_not_match_trust"
	Indeterminate     Decision = "indeterminate"
)

// Scope states what a Result covers: only the single supplied identity context.
const Scope = "supplied_identity"

type Issue struct {
	Pointer string `json:"pointer"`
	Reason  string `json:"reason"`
}

type Check struct {
	Field   string `json:"field"`
	Pointer string `json:"pointer"`
	Match   bool   `json:"match"`
}

type Result struct {
	Decision    Decision `json:"decision"`
	Scope       string   `json:"scope"`
	Statement   string   `json:"statement,omitempty"`
	Reason      string   `json:"reason"`
	Checks      []Check  `json:"checks,omitempty"`
	Unsupported []Issue  `json:"unsupported,omitempty"`
}

// Evaluate compares id against p. It makes a trust decision only when p is
// entirely within the supported subset.
func Evaluate(p Policy, id Identity) Result {
	r := Result{Scope: Scope, Statement: p.Statement}
	if len(p.Unsupported) > 0 {
		r.Decision = Indeterminate
		r.Reason = "policy uses constructs outside the supported subset; no trust decision was made"
		r.Unsupported = p.Unsupported
		return r
	}
	cond := p.Statement + "/Condition/StringEquals/"
	r.Checks = []Check{
		{"providerArn", p.Statement + "/Principal/Federated", id.ProviderArn == p.Provider},
		{"aud", cond + keyAud, id.Aud == p.Aud},
		{"sub", cond + keySub, id.Sub == p.Sub},
	}
	var diff []string
	for _, c := range r.Checks {
		if !c.Match {
			diff = append(diff, c.Field)
		}
	}
	if len(diff) > 0 {
		r.Decision = DoesNotMatchTrust
		r.Reason = "supplied context differs from the statement in: " + strings.Join(diff, ", ")
		return r
	}
	r.Decision = MatchesTrust
	r.Reason = "supplied providerArn, aud, and sub exactly equal the statement's Federated principal and StringEquals values (trust-policy match only; not verified against AWS)"
	return r
}
