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
	Field    string `json:"field"`
	Operator string `json:"operator,omitempty"`
	Pointer  string `json:"pointer"`
	Match    bool   `json:"match"`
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
	if issues := contextIssues(p, id); len(issues) > 0 {
		r.Decision = Indeterminate
		r.Reason = "StringLike wildcard matching requires ASCII patterns and supplied values; no trust decision was made"
		r.Unsupported = issues
		return r
	}
	r.Checks = []Check{
		{Field: "providerArn", Pointer: p.Statement + "/Principal/Federated", Match: id.ProviderArn == p.Provider},
	}
	for _, cl := range p.Clauses {
		r.Checks = append(r.Checks, Check{
			Field: cl.Field, Operator: cl.Operator, Pointer: cl.Pointer,
			Match: satisfies(cl, claim(id, cl.Field)),
		})
	}
	var diff []string
	for _, c := range r.Checks {
		if !c.Match {
			name := c.Field
			if c.Operator != "" {
				name += " " + c.Operator
			}
			diff = append(diff, name)
		}
	}
	if len(diff) > 0 {
		r.Decision = DoesNotMatchTrust
		r.Reason = "supplied context differs from the statement in: " + strings.Join(diff, ", ")
		return r
	}
	r.Decision = MatchesTrust
	r.Reason = "supplied providerArn equals the statement's Federated principal and every aud/sub clause matches (trust-policy match only; not verified against AWS)"
	return r
}

// contextIssues validates the wildcard boundary before any comparison so a
// provider or condition mismatch cannot hide an unsupported supplied value.
func contextIssues(p Policy, id Identity) []Issue {
	var issues []Issue
	for _, cl := range p.Clauses {
		if cl.Operator == opLike && hasWildcard(cl.Value) && !isASCII(claim(id, cl.Field)) {
			issues = append(issues, Issue{Pointer: cl.Pointer, Reason: "StringLike wildcard matching requires an ASCII supplied " + cl.Field + " value"})
		}
	}
	sortIssues(issues)
	return issues
}

func claim(id Identity, field string) string {
	if field == "aud" {
		return id.Aud
	}
	return id.Sub
}

func satisfies(cl Clause, v string) bool {
	if cl.Operator == opLike {
		return like(cl.Value, v)
	}
	return cl.Value == v
}
