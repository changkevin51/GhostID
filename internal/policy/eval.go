package policy

import "strings"

type Decision string

const (
	MatchesTrust      Decision = "matches_trust"
	DoesNotMatchTrust Decision = "does_not_match_trust"
	Indeterminate     Decision = "indeterminate"
)

type Resolution string

const (
	AllowMatch   Resolution = "allow_match"
	ExplicitDeny Resolution = "explicit_deny"
	NoAllowMatch Resolution = "no_allow_match"
)

// Scope states what a Result covers: only the single supplied identity context.
const Scope = "supplied_identity"

type Issue struct {
	Pointer string `json:"pointer"`
	Reason  string `json:"reason"`
}

type AlternativeCheck struct {
	Pointer string `json:"pointer"`
	Match   bool   `json:"match"`
}

type Check struct {
	Field        string             `json:"field"`
	Operator     string             `json:"operator,omitempty"`
	Pointer      string             `json:"pointer"`
	Match        bool               `json:"match"`
	Alternatives []AlternativeCheck `json:"alternatives,omitempty"`
}

type StatementResult struct {
	Statement string  `json:"statement"`
	Effect    string  `json:"effect"`
	Match     bool    `json:"match"`
	Checks    []Check `json:"checks"`
}

type Result struct {
	Decision    Decision          `json:"decision"`
	Scope       string            `json:"scope"`
	Statement   string            `json:"statement,omitempty"`
	Reason      string            `json:"reason"`
	Checks      []Check           `json:"checks,omitempty"`
	Statements  []StatementResult `json:"statements,omitempty"`
	Unsupported []Issue           `json:"unsupported,omitempty"`
	Resolution  Resolution        `json:"resolution,omitempty"`
	Effect      string            `json:"effect,omitempty"`
	DeniedBy    []string          `json:"denied_by,omitempty"`
}

// Evaluate compares id against p. It makes a trust decision only when p is
// entirely within the supported subset.
func Evaluate(p Policy, id Identity) Result {
	r := Result{Scope: Scope}
	if len(p.Statements) == 1 {
		r.Statement = p.Statements[0].Pointer
	}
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
	var reports []StatementResult
	var allows, denies []string
	for _, st := range p.Statements {
		report := checkStatement(st, id)
		reports = append(reports, report)
		if report.Match {
			if report.Effect == effectDeny {
				denies = append(denies, report.Statement)
			} else if report.Effect == effectAllow {
				allows = append(allows, report.Statement)
			}
		}
	}
	r.Decision, r.Resolution = resolve(allows, denies)
	r.DeniedBy = denies
	r.Reason = "supplied context does not match any supported Allow statement (trust-policy match only; not verified against AWS)"
	if len(reports) == 1 {
		r.Checks = reports[0].Checks
		r.Effect = reports[0].Effect
		if r.Effect == effectAllow {
			r.Reason = singleReason(r.Checks)
		}
	} else {
		r.Statements = reports
		if r.Resolution == AllowMatch {
			r.Reason = "supplied context matches Allow statement(s): " + strings.Join(allows, ", ") + " (trust-policy match only; not verified against AWS)"
		}
	}
	if r.Resolution == ExplicitDeny {
		r.Reason = "supplied context is denied by matching Deny statement(s): " + strings.Join(denies, ", ") + " (trust-policy match only; not verified against AWS)"
	}
	return r
}

// resolve runs after complete support checks and statement evidence collection.
func resolve(allows, denies []string) (Decision, Resolution) {
	if len(denies) > 0 {
		return DoesNotMatchTrust, ExplicitDeny
	}
	if len(allows) > 0 {
		return MatchesTrust, AllowMatch
	}
	return DoesNotMatchTrust, NoAllowMatch
}

func checkStatement(st Statement, id Identity) StatementResult {
	provider := Check{Field: "providerArn", Pointer: st.ProviderPointer, Match: id.ProviderArn == st.Provider}
	r := StatementResult{Statement: st.Pointer, Effect: st.Effect, Match: provider.Match, Checks: []Check{provider}}
	for _, cl := range st.Clauses {
		check := checkClause(cl, claim(id, cl.Field))
		r.Checks = append(r.Checks, check)
		r.Match = r.Match && check.Match
	}
	return r
}

func checkClause(cl Clause, supplied string) Check {
	r := Check{Field: cl.Field, Operator: cl.Operator, Pointer: cl.Pointer}
	for _, value := range cl.Values {
		match := satisfies(cl.Operator, value.Text, supplied)
		r.Match = r.Match || match
		if cl.Array {
			r.Alternatives = append(r.Alternatives, AlternativeCheck{Pointer: value.Pointer, Match: match})
		}
	}
	return r
}

func singleReason(checks []Check) string {
	var diff []string
	for _, c := range checks {
		if !c.Match {
			name := c.Field
			if c.Operator != "" {
				name += " " + c.Operator
			}
			diff = append(diff, name)
		}
	}
	if len(diff) > 0 {
		return "supplied context differs from the statement in: " + strings.Join(diff, ", ")
	}
	return "supplied providerArn equals the statement's Federated principal and every aud/sub clause matches (trust-policy match only; not verified against AWS)"
}

// contextIssues validates the wildcard boundary before any comparison so a
// provider or condition mismatch cannot hide an unsupported supplied value.
func contextIssues(p Policy, id Identity) []Issue {
	var issues []Issue
	for _, st := range p.Statements {
		for _, cl := range st.Clauses {
			if cl.Operator != opLike || isASCII(claim(id, cl.Field)) {
				continue
			}
			for _, value := range cl.Values {
				if hasWildcard(value.Text) {
					issues = append(issues, Issue{Pointer: value.Pointer, Reason: "StringLike wildcard matching requires an ASCII supplied " + cl.Field + " value"})
				}
			}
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

func satisfies(op, pattern, supplied string) bool {
	if op == opLike {
		return like(pattern, supplied)
	}
	return pattern == supplied
}
