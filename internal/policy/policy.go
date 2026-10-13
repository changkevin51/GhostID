package policy

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

const (
	keyAud         = "token.actions.githubusercontent.com:aud"
	keySub         = "token.actions.githubusercontent.com:sub"
	assumeAction   = "sts:AssumeRoleWithWebIdentity"
	githubProvider = "oidc-provider/token.actions.githubusercontent.com"
	opEquals       = "StringEquals"
	opLike         = "StringLike"
)

var claimFields = map[string]string{keyAud: "aud", keySub: "sub"}

// Clause is one scalar condition on a supplied aud or sub claim.
type Clause struct {
	Field    string
	Operator string
	Value    string
	Pointer  string
}

// Policy is a trust policy reduced to the supported subset. Provider and
// Clauses are meaningful only when Unsupported is empty. Clauses are sorted
// by field, then operator.
type Policy struct {
	Statement   string
	Provider    string
	Clauses     []Clause
	Unsupported []Issue
}

// ParsePolicy validates the whole document against the supported subset.
// JSON-level failures and types IAM does not accept are errors; constructs
// that may be valid IAM but are outside the subset are recorded in Unsupported.
func ParsePolicy(data []byte) (Policy, error) {
	v, err := decode(data)
	if err != nil {
		return Policy{}, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Policy{}, typeErr("", "object", v)
	}
	c := checker{seen: make(map[string]bool)}
	if err := c.root(m); err != nil {
		return Policy{}, err
	}
	sortIssues(c.p.Unsupported)
	slices.SortFunc(c.p.Clauses, func(a, b Clause) int {
		return cmp.Or(strings.Compare(a.Field, b.Field), strings.Compare(a.Operator, b.Operator))
	})
	return c.p, nil
}

func sortIssues(issues []Issue) {
	slices.SortFunc(issues, func(a, b Issue) int {
		return cmp.Or(strings.Compare(a.Pointer, b.Pointer), strings.Compare(a.Reason, b.Reason))
	})
}

type checker struct {
	p    Policy
	seen map[string]bool
}

func (c *checker) unsupported(at, format string, args ...any) {
	c.p.Unsupported = append(c.p.Unsupported, Issue{at, fmt.Sprintf(format, args...)})
}

func (c *checker) missing(m map[string]any, base string, keys ...string) {
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			c.unsupported(ptr(base, k), "required %q is missing", k)
		}
	}
}

func (c *checker) root(m map[string]any) error {
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v, at := m[k], ptr("", k)
		switch k {
		case "Version":
			s, ok := v.(string)
			if !ok {
				return typeErr(at, "string", v)
			}
			if s != "2012-10-17" {
				c.unsupported(at, "Version %q is not supported; only \"2012-10-17\"", s)
			}
		case "Statement":
			if err := c.statements(v); err != nil {
				return err
			}
		default:
			c.unsupported(at, "policy element %q is not supported", k)
		}
	}
	c.missing(m, "", "Version", "Statement")
	return nil
}

func (c *checker) statements(v any) error {
	switch s := v.(type) {
	case map[string]any:
		c.unsupported("/Statement", "single-object Statement form is not supported; use an array with one statement")
	case []any:
		if len(s) != 1 {
			c.unsupported("/Statement", "Statement must contain exactly one statement (found %d)", len(s))
			return nil
		}
		m, ok := s[0].(map[string]any)
		if !ok {
			return typeErr("/Statement/0", "object", s[0])
		}
		c.p.Statement = "/Statement/0"
		return c.statement(m)
	default:
		return typeErr("/Statement", "array or object", v)
	}
	return nil
}

func (c *checker) statement(m map[string]any) error {
	base := c.p.Statement
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v, at := m[k], ptr(base, k)
		var err error
		switch k {
		case "Sid":
			if _, ok := v.(string); !ok {
				err = typeErr(at, "string", v)
			}
		case "Effect":
			s, ok := v.(string)
			if !ok {
				err = typeErr(at, "string", v)
			} else if s != "Allow" {
				c.unsupported(at, "Effect %q is not supported; only \"Allow\"", s)
			}
		case "Principal":
			err = c.principal(v, at)
		case "Action":
			err = c.action(v, at)
		case "Condition":
			err = c.condition(v, at)
		default:
			c.unsupported(at, "statement element %q is not supported", k)
		}
		if err != nil {
			return err
		}
	}
	c.missing(m, base, "Effect", "Principal", "Action", "Condition")
	return nil
}

func (c *checker) principal(v any, at string) error {
	switch p := v.(type) {
	case string:
		c.unsupported(at, "Principal string form %q is not supported", p)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(p)) {
			if k != "Federated" {
				c.unsupported(ptr(at, k), "principal type %q is not supported", k)
				continue
			}
			if err := c.federated(p[k], ptr(at, k)); err != nil {
				return err
			}
		}
		c.missing(p, at, "Federated")
	default:
		return typeErr(at, "object or string", v)
	}
	return nil
}

func (c *checker) federated(v any, at string) error {
	switch f := v.(type) {
	case string:
		if !isGitHubProvider(f) {
			c.unsupported(at, "Federated %q is not a GitHub Actions OIDC provider ARN", f)
		}
		c.p.Provider = f
	case []any:
		c.unsupported(at, "array form is not supported; a single string is required")
	default:
		return typeErr(at, "string or array", v)
	}
	return nil
}

func (c *checker) action(v any, at string) error {
	switch a := v.(type) {
	case string:
		if a != assumeAction {
			c.unsupported(at, "Action %q is not supported; only %q", a, assumeAction)
		}
	case []any:
		c.unsupported(at, "array form is not supported; a single string is required")
	default:
		return typeErr(at, "string or array", v)
	}
	return nil
}

func (c *checker) condition(v any, at string) error {
	m, ok := v.(map[string]any)
	if !ok {
		return typeErr(at, "object", v)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if k != opEquals && k != opLike {
			c.unsupported(ptr(at, k), "condition operator %q is not supported", k)
			continue
		}
		if err := c.operator(k, m[k], ptr(at, k)); err != nil {
			return err
		}
	}
	for _, k := range []string{keyAud, keySub} {
		if !c.seen[claimFields[k]] {
			c.unsupported(at, "required condition key %q is missing", k)
		}
	}
	return nil
}

func (c *checker) operator(op string, v any, at string) error {
	m, ok := v.(map[string]any)
	if !ok {
		return typeErr(at, "object", v)
	}
	if len(m) == 0 {
		c.unsupported(at, "condition operator %q must contain at least one claim", op)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		field, ok := claimFields[k]
		if !ok {
			c.unsupported(ptr(at, k), "condition key %q is not supported", k)
			continue
		}
		c.seen[field] = true
		if err := c.value(op, field, m[k], ptr(at, k)); err != nil {
			return err
		}
	}
	return nil
}

func (c *checker) value(op, field string, v any, at string) error {
	switch s := v.(type) {
	case string:
		if strings.Contains(s, "${") {
			c.unsupported(at, "policy variables are not supported")
		} else if op == opLike && hasWildcard(s) && !isASCII(s) {
			c.unsupported(at, "StringLike wildcard matching requires an ASCII pattern")
		} else {
			c.p.Clauses = append(c.p.Clauses, Clause{Field: field, Operator: op, Value: s, Pointer: at})
		}
	case []any, json.Number, bool:
		c.unsupported(at, "%s value is not supported; a single string is required", kind(v))
	default:
		return typeErr(at, "string", v)
	}
	return nil
}

// isGitHubProvider reports whether s is arn:<partition>:iam::<account>:oidc-provider/token.actions.githubusercontent.com.
func isGitHubProvider(s string) bool {
	p := strings.Split(s, ":")
	return len(p) == 6 && p[0] == "arn" && p[1] != "" && p[2] == "iam" && p[3] == "" &&
		len(p[4]) == 12 && strings.Trim(p[4], "0123456789") == "" && p[5] == githubProvider
}
