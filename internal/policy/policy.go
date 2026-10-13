package policy

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/changkevin51/ghostid/internal/input"
)

const (
	keyAud         = "token.actions.githubusercontent.com:aud"
	keySub         = "token.actions.githubusercontent.com:sub"
	assumeAction   = "sts:AssumeRoleWithWebIdentity"
	githubProvider = "oidc-provider/token.actions.githubusercontent.com"
	opEquals       = "StringEquals"
	opLike         = "StringLike"
	effectAllow    = "Allow"
	effectDeny     = "Deny"
)

var claimFields = map[string]string{keyAud: "aud", keySub: "sub"}

type Value struct {
	Text    string
	Pointer string
}

// Clause holds alternative policy values for one scalar aud or sub claim.
type Clause struct {
	Field    string
	Operator string
	Pointer  string
	Values   []Value
	Array    bool
}

type Statement struct {
	Pointer         string
	Effect          string
	Provider        string
	ProviderPointer string
	Clauses         []Clause
}

// Policy retains source statement/value order. Statements are meaningful only
// when Unsupported is empty; each statement's clauses are sorted by field/operator.
type Policy struct {
	Statements  []Statement
	Unsupported []Issue
}

// ParsePolicy validates the whole document against the supported subset.
// JSON-level failures and types IAM does not accept are errors; constructs
// that may be valid IAM but are outside the subset are recorded in Unsupported.
func ParsePolicy(data []byte) (Policy, error) {
	v, err := input.Decode(data)
	if err != nil {
		return Policy{}, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Policy{}, input.TypeError("", "object", v)
	}
	var c checker
	if err := c.root(m); err != nil {
		return Policy{}, err
	}
	sortIssues(c.p.Unsupported)
	for _, st := range c.p.Statements {
		slices.SortFunc(st.Clauses, func(a, b Clause) int {
			return cmp.Or(strings.Compare(a.Field, b.Field), strings.Compare(a.Operator, b.Operator))
		})
	}
	return c.p, nil
}

func sortIssues(issues []Issue) {
	slices.SortFunc(issues, func(a, b Issue) int {
		return cmp.Or(strings.Compare(a.Pointer, b.Pointer), strings.Compare(a.Reason, b.Reason))
	})
}

type checker struct{ p Policy }

func (c *checker) unsupported(at, format string, args ...any) {
	c.p.Unsupported = append(c.p.Unsupported, Issue{at, fmt.Sprintf(format, args...)})
}

func (c *checker) missing(m map[string]any, base string, keys ...string) {
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			c.unsupported(input.Pointer(base, k), "required %q is missing", k)
		}
	}
}

func (c *checker) root(m map[string]any) error {
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v, at := m[k], input.Pointer("", k)
		switch k {
		case "Version":
			s, ok := v.(string)
			if !ok {
				return input.TypeError(at, "string", v)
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
		return c.statement(s, "/Statement")
	case []any:
		if len(s) == 0 {
			c.unsupported("/Statement", "Statement must contain at least one statement")
		}
		for i, item := range s {
			at := input.Pointer("/Statement", strconv.Itoa(i))
			m, ok := item.(map[string]any)
			if !ok {
				return input.TypeError(at, "object", item)
			}
			if err := c.statement(m, at); err != nil {
				return err
			}
		}
	default:
		return input.TypeError("/Statement", "array or object", v)
	}
	return nil
}

func (c *checker) statement(m map[string]any, base string) error {
	st := Statement{Pointer: base}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v, at := m[k], input.Pointer(base, k)
		var err error
		switch k {
		case "Sid":
			if _, ok := v.(string); !ok {
				err = input.TypeError(at, "string", v)
			}
		case "Effect":
			s, ok := v.(string)
			if !ok {
				err = input.TypeError(at, "string", v)
			} else if s != effectAllow && s != effectDeny {
				c.unsupported(at, "Effect %q is not supported; only \"Allow\" or \"Deny\"", s)
			} else {
				st.Effect = s
			}
		case "Principal":
			err = c.principal(v, at, &st)
		case "Action":
			err = c.action(v, at)
		case "Condition":
			err = c.condition(v, at, &st)
		default:
			c.unsupported(at, "statement element %q is not supported", k)
		}
		if err != nil {
			return err
		}
	}
	c.missing(m, base, "Effect", "Principal", "Action", "Condition")
	c.p.Statements = append(c.p.Statements, st)
	return nil
}

func (c *checker) principal(v any, at string, st *Statement) error {
	switch p := v.(type) {
	case string:
		c.unsupported(at, "Principal string form %q is not supported", p)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(p)) {
			if k != "Federated" {
				c.unsupported(input.Pointer(at, k), "principal type %q is not supported", k)
				continue
			}
			if err := c.federated(p[k], input.Pointer(at, k), st); err != nil {
				return err
			}
		}
		c.missing(p, at, "Federated")
	default:
		return input.TypeError(at, "object or string", v)
	}
	return nil
}

// singleString normalizes only scalar and singleton string-array forms.
func (c *checker) singleString(v any, at string) (Value, bool, error) {
	switch s := v.(type) {
	case string:
		return Value{Text: s, Pointer: at}, true, nil
	case []any:
		if len(s) != 1 {
			c.unsupported(at, "array must contain exactly one string (found %d)", len(s))
			return Value{}, false, nil
		}
		itemAt := input.Pointer(at, "0")
		text, ok := s[0].(string)
		if !ok {
			return Value{}, false, input.TypeError(itemAt, "string", s[0])
		}
		return Value{Text: text, Pointer: itemAt}, true, nil
	default:
		return Value{}, false, input.TypeError(at, "string or array", v)
	}
}

func (c *checker) federated(v any, at string, st *Statement) error {
	f, ok, err := c.singleString(v, at)
	if err != nil || !ok {
		return err
	}
	if !IsGitHubProvider(f.Text) {
		c.unsupported(f.Pointer, "Federated %q is not a GitHub Actions OIDC provider ARN", f.Text)
	}
	st.Provider, st.ProviderPointer = f.Text, f.Pointer
	return nil
}

func (c *checker) action(v any, at string) error {
	a, ok, err := c.singleString(v, at)
	if err != nil || !ok {
		return err
	}
	if a.Text != assumeAction {
		c.unsupported(a.Pointer, "Action %q is not supported; only %q", a.Text, assumeAction)
	}
	return nil
}

func (c *checker) condition(v any, at string, st *Statement) error {
	m, ok := v.(map[string]any)
	if !ok {
		return input.TypeError(at, "object", v)
	}
	seen := make(map[string]bool)
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if k != opEquals && k != opLike {
			c.unsupported(input.Pointer(at, k), "condition operator %q is not supported", k)
			continue
		}
		if err := c.operator(k, m[k], input.Pointer(at, k), st, seen); err != nil {
			return err
		}
	}
	for _, k := range []string{keyAud, keySub} {
		if !seen[claimFields[k]] {
			c.unsupported(at, "required condition key %q is missing", k)
		}
	}
	return nil
}

func (c *checker) operator(op string, v any, at string, st *Statement, seen map[string]bool) error {
	m, ok := v.(map[string]any)
	if !ok {
		return input.TypeError(at, "object", v)
	}
	if len(m) == 0 {
		c.unsupported(at, "condition operator %q must contain at least one claim", op)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		field, ok := claimFields[k]
		if !ok {
			c.unsupported(input.Pointer(at, k), "condition key %q is not supported", k)
			continue
		}
		seen[field] = true
		clauseAt := input.Pointer(at, k)
		values, array, err := c.values(op, m[k], clauseAt)
		if err != nil {
			return err
		}
		st.Clauses = append(st.Clauses, Clause{Field: field, Operator: op, Pointer: clauseAt, Values: values, Array: array})
	}
	return nil
}

func (c *checker) values(op string, v any, at string) ([]Value, bool, error) {
	if items, ok := v.([]any); ok {
		if len(items) == 0 {
			c.unsupported(at, "condition value array must contain at least one string")
		}
		var values []Value
		for i, item := range items {
			value, supported, err := c.value(op, item, input.Pointer(at, strconv.Itoa(i)))
			if err != nil {
				return nil, true, err
			}
			if supported {
				values = append(values, value)
			}
		}
		return values, true, nil
	}
	value, supported, err := c.value(op, v, at)
	if err != nil || !supported {
		return nil, false, err
	}
	return []Value{value}, false, nil
}

func (c *checker) value(op string, v any, at string) (Value, bool, error) {
	switch s := v.(type) {
	case string:
		if strings.Contains(s, "${") {
			c.unsupported(at, "policy variables are not supported")
		} else if op == opLike && hasWildcard(s) && !isASCII(s) {
			c.unsupported(at, "StringLike wildcard matching requires an ASCII pattern")
		} else {
			return Value{Text: s, Pointer: at}, true, nil
		}
	case json.Number, bool:
		c.unsupported(at, "%s value is not supported; a single string is required", input.Kind(v))
	default:
		return Value{}, false, input.TypeError(at, "string", v)
	}
	return Value{}, false, nil
}

// IsGitHubProvider reports whether s is arn:<partition>:iam::<account>:oidc-provider/token.actions.githubusercontent.com.
func IsGitHubProvider(s string) bool {
	p := strings.Split(s, ":")
	return len(p) == 6 && p[0] == "arn" && p[1] != "" && p[2] == "iam" && p[3] == "" &&
		len(p[4]) == 12 && strings.Trim(p[4], "0123456789") == "" && p[5] == githubProvider
}
