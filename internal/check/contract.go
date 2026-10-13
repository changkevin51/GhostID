package check

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/changkevin51/ghostid/internal/input"
	"github.com/changkevin51/ghostid/internal/policy"
)

type Contract struct {
	RoleArn  string
	Approved []policy.Identity
}

type Candidate struct {
	Pointer  string
	Identity policy.Identity
}

func ParseContract(data []byte) (Contract, error) {
	v, err := input.Decode(data)
	if err != nil {
		return Contract{}, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Contract{}, input.TypeError("", "object", v)
	}
	var c Contract
	for _, k := range slices.Sorted(maps.Keys(m)) {
		at := input.Pointer("", k)
		switch k {
		case "version":
			n, ok := m[k].(json.Number)
			if !ok {
				return Contract{}, input.TypeError(at, "integer 1", m[k])
			}
			if n.String() != "1" {
				return Contract{}, fmt.Errorf("%s: only JSON integer 1 is supported", at)
			}
		case "roleArn":
			s, ok := m[k].(string)
			if !ok {
				return Contract{}, input.TypeError(at, "string", m[k])
			}
			if !roleArn(s) {
				return Contract{}, fmt.Errorf("%s: expected a basic IAM role ARN", at)
			}
			c.RoleArn = s
		case "approvedIdentities":
			a, ok := m[k].([]any)
			if !ok {
				return Contract{}, input.TypeError(at, "array", m[k])
			}
			c.Approved = make([]policy.Identity, 0, len(a))
			for i, item := range a {
				id, err := policy.IdentityFromValue(item, input.Pointer(at, strconv.Itoa(i)))
				if err != nil {
					return Contract{}, err
				}
				c.Approved = append(c.Approved, id)
			}
		default:
			return Contract{}, fmt.Errorf("%s: unknown field %q", at, k)
		}
	}
	for _, k := range []string{"version", "roleArn", "approvedIdentities"} {
		if _, ok := m[k]; !ok {
			return Contract{}, fmt.Errorf("%s: missing required field %q", input.Pointer("", k), k)
		}
	}
	return c, nil
}

func ParseCandidates(data []byte) ([]Candidate, error) {
	v, err := input.Decode(data)
	if err != nil {
		return nil, err
	}
	a, ok := v.([]any)
	if !ok {
		return nil, input.TypeError("", "nonempty array", v)
	}
	if len(a) == 0 {
		return nil, fmt.Errorf("document root: candidate array must not be empty")
	}
	rows := make([]Candidate, 0, len(a))
	for i, item := range a {
		at := input.Pointer("", strconv.Itoa(i))
		id, err := policy.IdentityFromValue(item, at)
		if err != nil {
			return nil, err
		}
		rows = append(rows, Candidate{Pointer: at, Identity: id})
	}
	return rows, nil
}

func BindRole(c Contract, role string) error {
	if !roleArn(role) {
		return fmt.Errorf("--role: expected a basic IAM role ARN")
	}
	if role != c.RoleArn {
		return fmt.Errorf("--role must exactly equal contract /roleArn")
	}
	return nil
}

func roleArn(s string) bool {
	p := strings.SplitN(s, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[1] == "" || p[2] != "iam" || p[3] != "" || len(p[4]) != 12 || !strings.HasPrefix(p[5], "role/") {
		return false
	}
	for _, ch := range p[1] {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
			return false
		}
	}
	for _, ch := range p[4] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	name := strings.TrimPrefix(p[5], "role/")
	if name == "" || strings.HasSuffix(name, "/") {
		return false
	}
	for _, ch := range name {
		if ch <= ' ' || ch >= 127 || ch == '*' || ch == '?' {
			return false
		}
	}
	return true
}
