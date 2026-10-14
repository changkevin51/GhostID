package awscollect

import (
	"bytes"
	"net/url"
	"sort"
	"strconv"

	"github.com/changkevin51/ghostid/internal/input"
)

func object(b []byte) (map[string]any, error) {
	v, err := input.Decode(b)
	if err != nil {
		return nil, fail("response_json", 3)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail("response_object", 3)
	}
	return m, nil
}

func text(m map[string]any, key string) string { s, _ := m[key].(string); return s }

func policyBytes(v any, limit int) ([]byte, string, map[string]any, error) {
	representation := "decoded_object"
	var m map[string]any
	switch x := v.(type) {
	case map[string]any:
		m = x
	case string:
		representation = "plain_json_string"
		start := bytes.TrimSpace(bytes.TrimPrefix([]byte(x), []byte("\xef\xbb\xbf")))
		if len(start) == 0 || start[0] != '{' {
			representation = "rfc3986_json_string"
			var err error
			x, err = url.PathUnescape(x)
			if err != nil {
				return nil, "", nil, fail("policy_encoding", 3)
			}
		}
		var err error
		m, err = object([]byte(x))
		if err != nil {
			return nil, "", nil, fail("policy_json", 3)
		}
	default:
		return nil, "", nil, fail("policy_representation", 3)
	}
	b, err := jsonBytes(m)
	if err != nil {
		return nil, "", nil, err
	}
	if len(b) > limit {
		return nil, "", nil, fail("policy_limit", 2)
	}
	return b, representation, m, nil
}

func emptyScan() Scan {
	return Scan{Status: "not_performed", ProviderARNs: []string{}, UnfollowedPointers: []string{}, OpaquePointers: []string{}}
}

func scanPolicy(m map[string]any, provider string) (Scan, []string) {
	s := emptyScan()
	s.Status = "complete"
	references := []string{}
	opaque := func(p string) { s.Status = "limited"; s.OpaquePointers = append(s.OpaquePointers, p) }
	inspect := func(statement any, pointer string) {
		st, ok := statement.(map[string]any)
		if !ok {
			opaque(pointer)
			return
		}
		for _, key := range []string{"NotPrincipal", "Principal"} {
			v, exists := st[key]
			if !exists {
				continue
			}
			p := input.Pointer(pointer, key)
			if v == "*" {
				continue
			}
			principal, ok := v.(map[string]any)
			if !ok {
				opaque(p)
				continue
			}
			keys := make([]string, 0, len(principal))
			for k := range principal {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if k != "Federated" && k != "AWS" && k != "Service" && k != "CanonicalUser" {
					opaque(input.Pointer(p, k))
				}
			}
			fed, exists := principal["Federated"]
			if !exists {
				continue
			}
			p = input.Pointer(p, "Federated")
			literal := func(v any, at string) {
				str, ok := v.(string)
				if !ok {
					opaque(at)
					return
				}
				if str == provider {
					references = append(references, at)
				} else {
					s.UnfollowedPointers = append(s.UnfollowedPointers, at)
				}
			}
			if values, ok := fed.([]any); ok {
				for i, item := range values {
					literal(item, input.Pointer(p, strconv.Itoa(i)))
				}
			} else {
				literal(fed, p)
			}
		}
	}
	if statements, ok := m["Statement"].([]any); ok {
		for i, st := range statements {
			inspect(st, "/Statement/"+strconv.Itoa(i))
		}
	} else {
		inspect(m["Statement"], "/Statement")
	}
	if len(references) > 0 {
		s.ProviderARNs = append(s.ProviderARNs, provider)
	}
	return s, references
}
