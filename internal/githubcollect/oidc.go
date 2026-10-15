package githubcollect

import "strings"

func parseOIDC(v any) (*OIDC, error) {
	m, err := object(v)
	if err != nil {
		return nil, err
	}
	o := &OIDC{}
	for _, field := range []struct {
		key string
		dst **bool
	}{{"use_default", &o.UseDefault}, {"use_immutable_subject", &o.UseImmutableSubject}} {
		if v, exists := m[field.key]; exists {
			b, ok := v.(bool)
			if !ok {
				return nil, fail("oidc_schema", 3)
			}
			*field.dst = ptr(b)
		}
	}
	if v, exists := m["include_claim_keys"]; exists {
		a, ok := v.([]any)
		if !ok || len(a) > 256 {
			return nil, fail("oidc_schema", 3)
		}
		keys, seen := []string{}, map[string]bool{}
		for _, v := range a {
			s, ok := text(v, 256)
			if !ok || seen[s] {
				return nil, fail("oidc_schema", 3)
			}
			for _, c := range s {
				if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
					return nil, fail("oidc_schema", 3)
				}
			}
			seen[s], keys = true, append(keys, s)
		}
		o.IncludeClaimKeys = &keys
	}
	if v, exists := m["sub_claim_prefix"]; exists {
		s, ok := text(v, 1024)
		if !ok {
			return nil, fail("oidc_schema", 3)
		}
		o.SubClaimPrefix = &s
	}
	return o, nil
}

func prefixMode(prefix string, id Identity) string {
	if !strings.HasPrefix(prefix, "repo:") {
		return ""
	}
	p := strings.Split(strings.TrimPrefix(prefix, "repo:"), "/")
	if len(p) != 2 {
		return ""
	}
	if p[0] == id.Owner && p[1] == id.Name {
		return "legacy"
	}
	owner, repo := strings.Split(p[0], "@"), strings.Split(p[1], "@")
	if len(owner) == 2 && len(repo) == 2 && owner[0] == id.Owner && owner[1] == id.OwnerID && repo[0] == id.Name && repo[1] == id.ID {
		return "immutable"
	}
	return ""
}

func resolveMode(want string, o *OIDC, id Identity) Mode {
	m := Mode{Requested: want, Source: "unresolved"}
	block := func(code string) Mode { m.Code = ptr(code); return m }
	if o == nil || o.UseDefault == nil {
		return block("oidc_unknown")
	}
	if !*o.UseDefault {
		return block("custom_subject_unsupported")
	}
	immutable := o.UseImmutableSubject != nil && *o.UseImmutableSubject
	if o.SubClaimPrefix == nil {
		if immutable && want == "legacy" {
			return block("subject_mode_conflict")
		}
		if want == "auto" {
			return block("subject_mode_unresolved")
		}
		m.Resolved, m.Source = ptr(want), "operator_declared"
		return m
	}
	got := prefixMode(*o.SubClaimPrefix, id)
	if got == "" {
		return block("subject_prefix_unsupported")
	}
	if got == "legacy" && immutable || want != "auto" && want != got {
		return block("subject_mode_conflict")
	}
	m.Resolved, m.Source = &got, "api_verified"
	return m
}
