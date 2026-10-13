package policy

import (
	"fmt"
	"maps"
	"slices"
)

// Identity is a synthetic evaluation context, not an authenticated token.
type Identity struct {
	ProviderArn string
	Aud         string
	Sub         string
}

func ParseIdentity(data []byte) (Identity, error) {
	v, err := decode(data)
	if err != nil {
		return Identity{}, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Identity{}, typeErr("", "object", v)
	}
	var id Identity
	fields := map[string]*string{"providerArn": &id.ProviderArn, "aud": &id.Aud, "sub": &id.Sub}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		dst, ok := fields[k]
		if !ok {
			return Identity{}, fmt.Errorf("unknown field %q", k)
		}
		s, ok := m[k].(string)
		if !ok {
			return Identity{}, typeErr(ptr("", k), "string", m[k])
		}
		if s == "" {
			return Identity{}, fmt.Errorf("%s: must not be empty", ptr("", k))
		}
		*dst = s
	}
	for _, k := range []string{"providerArn", "aud", "sub"} {
		if _, ok := m[k]; !ok {
			return Identity{}, fmt.Errorf("missing required field %q", k)
		}
	}
	return id, nil
}
