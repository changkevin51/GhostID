package policy

import (
	"fmt"
	"maps"
	"slices"

	"github.com/changkevin51/ghostid/internal/input"
)

// Identity is a synthetic evaluation context, not an authenticated token.
type Identity struct {
	ProviderArn string `json:"providerArn"`
	Aud         string `json:"aud"`
	Sub         string `json:"sub"`
}

func ParseIdentity(data []byte) (Identity, error) {
	v, err := input.Decode(data)
	if err != nil {
		return Identity{}, err
	}
	return IdentityFromValue(v, "")
}

// IdentityFromValue validates a strictly decoded identity at its source pointer.
func IdentityFromValue(v any, at string) (Identity, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return Identity{}, input.TypeError(at, "object", v)
	}
	var id Identity
	fields := map[string]*string{"providerArn": &id.ProviderArn, "aud": &id.Aud, "sub": &id.Sub}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		dst, ok := fields[k]
		if !ok {
			if at != "" {
				return Identity{}, fmt.Errorf("%s: unknown field %q", input.Pointer(at, k), k)
			}
			return Identity{}, fmt.Errorf("unknown field %q", k)
		}
		s, ok := m[k].(string)
		if !ok {
			return Identity{}, input.TypeError(input.Pointer(at, k), "string", m[k])
		}
		if s == "" {
			return Identity{}, fmt.Errorf("%s: must not be empty", input.Pointer(at, k))
		}
		*dst = s
	}
	for _, k := range []string{"providerArn", "aud", "sub"} {
		if _, ok := m[k]; !ok {
			if at != "" {
				return Identity{}, fmt.Errorf("%s: missing required field %q", input.Pointer(at, k), k)
			}
			return Identity{}, fmt.Errorf("missing required field %q", k)
		}
	}
	return id, nil
}
