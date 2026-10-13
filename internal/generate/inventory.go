package generate

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/changkevin51/ghostid/internal/input"
	"github.com/changkevin51/ghostid/internal/policy"
)

const MaxRows = 10000

type Inventory struct {
	ProviderArn  string
	Audiences    []string
	Repositories []Repository
}

type Repository struct {
	Owner         string
	Name          string
	SubjectFormat string
	OwnerID       string
	RepositoryID  string
	Contexts      []Context
}

type Context struct {
	Kind string
	Name string
}

func ParseInventory(data []byte) (Inventory, error) {
	v, err := input.Decode(data)
	if err != nil {
		return Inventory{}, err
	}
	m, err := object(v, "")
	if err != nil {
		return Inventory{}, err
	}
	if err := fields(m, "", "version", "providerArn", "audiences", "repositories"); err != nil {
		return Inventory{}, err
	}
	n, ok := m["version"].(json.Number)
	if !ok {
		return Inventory{}, input.TypeError("/version", "integer 1", m["version"])
	}
	if n.String() != "1" {
		return Inventory{}, fmt.Errorf("/version: only JSON integer 1 is supported")
	}
	var inv Inventory
	inv.ProviderArn, err = text(m["providerArn"], "/providerArn")
	if err != nil {
		return Inventory{}, err
	}
	if !policy.IsGitHubProvider(inv.ProviderArn) {
		return Inventory{}, fmt.Errorf("/providerArn: expected a GitHub Actions OIDC provider ARN")
	}
	audiences, err := array(m["audiences"], "/audiences")
	if err != nil {
		return Inventory{}, err
	}
	for i, v := range audiences {
		aud, err := text(v, input.Pointer("/audiences", strconv.Itoa(i)))
		if err != nil {
			return Inventory{}, err
		}
		inv.Audiences = append(inv.Audiences, aud)
	}
	repos, err := array(m["repositories"], "/repositories")
	if err != nil {
		return Inventory{}, err
	}
	for i, v := range repos {
		repo, err := repository(v, input.Pointer("/repositories", strconv.Itoa(i)))
		if err != nil {
			return Inventory{}, err
		}
		inv.Repositories = append(inv.Repositories, repo)
	}
	if _, err := expansion(inv); err != nil {
		return Inventory{}, err
	}
	return inv, nil
}

func repository(v any, at string) (Repository, error) {
	m, err := object(v, at)
	if err != nil {
		return Repository{}, err
	}
	format, err := text(m["subjectFormat"], input.Pointer(at, "subjectFormat"))
	if err != nil {
		return Repository{}, err
	}
	keys := []string{"owner", "name", "subjectFormat", "contexts"}
	switch format {
	case "legacy":
	case "immutable":
		keys = append(keys, "ownerId", "repositoryId")
	default:
		return Repository{}, fmt.Errorf("%s: unsupported subject format %q", input.Pointer(at, "subjectFormat"), format)
	}
	if err := fields(m, at, keys...); err != nil {
		return Repository{}, err
	}
	r := Repository{SubjectFormat: format}
	for _, item := range []struct {
		key string
		dst *string
	}{{"owner", &r.Owner}, {"name", &r.Name}} {
		s, err := text(m[item.key], input.Pointer(at, item.key))
		if err != nil {
			return Repository{}, err
		}
		if !component(s) {
			return Repository{}, fmt.Errorf("%s: expected an ASCII component without whitespace or / : @ * ?", input.Pointer(at, item.key))
		}
		*item.dst = s
	}
	if format == "immutable" {
		for _, item := range []struct {
			key string
			dst *string
		}{{"ownerId", &r.OwnerID}, {"repositoryId", &r.RepositoryID}} {
			s, err := text(m[item.key], input.Pointer(at, item.key))
			if err != nil {
				return Repository{}, err
			}
			if !decimalID(s) {
				return Repository{}, fmt.Errorf("%s: expected a canonical positive decimal string", input.Pointer(at, item.key))
			}
			*item.dst = s
		}
	}
	contexts, err := array(m["contexts"], input.Pointer(at, "contexts"))
	if err != nil {
		return Repository{}, err
	}
	for i, v := range contexts {
		c, err := context(v, input.Pointer(input.Pointer(at, "contexts"), strconv.Itoa(i)))
		if err != nil {
			return Repository{}, err
		}
		r.Contexts = append(r.Contexts, c)
	}
	return r, nil
}

func context(v any, at string) (Context, error) {
	m, err := object(v, at)
	if err != nil {
		return Context{}, err
	}
	kind, err := text(m["kind"], input.Pointer(at, "kind"))
	if err != nil {
		return Context{}, err
	}
	c := Context{Kind: kind}
	switch kind {
	case "pull_request":
		return c, fields(m, at, "kind")
	case "branch", "tag", "environment":
		if err := fields(m, at, "kind", "name"); err != nil {
			return Context{}, err
		}
	default:
		return Context{}, fmt.Errorf("%s: unsupported context kind %q", input.Pointer(at, "kind"), kind)
	}
	c.Name, err = text(m["name"], input.Pointer(at, "name"))
	if err != nil {
		return Context{}, err
	}
	if strings.ContainsFunc(c.Name, unicode.IsControl) {
		return Context{}, fmt.Errorf("%s: context name must not contain control characters", input.Pointer(at, "name"))
	}
	if kind != "environment" && strings.HasPrefix(c.Name, "refs/") {
		return Context{}, fmt.Errorf("%s: branch/tag name must be a short name without refs/ prefix", input.Pointer(at, "name"))
	}
	return c, nil
}

func object(v any, at string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, input.TypeError(at, "object", v)
	}
	return m, nil
}

func fields(m map[string]any, at string, keys ...string) error {
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if !slices.Contains(keys, k) {
			return fmt.Errorf("%s: unknown field %q", input.Pointer(at, k), k)
		}
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return fmt.Errorf("%s: missing required field %q", input.Pointer(at, k), k)
		}
	}
	return nil
}

func text(v any, at string) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", input.TypeError(at, "nonempty string", v)
	}
	if s == "" {
		return "", fmt.Errorf("%s: must not be empty", at)
	}
	return s, nil
}

func array(v any, at string) ([]any, error) {
	a, ok := v.([]any)
	if !ok {
		return nil, input.TypeError(at, "nonempty array", v)
	}
	if len(a) == 0 {
		return nil, fmt.Errorf("%s: must not be empty", at)
	}
	return a, nil
}

func component(s string) bool {
	for _, ch := range s {
		if ch <= ' ' || ch >= 127 || strings.ContainsRune("/:@*?", ch) {
			return false
		}
	}
	return true
}

func decimalID(s string) bool {
	if s[0] < '1' || s[0] > '9' {
		return false
	}
	for _, ch := range s[1:] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func expansion(inv Inventory) (int, error) {
	if len(inv.Audiences) == 0 {
		return 0, fmt.Errorf("/audiences: must not be empty")
	}
	if len(inv.Repositories) == 0 {
		return 0, fmt.Errorf("/repositories: must not be empty")
	}
	remaining := MaxRows / len(inv.Audiences)
	total := 0
	for i, r := range inv.Repositories {
		at := input.Pointer(input.Pointer("/repositories", strconv.Itoa(i)), "contexts")
		if len(r.Contexts) == 0 {
			return 0, fmt.Errorf("%s: must not be empty", at)
		}
		if len(r.Contexts) > remaining {
			return 0, fmt.Errorf("%s: expansion exceeds %d rows before deduplication", at, MaxRows)
		}
		remaining -= len(r.Contexts)
		total += len(r.Contexts)
	}
	return total * len(inv.Audiences), nil
}
