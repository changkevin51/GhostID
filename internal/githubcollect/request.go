package githubcollect

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/changkevin51/ghostid/internal/input"
	"github.com/changkevin51/ghostid/internal/policy"
)

type fault struct {
	code string
	exit int
	stop bool
}

func (f fault) Error() string          { return f.code }
func fail(code string, exit int) fault { return fault{code: code, exit: exit} }
func Code(err error) string {
	var f fault
	if errors.As(err, &f) {
		return f.code
	}
	return "collection_failed"
}
func ptr[T any](v T) *T { return &v }

var (
	ownerPattern     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)
	namePattern      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	idPattern        = regexp.MustCompile(`^[1-9][0-9]{0,127}$`)
	shaPattern       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hashPattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	envPattern       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9:-]{1,128}$`)
)

func validRepository(s string) bool {
	p := strings.Split(s, "/")
	return len(p) == 2 && ownerPattern.MatchString(p[0]) && namePattern.MatchString(p[1]) && p[1] != "." && p[1] != ".." && !strings.HasSuffix(strings.ToLower(p[1]), ".git")
}

func object(v any) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail("response_schema", 3)
	}
	return m, nil
}

func keys(m map[string]any, required, optional []string) bool {
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	for k := range m {
		if !slices.Contains(required, k) && !slices.Contains(optional, k) {
			return false
		}
	}
	return true
}

func text(v any, max int) (string, bool) {
	s, ok := v.(string)
	return s, ok && s != "" && len(s) <= max
}

func integer(v any) (string, bool) {
	n, ok := v.(json.Number)
	return n.String(), ok && idPattern.MatchString(n.String())
}

func ParseRequest(data []byte) (Request, error) {
	bad := func() (Request, error) { return Request{}, fail("invalid_request", 3) }
	if len(data) > defaultLimits().RequestBytes {
		return bad()
	}
	v, err := input.Decode(data)
	if err != nil {
		return bad()
	}
	m, err := object(v)
	if err != nil || !keys(m, []string{"version", "providerArn", "audiences", "repositories"}, nil) {
		return bad()
	}
	n, ok := m["version"].(json.Number)
	if !ok || n.String() != "1" {
		return bad()
	}
	r := Request{Version: 1, Audiences: []string{}, Repositories: []Selection{}}
	r.ProviderArn, ok = text(m["providerArn"], 1024)
	if !ok || !policy.IsGitHubProvider(r.ProviderArn) {
		return bad()
	}
	aud, ok := m["audiences"].([]any)
	if !ok || len(aud) == 0 || len(aud) > defaultLimits().Audiences {
		return bad()
	}
	seen := map[string]bool{}
	for _, a := range aud {
		s, valid := text(a, defaultLimits().RequestBytes)
		if !valid || seen[s] {
			return bad()
		}
		seen[s] = true
		r.Audiences = append(r.Audiences, s)
	}
	rows, ok := m["repositories"].([]any)
	if !ok || len(rows) == 0 || len(rows) > defaultLimits().Repositories {
		return bad()
	}
	seen, ids, owners := map[string]bool{}, map[string]bool{}, map[string]string{}
	for _, row := range rows {
		x, err := object(row)
		if err != nil || !keys(x, []string{"repository", "subjectFormat", "includePullRequestProbe"}, []string{"expectedOwnerId", "expectedRepositoryId"}) {
			return bad()
		}
		var s Selection
		s.Repository, ok = text(x["repository"], 140)
		if !ok || !validRepository(s.Repository) || seen[strings.ToLower(s.Repository)] {
			return bad()
		}
		seen[strings.ToLower(s.Repository)] = true
		s.SubjectFormat, ok = x["subjectFormat"].(string)
		if !ok || !slices.Contains([]string{"auto", "legacy", "immutable"}, s.SubjectFormat) {
			return bad()
		}
		s.IncludePullRequestProbe, ok = x["includePullRequestProbe"].(bool)
		if !ok {
			return bad()
		}
		for _, field := range []struct {
			key string
			dst **string
		}{{"expectedOwnerId", &s.ExpectedOwnerID}, {"expectedRepositoryId", &s.ExpectedRepositoryID}} {
			if v, exists := x[field.key]; exists {
				t, ok := v.(string)
				if !ok || !idPattern.MatchString(t) {
					return bad()
				}
				*field.dst = ptr(t)
			}
		}
		if s.ExpectedRepositoryID != nil {
			if ids[*s.ExpectedRepositoryID] {
				return bad()
			}
			ids[*s.ExpectedRepositoryID] = true
		}
		if s.ExpectedOwnerID != nil {
			owner := strings.ToLower(strings.Split(s.Repository, "/")[0])
			if prev, exists := owners[owner]; exists && prev != *s.ExpectedOwnerID {
				return bad()
			}
			owners[owner] = *s.ExpectedOwnerID
		}
		r.Repositories = append(r.Repositories, s)
	}
	return r, nil
}
