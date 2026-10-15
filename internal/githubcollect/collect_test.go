package githubcollect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testProvider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
const testToken = "private-token-sentinel-never-publish"
const commitSHA = "1111111111111111111111111111111111111111"
const rootSHA = "2222222222222222222222222222222222222222"
const githubSHA = "3333333333333333333333333333333333333333"
const workflowSHA = "4444444444444444444444444444444444444444"
const blobSHA = "ce013625030ba8dba906f756967f9e9ca394464a"

type simulation struct {
	format   string
	calls    []string
	counts   map[string]int
	override func(*http.Request, int) (*http.Response, error, bool)
}

func response(status int, v any, headers ...string) *http.Response {
	b, _ := json.Marshal(v)
	h := http.Header{"X-Github-Request-Id": []string{"ABCD:1234"}}
	for i := 0; i < len(headers); i += 2 {
		h.Set(headers[i], headers[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(b))}
}

func metadata(name string) map[string]any {
	id := json.Number("456789")
	if name == "experimental" {
		id = "987654"
	}
	return map[string]any{"id": id, "full_name": "ghostid-lab/" + name, "name": name, "owner": map[string]any{"id": json.Number("123456"), "login": "ghostid-lab", "type": "Organization"}, "default_branch": "main", "archived": false, "disabled": false, "ignored_secret": testToken}
}

func (s *simulation) do(req *http.Request) (*http.Response, error) {
	if req.Method != "GET" || req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || req.Header.Get("Authorization") != "Bearer "+testToken || req.Header.Get("Accept") != "application/vnd.github+json" || req.Header.Get("X-GitHub-Api-Version") != "2026-03-10" || req.Header.Get("User-Agent") != "ghostid-github/1" {
		return nil, errors.New("unexpected request")
	}
	if s.counts == nil {
		s.counts = map[string]int{}
	}
	key := req.URL.RequestURI()
	s.calls = append(s.calls, key)
	s.counts[key]++
	if s.override != nil {
		if r, e, ok := s.override(req, s.counts[key]); ok {
			return r, e
		}
	}
	path := req.URL.Path
	p := strings.SplitN(strings.TrimPrefix(path, "/repos/ghostid-lab/"), "/", 2)
	if len(p) == 0 || p[0] != "production-deploy" && p[0] != "experimental" {
		return response(404, map[string]any{"message": testToken}), nil
	}
	name, suffix := p[0], ""
	if len(p) == 2 {
		suffix = p[1]
	}
	id := "456789"
	if name == "experimental" {
		id = "987654"
	}
	switch suffix {
	case "":
		return response(200, metadata(name)), nil
	case "branches", "tags":
		if suffix == "tags" {
			return response(200, []any{}), nil
		}
		return response(200, []any{map[string]any{"name": "main", "commit": map[string]any{"sha": commitSHA}}}), nil
	case "branches/main":
		return response(200, map[string]any{"name": "main", "commit": map[string]any{"sha": commitSHA}}), nil
	case "environments":
		return response(200, map[string]any{"total_count": 0, "environments": []any{}}), nil
	case "actions/oidc/customization/sub":
		prefix := "repo:ghostid-lab/" + name
		if s.format == "immutable" {
			prefix = "repo:ghostid-lab@123456/" + name + "@" + id
		}
		return response(200, map[string]any{"use_default": true, "use_immutable_subject": false, "sub_claim_prefix": prefix}), nil
	case "actions/workflows":
		return response(200, map[string]any{"total_count": 1, "workflows": []any{map[string]any{"id": 1, "name": "source is never executed", "path": ".github/workflows/ci.yml", "state": "disabled_manually"}}}), nil
	case "git/commits/" + commitSHA:
		return response(200, map[string]any{"sha": commitSHA, "tree": map[string]any{"sha": rootSHA}}), nil
	case "git/trees/" + rootSHA:
		return response(200, map[string]any{"sha": rootSHA, "truncated": false, "tree": []any{map[string]any{"path": ".github", "mode": "040000", "type": "tree", "sha": githubSHA}}}), nil
	case "git/trees/" + githubSHA:
		return response(200, map[string]any{"sha": githubSHA, "truncated": false, "tree": []any{map[string]any{"path": "workflows", "mode": "040000", "type": "tree", "sha": workflowSHA}}}), nil
	case "git/trees/" + workflowSHA:
		return response(200, map[string]any{"sha": workflowSHA, "truncated": false, "tree": []any{map[string]any{"path": "ci.yml", "mode": "100644", "type": "blob", "sha": blobSHA, "size": 6}}}), nil
	case "git/blobs/" + blobSHA:
		return response(200, map[string]any{"sha": blobSHA, "size": 6, "encoding": "base64", "content": "aGVsbG8K", "download_url": "https://invalid.example/"}), nil
	}
	return response(404, map[string]any{"message": testToken}), nil
}

func testRequest(format string) Request {
	return Request{Version: 1, ProviderArn: testProvider, Audiences: []string{"sts.amazonaws.com"}, Repositories: []Selection{{Repository: "ghostid-lab/production-deploy", SubjectFormat: format}, {Repository: "ghostid-lab/experimental", SubjectFormat: format}}}
}

func setup(t *testing.T, s *simulation) (Options, deps) {
	t.Helper()
	dir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	b, _ := json.Marshal(testRequest("auto"))
	request := filepath.Join(dir, "request with spaces.json")
	if err := os.WriteFile(request, b, 0600); err != nil {
		t.Fatal(err)
	}
	d := deps{s.do, func() time.Time { return time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC) }, func(context.Context, time.Duration) error { return nil }, func(string) string { return testToken }, defaultLimits(), func(w workspace, m Manifest, f map[string][]byte) error { return w.publish(m, f) }}
	return Options{Request: request, Out: filepath.Join(dir, "collection with spaces")}, d
}

func readManifest(t *testing.T, out string) Manifest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(out, "collection.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	err = filepath.WalkDir(out, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(testToken)) {
			t.Fatalf("credential leak %s", path)
		}
		name, _ := filepath.Rel(out, path)
		name = filepath.ToSlash(name)
		if name != "collection.json" {
			files[name] = data
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := validateManifest(m, files); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCompleteCollection(t *testing.T) {
	for _, format := range []string{"legacy", "immutable"} {
		t.Run(format, func(t *testing.T) {
			s := &simulation{format: format}
			o, d := setup(t, s)
			code, err := runWith(context.Background(), o, d)
			if code != 0 || err != nil {
				t.Fatal(code, err)
			}
			m := readManifest(t, o.Out)
			if m.Status != "complete" || m.ExitCode != 0 || m.AnalysisPerformed || m.Inventory.Readiness != "full" {
				t.Fatal(m.Status, m.Inventory)
			}
			if m.Counts.RepositoriesSelected != 2 || m.Counts.RepositoriesComplete != 2 || m.Counts.ObservedContexts != 2 || m.Counts.ContextsIncluded != 2 || m.Counts.WorkflowFiles != 2 || m.Counts.WorkflowBytes != 12 {
				t.Fatal(m.Counts)
			}
			if m.Counts.HTTPAttempts != 30 || m.Counts.PagesAttempted != 8 || m.Counts.PagesCompleted != 8 || m.Counts.RepositoriesIncluded != 2 || m.Counts.RepositoriesExcluded != 0 || m.Counts.ContextsExcluded != 0 || m.Counts.KnownContexts != 2 || m.Counts.PRProbes != 0 {
				t.Fatal(m.Counts)
			}
			for i, name := range []string{"ghostid-lab/experimental", "ghostid-lab/production-deploy"} {
				r := m.Repositories[i]
				if r.Before.FullName != name || !r.BindingVerified || !r.Stable || r.SubjectMode.Source != "api_verified" || *r.SubjectMode.Resolved != format {
					t.Fatal(r)
				}
				if len(r.Snapshot.Workflows) != 1 || r.Snapshot.Workflows[0].Blob != blobSHA || r.Snapshot.Workflows[0].Artifact.SHA256 != "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03" || r.Catalog[0].Relationship != "source_present" {
					t.Fatal(r.Snapshot, r.Catalog)
				}
			}
			b, _ := os.ReadFile(filepath.Join(o.Out, "inventory.json"))
			if format == "legacy" && bytes.Contains(b, []byte("ownerId")) {
				t.Fatal(string(b))
			}
			if format == "immutable" && !bytes.Contains(b, []byte(`"ownerId": "123456"`)) {
				t.Fatal(string(b))
			}
			for _, path := range s.calls {
				if strings.Contains(path, "recursive") || strings.Contains(path, "/user") || strings.Contains(path, "/orgs/") {
					t.Fatal(path)
				}
			}
		})
	}
}

func TestPartialAndError(t *testing.T) {
	for _, tc := range []struct {
		name, path   string
		status, exit int
		code         string
	}{
		{"permission", "/environments", 403, 2, "access_unavailable"},
		{"masked404", "/tags", 404, 2, "resource_unavailable"},
		{"source", "/git/blobs/" + blobSHA, 404, 2, "resource_unavailable"},
		{"auth", "/tags", 401, 3, "authentication_failed"},
		{"retired", "/tags", 410, 3, "api_version_unavailable"},
		{"redirect", "/tags", 302, 3, "redirect_refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
				if strings.Contains(req.URL.Path, "production-deploy") && strings.HasSuffix(req.URL.Path, tc.path) {
					return response(tc.status, map[string]any{"message": testToken}), nil, true
				}
				return nil, nil, false
			}}
			o, d := setup(t, s)
			code, _ := runWith(context.Background(), o, d)
			if code != tc.exit {
				t.Fatalf("exit %d", code)
			}
			m := readManifest(t, o.Out)
			if m.Inventory.Readiness != "partial" || m.Inventory.Artifact.File != "inventory.partial.json" {
				t.Fatal(m.Inventory)
			}
			if _, err := os.Stat(filepath.Join(o.Out, "inventory.json")); !os.IsNotExist(err) {
				t.Fatal(err)
			}
			found := false
			for _, i := range m.Issues {
				if i.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Fatal(m.Issues)
			}
		})
	}
}

func TestDriftAndBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		exit   int
	}{
		{"owner", func(m map[string]any) { m["owner"].(map[string]any)["id"] = json.Number("999999") }, 3},
		{"repo", func(m map[string]any) { m["id"] = json.Number("999999") }, 3},
		{"rename", func(m map[string]any) { m["name"] = "renamed"; m["full_name"] = "ghostid-lab/renamed" }, 3},
		{"default", func(m map[string]any) { m["default_branch"] = "release" }, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &simulation{override: func(req *http.Request, n int) (*http.Response, error, bool) {
				if req.URL.Path == "/repos/ghostid-lab/production-deploy" && n == 2 {
					m := metadata("production-deploy")
					tc.mutate(m)
					return response(200, m), nil, true
				}
				return nil, nil, false
			}}
			o, d := setup(t, s)
			code, err := runWith(context.Background(), o, d)
			if code != tc.exit {
				t.Fatal(code, err)
			}
			m := readManifest(t, o.Out)
			if len(m.Inventory.IncludedRepositories) != 1 || m.Inventory.Readiness != "partial" {
				t.Fatal(m.Inventory)
			}
		})
	}
}

func TestPagination(t *testing.T) {
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if strings.HasSuffix(req.URL.Path, "/tags") && req.URL.Query().Get("page") == "1" {
			return response(200, []any{}, "Link", "<https://api.github.com"+req.URL.Path+"?page=2&per_page=100>; rel=\"next\""), nil, true
		}
		if strings.HasSuffix(req.URL.Path, "/tags") && req.URL.Query().Get("page") == "2" {
			return response(200, []any{map[string]any{"name": "v1", "commit": map[string]any{"sha": commitSHA}}}), nil, true
		}
		return nil, nil, false
	}}
	o, d := setup(t, s)
	code, err := runWith(context.Background(), o, d)
	if code != 0 {
		t.Fatal(code, err)
	}
	m := readManifest(t, o.Out)
	if m.Counts.ObservedContexts != 4 || m.Counts.PagesCompleted != 10 {
		t.Fatal(m.Counts)
	}
	for _, r := range m.Repositories {
		if len(r.Tags) != 1 || r.Tags[0].Name != "v1" || r.Tags[0].Page != 2 {
			t.Fatal(r.Tags)
		}
	}
}

func TestRepeatedCollection(t *testing.T) {
	var baseline []byte
	for i := 0; i < 50; i++ {
		s := &simulation{}
		o, d := setup(t, s)
		code, err := runWith(context.Background(), o, d)
		if code != 0 {
			t.Fatal(code, err)
		}
		b, _ := os.ReadFile(filepath.Join(o.Out, "collection.json"))
		if i == 0 {
			baseline = b
		} else if !bytes.Equal(baseline, b) {
			t.Fatal("nondeterministic manifest")
		}
	}
}

func TestNumericAndContexts(t *testing.T) {
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if req.URL.Path == "/repos/ghostid-lab/production-deploy" {
			m := metadata("production-deploy")
			m["id"] = json.Number("900719925474099312345")
			return response(200, m), nil, true
		}
		if strings.HasSuffix(req.URL.Path, "/tags") {
			return response(200, []any{map[string]any{"name": "V:1%3Aé", "commit": map[string]any{"sha": commitSHA}}}), nil, true
		}
		if strings.HasSuffix(req.URL.Path, "/environments") {
			return response(200, map[string]any{"total_count": 2, "environments": []any{map[string]any{"id": 1, "name": "Production:V1"}, map[string]any{"id": 2, "name": "A%3AB"}}}), nil, true
		}
		return nil, nil, false
	}}
	o, d := setup(t, s)
	r := testRequest("auto")
	r.Repositories[0].IncludePullRequestProbe = true
	b, _ := json.Marshal(r)
	os.WriteFile(o.Request, b, 0600)
	code, err := runWith(context.Background(), o, d)
	if code != 0 {
		t.Fatal(code, err)
	}
	m := readManifest(t, o.Out)
	if m.Repositories[1].Before.ID != "900719925474099312345" || m.Counts.PRProbes != 1 || m.Counts.ContextsIncluded != 9 {
		t.Fatal(m.Counts)
	}
}

func TestLinkValidation(t *testing.T) {
	base := "/repos/ghostid-lab/experimental"
	for _, s := range []string{"http://api.github.com" + base + "/tags?page=2&per_page=100", "https://api.github.com:443" + base + "/tags?page=2&per_page=100", "https://user@api.github.com" + base + "/tags?page=2&per_page=100", "https://evil.example" + base + "/tags?page=2&per_page=100", "https://api.github.com/repos/other/repo/tags?page=2&per_page=100", "https://api.github.com" + base + "/branches?page=2&per_page=100", "https://api.github.com" + base + "/tags?page=1&per_page=100", "https://api.github.com" + base + "/tags?page=2&page=3&per_page=100", "https://api.github.com" + base + "/tags?page=2&per_page=100&token=private"} {
		h := http.Header{"Link": []string{"<" + s + ">; rel=\"next\""}}
		if _, err := nextPage(h, base, "987654", "tags", 1); err == nil {
			t.Fatal(s)
		}
	}
	h := http.Header{"Link": []string{"<https://api.github.com/repositories/987654/tags?page=2&per_page=100>; rel=\"next\""}}
	if p, err := nextPage(h, base, "987654", "tags", 1); err != nil || p != "/repositories/987654/tags?page=2&per_page=100" {
		t.Fatal(p, err)
	}
}

func TestOIDC(t *testing.T) {
	id := Identity{Owner: "ghostid-lab", Name: "experimental", OwnerID: "123456", ID: "987654"}
	for _, tc := range []struct {
		name                         string
		settings                     map[string]any
		want, resolved, source, code string
	}{
		{"legacy", map[string]any{"use_default": true, "sub_claim_prefix": "repo:ghostid-lab/experimental"}, "auto", "legacy", "api_verified", ""},
		{"immutableFalse", map[string]any{"use_default": true, "sub_claim_prefix": "repo:ghostid-lab@123456/experimental@987654", "use_immutable_subject": false}, "auto", "immutable", "api_verified", ""},
		{"opposite", map[string]any{"use_default": true, "sub_claim_prefix": "repo:ghostid-lab/experimental"}, "immutable", "", "unresolved", "subject_mode_conflict"},
		{"declared", map[string]any{"use_default": true}, "legacy", "legacy", "operator_declared", ""},
		{"autoMissing", map[string]any{"use_default": true}, "auto", "", "unresolved", "subject_mode_unresolved"},
		{"trueLegacy", map[string]any{"use_default": true, "use_immutable_subject": true}, "legacy", "", "unresolved", "subject_mode_conflict"},
		{"trueImmutable", map[string]any{"use_default": true, "use_immutable_subject": true}, "immutable", "immutable", "operator_declared", ""},
		{"trueAuto", map[string]any{"use_default": true, "use_immutable_subject": true}, "auto", "", "unresolved", "subject_mode_unresolved"},
		{"trueLegacyPrefix", map[string]any{"use_default": true, "use_immutable_subject": true, "sub_claim_prefix": "repo:ghostid-lab/experimental"}, "auto", "", "unresolved", "subject_mode_conflict"},
		{"custom", map[string]any{"use_default": false, "include_claim_keys": []any{"repo", "context"}}, "legacy", "", "unresolved", "custom_subject_unsupported"},
		{"missing", map[string]any{}, "legacy", "", "unresolved", "oidc_unknown"},
		{"foreignId", map[string]any{"use_default": true, "sub_claim_prefix": "repo:ghostid-lab@123456/experimental@9"}, "auto", "", "unresolved", "subject_prefix_unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parseOIDC(tc.settings)
			if err != nil {
				t.Fatal(err)
			}
			m := resolveMode(tc.want, o, id)
			if value(m.Resolved) != tc.resolved || m.Source != tc.source || value(m.Code) != tc.code {
				t.Fatal(m)
			}
		})
	}
	for _, v := range []any{nil, 1, []any{}, map[string]any{"use_default": nil}, map[string]any{"sub_claim_prefix": false}, map[string]any{"include_claim_keys": []any{"repo", "repo"}}} {
		if _, err := parseOIDC(v); err == nil {
			t.Fatal(v)
		}
	}
}

func TestRequest(t *testing.T) {
	b, _ := json.Marshal(testRequest("auto"))
	if _, err := ParseRequest(b); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(map[string]any){
		func(m map[string]any) { m["version"] = json.Number("1.0") }, func(m map[string]any) { m["extra"] = true }, func(m map[string]any) { delete(m, "providerArn") }, func(m map[string]any) { m["audiences"] = []any{"x", "x"} },
		func(m map[string]any) {
			m["repositories"].([]any)[0].(map[string]any)["includePullRequestProbe"] = "false"
		}, func(m map[string]any) { m["repositories"].([]any)[0].(map[string]any)["subjectFormat"] = "AUTO" }, func(m map[string]any) { m["repositories"].([]any)[0].(map[string]any)["expectedRepositoryId"] = 123 },
		func(m map[string]any) {
			m["repositories"].([]any)[0].(map[string]any)["repository"] = "ghostid-lab/repo.git"
		}, func(m map[string]any) {
			m["repositories"].([]any)[1].(map[string]any)["repository"] = "Ghostid-lab/Production-deploy"
		},
	} {
		var m map[string]any
		json.Unmarshal(b, &m)
		mutate(m)
		bad, _ := json.Marshal(m)
		if _, err := ParseRequest(bad); err == nil {
			t.Fatal(string(bad))
		}
	}
	for _, b := range []string{`{"version":1,"version":1}`, `{} {}`, `{"x":"\ud800"}`, `{"x":"�"}`} {
		if _, err := ParseRequest([]byte(b)); err == nil {
			t.Fatal(b)
		}
	}
}

func TestClient(t *testing.T) {
	c := newClient()
	defer c.CloseIdleConnections()
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.TLSClientConfig.InsecureSkipVerify || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("unsafe transport")
	}
	if _, err := url.Parse(apiOrigin); err != nil {
		t.Fatal(err)
	}
}
