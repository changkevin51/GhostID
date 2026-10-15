package githubcollect

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMalformedAndWorkflowFailures(t *testing.T) {
	for _, tc := range []struct {
		name, suffix string
		value        any
		exit         int
		code         string
	}{
		{"ref", "/tags", []any{map[string]any{"name": "v1", "commit": map[string]any{"sha": "moving-ref"}}}, 3, "ref_schema"},
		{"envelope", "/environments", map[string]any{"total_count": 0, "environments": nil}, 3, "list_schema"},
		{"truncatedTree", "/git/trees/" + rootSHA, map[string]any{"sha": rootSHA, "truncated": true, "tree": []any{}}, 2, "tree_truncated"},
		{"symlink", "/git/trees/" + rootSHA, map[string]any{"sha": rootSHA, "truncated": false, "tree": []any{map[string]any{"path": ".github", "sha": githubSHA, "mode": "120000", "type": "blob"}}}, 2, "workflow_directory_mode"},
		{"blobEncoding", "/git/blobs/" + blobSHA, map[string]any{"sha": blobSHA, "size": 6, "encoding": "base64", "content": "!invalid"}, 3, "blob_encoding"},
		{"blobHash", "/git/blobs/" + blobSHA, map[string]any{"sha": blobSHA, "size": 6, "encoding": "base64", "content": "aGVsbG8h"}, 3, "blob_identity"},
		{"blobSize", "/git/blobs/" + blobSHA, map[string]any{"sha": blobSHA, "size": 7, "encoding": "base64", "content": "aGVsbG8K"}, 3, "blob_schema"},
		{"custom", "/actions/oidc/customization/sub", map[string]any{"use_default": false, "include_claim_keys": []any{"repo", "context"}}, 2, "custom_subject_unsupported"},
		{"modeUnknown", "/actions/oidc/customization/sub", map[string]any{"use_default": true}, 2, "subject_mode_unresolved"},
		{"oidcType", "/actions/oidc/customization/sub", map[string]any{"use_default": "true"}, 3, "oidc_schema"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
				if strings.Contains(req.URL.Path, "production-deploy") && strings.HasSuffix(req.URL.Path, tc.suffix) {
					return response(200, tc.value), nil, true
				}
				return nil, nil, false
			}}
			o, d := setup(t, s)
			code, err := runWith(context.Background(), o, d)
			if code != tc.exit {
				t.Fatal(code, err)
			}
			m := readManifest(t, o.Out)
			found := false
			for _, issue := range m.Issues {
				if issue.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Fatal(m.Issues)
			}
			if m.Inventory.Readiness != "partial" {
				t.Fatal(m.Inventory)
			}
		})
	}
}

func TestStrictResponses(t *testing.T) {
	for _, body := range []string{`{"id":1,"id":2}`, `{} {}`, `{"name":"\ud800"}`, `{"x":"�"}`, `{"x":`, strings.Repeat("[", 65) + strings.Repeat("]", 65)} {
		s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
			if req.URL.Path == "/repos/ghostid-lab/production-deploy" {
				r := response(200, nil)
				r.Body = io.NopCloser(strings.NewReader(body))
				return r, nil, true
			}
			return nil, nil, false
		}}
		o, d := setup(t, s)
		code, _ := runWith(context.Background(), o, d)
		if code != 3 {
			t.Fatal(code, body)
		}
		m := readManifest(t, o.Out)
		if len(m.Inventory.IncludedRepositories) != 1 {
			t.Fatal(m.Inventory)
		}
	}
}

func TestRetries(t *testing.T) {
	for _, status := range []int{429, 403, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			s := &simulation{override: func(req *http.Request, n int) (*http.Response, error, bool) {
				if strings.HasSuffix(req.URL.Path, "/tags") && n == 1 {
					return response(status, map[string]any{"message": testToken}, "Retry-After", "1", "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1791979202"), nil, true
				}
				return nil, nil, false
			}}
			o, d := setup(t, s)
			sleeps := []time.Duration{}
			d.sleep = func(_ context.Context, delay time.Duration) error { sleeps = append(sleeps, delay); return nil }
			code, err := runWith(context.Background(), o, d)
			if code != 0 {
				t.Fatal(code, err)
			}
			m := readManifest(t, o.Out)
			if len(m.Issues) != 0 {
				t.Fatal(m.Issues)
			}
			retries := 0
			for _, op := range m.Operations {
				if op.Outcome == "retry" {
					retries++
					if op.Wait < 1 {
						t.Fatal(op)
					}
				}
			}
			if retries != 2 || len(sleeps) == 0 {
				t.Fatal(retries, sleeps)
			}
		})
	}
	for _, status := range []int{401, 403, 404} {
		s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
			if strings.HasSuffix(req.URL.Path, "/tags") {
				return response(status, map[string]any{"message": testToken}), nil, true
			}
			return nil, nil, false
		}}
		o, d := setup(t, s)
		runWith(context.Background(), o, d)
		for path, n := range s.counts {
			if strings.Contains(path, "/tags") && n != 1 {
				t.Fatal(status, path, n)
			}
		}
	}
}

func TestRateWait(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		retry, reset string
		attempt      int
		want         time.Duration
	}{{"", "", 1, time.Minute}, {"", "", 2, 2 * time.Minute}, {"5", "1010", 1, 10 * time.Second}, {"999999999", "", 1, 24 * time.Hour}, {"garbage", "", 1, 24 * time.Hour}} {
		h := http.Header{}
		h.Set("Retry-After", tc.retry)
		h.Set("X-RateLimit-Reset", tc.reset)
		if got := rateDelay(h, now, tc.attempt); got != tc.want {
			t.Fatal(got, tc.want)
		}
	}
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if strings.Contains(req.URL.Path, "production-deploy") && strings.HasSuffix(req.URL.Path, "/tags") {
			return response(429, nil, "Retry-After", "300"), nil, true
		}
		return nil, nil, false
	}}
	o, d := setup(t, s)
	code, _ := runWith(context.Background(), o, d)
	if code != 2 {
		t.Fatal(code)
	}
	m := readManifest(t, o.Out)
	if len(m.Inventory.IncludedRepositories) != 1 || s.counts["/repos/ghostid-lab/production-deploy/tags?per_page=100&page=1"] != 1 {
		t.Fatal(m.Inventory, s.counts)
	}
}

func TestOIDCDriftAndDeclared(t *testing.T) {
	t.Run("drift", func(t *testing.T) {
		s := &simulation{override: func(req *http.Request, n int) (*http.Response, error, bool) {
			if strings.Contains(req.URL.Path, "production-deploy") && strings.HasSuffix(req.URL.Path, "/actions/oidc/customization/sub") && n == 2 {
				return response(200, map[string]any{"use_default": true, "sub_claim_prefix": "repo:ghostid-lab@123456/production-deploy@456789"}), nil, true
			}
			return nil, nil, false
		}}
		o, d := setup(t, s)
		code, _ := runWith(context.Background(), o, d)
		if code != 2 {
			t.Fatal(code)
		}
		m := readManifest(t, o.Out)
		if m.Repositories[1].Stable || len(m.Inventory.IncludedRepositories) != 1 {
			t.Fatal(m.Inventory)
		}
	})
	t.Run("declared", func(t *testing.T) {
		s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
			if strings.HasSuffix(req.URL.Path, "/actions/oidc/customization/sub") {
				return response(200, map[string]any{"use_default": true}), nil, true
			}
			return nil, nil, false
		}}
		o, d := setup(t, s)
		b, _ := json.Marshal(testRequest("legacy"))
		os.WriteFile(o.Request, b, 0600)
		code, err := runWith(context.Background(), o, d)
		if code != 0 {
			t.Fatal(code, err)
		}
		m := readManifest(t, o.Out)
		for _, r := range m.Repositories {
			if r.SubjectMode.Source != "operator_declared" {
				t.Fatal(r.SubjectMode)
			}
		}
	})
}

func TestEmptyAndAbsentSource(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
			if strings.HasSuffix(req.URL.Path, "/branches") {
				return response(200, []any{}), nil, true
			}
			return nil, nil, false
		}}
		o, d := setup(t, s)
		code, _ := runWith(context.Background(), o, d)
		if code != 2 {
			t.Fatal(code)
		}
		m := readManifest(t, o.Out)
		if m.Inventory.Readiness != "unavailable" {
			t.Fatal(m.Inventory)
		}
		for _, r := range m.Repositories {
			if r.Snapshot.Status != "empty_repository" {
				t.Fatal(r.Snapshot)
			}
		}
		for _, path := range s.calls {
			if strings.Contains(path, "/git/") {
				t.Fatal(path)
			}
		}
	})
	t.Run("absent", func(t *testing.T) {
		s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
			if strings.HasSuffix(req.URL.Path, "/git/trees/"+rootSHA) {
				return response(200, map[string]any{"sha": rootSHA, "truncated": false, "tree": []any{}}), nil, true
			}
			return nil, nil, false
		}}
		o, d := setup(t, s)
		code, err := runWith(context.Background(), o, d)
		if code != 0 {
			t.Fatal(code, err)
		}
		m := readManifest(t, o.Out)
		for _, r := range m.Repositories {
			if r.Snapshot.Status != "directory_absent" || r.Catalog[0].Relationship != "catalog_only" {
				t.Fatal(r.Snapshot, r.Catalog)
			}
		}
	})
}

func TestLimits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Limits)
	}{{"response", func(l *Limits) { l.ResponseBytes = 5 }}, {"aggregate", func(l *Limits) { l.AllResponseBytes = 200 }}, {"attempts", func(l *Limits) { l.HTTPAttempts = 2 }}, {"contexts", func(l *Limits) { l.Contexts = 1 }}, {"blob", func(l *Limits) { l.BlobBytes = 5 }}, {"files", func(l *Limits) { l.AllWorkflowFiles = 1 }}, {"tree", func(l *Limits) { l.TreeEntries = 0 }}} {
		t.Run(tc.name, func(t *testing.T) {
			o, d := setup(t, &simulation{})
			tc.change(&d.limits)
			code, err := runWith(context.Background(), o, d)
			if code != 2 {
				t.Fatal(code, err)
			}
			m := readManifest(t, o.Out)
			if m.Inventory.Readiness == "full" {
				t.Fatal(m.Inventory)
			}
		})
	}
}

func TestExpansionCap(t *testing.T) {
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if strings.HasSuffix(req.URL.Path, "/branches") {
			page := req.URL.Query().Get("page")
			rows := []any{}
			offset := 0
			if page == "2" {
				offset = 100
			}
			for i := 0; i < 100; i++ {
				name := "branch-" + strconv.Itoa(i+offset)
				if i == 0 && offset == 0 {
					name = "main"
				}
				rows = append(rows, map[string]any{"name": name, "commit": map[string]any{"sha": commitSHA}})
			}
			if page == "1" {
				return response(200, rows, "Link", "<https://api.github.com"+req.URL.Path+"?page=2&per_page=100>; rel=\"next\""), nil, true
			}
			return response(200, rows), nil, true
		}
		return nil, nil, false
	}}
	o, d := setup(t, s)
	r := testRequest("auto")
	r.Audiences = []string{}
	for i := 0; i < 32; i++ {
		r.Audiences = append(r.Audiences, "aud-"+strconv.Itoa(i))
	}
	b, _ := json.Marshal(r)
	os.WriteFile(o.Request, b, 0600)
	code, err := runWith(context.Background(), o, d)
	if code != 2 {
		t.Fatal(code, err)
	}
	m := readManifest(t, o.Out)
	if m.Inventory.Readiness != "unavailable" || m.Counts.ObservedContexts != 400 || m.Counts.ContextsIncluded != 0 {
		t.Fatal(m.Inventory, m.Counts)
	}
}

func TestDuplicateAndConflictingRows(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
			if strings.HasSuffix(req.URL.Path, "/tags") {
				sha := commitSHA
				if conflict {
					sha = rootSHA
				}
				return response(200, []any{map[string]any{"name": "v1", "commit": map[string]any{"sha": commitSHA}}, map[string]any{"name": "v1", "commit": map[string]any{"sha": sha}}}), nil, true
			}
			return nil, nil, false
		}}
		o, d := setup(t, s)
		code, err := runWith(context.Background(), o, d)
		want := 2
		if conflict {
			want = 3
		}
		if code != want {
			t.Fatal(code, err)
		}
		m := readManifest(t, o.Out)
		if m.Inventory.Readiness != "partial" {
			t.Fatal(m.Inventory)
		}
		if conflict && m.Counts.ContextsIncluded != 2 {
			t.Fatal(m.Counts)
		}
	}
}

func TestOutputPreflight(t *testing.T) {
	for _, path := range []string{"", `\\server\share\new`, `\\?\C:\new`, "CON", "aux.txt", "new.", "new ", "bad*name", "bad\x00name", "../new"} {
		if _, err := outputPath(path); err == nil {
			t.Fatal(path)
		}
	}
	o, d := setup(t, &simulation{})
	if err := os.Mkdir(o.Out, 0700); err != nil {
		t.Fatal(err)
	}
	if code, _ := runWith(context.Background(), o, d); code != 3 {
		t.Fatal(code)
	}
	for _, token := range []string{"", "space token", "line\ntoken", strings.Repeat("x", 4097)} {
		o, d := setup(t, &simulation{})
		d.getenv = func(string) string { return token }
		if code, _ := runWith(context.Background(), o, d); code != 3 {
			t.Fatal(code)
		}
		if _, err := os.Stat(o.Out); !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestPublicationFaults(t *testing.T) {
	if err := writeBytes(shortWriter{}, []byte("data")); err != io.ErrShortWrite {
		t.Fatal(err)
	}
	for _, fault := range []string{"hash", "race", "cleanup", "write", "budget"} {
		t.Run(fault, func(t *testing.T) {
			o, d := setup(t, &simulation{})
			d.publish = func(w workspace, m Manifest, f map[string][]byte) error {
				if fault == "hash" {
					f[m.Inventory.Artifact.File] = []byte("changed")
				}
				if fault == "race" {
					os.Mkdir(w.out, 0700)
				}
				if fault == "cleanup" {
					w.scratch = filepath.Join(w.scratch, "bad\x00component")
				}
				if fault == "write" {
					os.RemoveAll(w.stage)
					os.WriteFile(w.stage, []byte("file"), 0600)
				}
				if fault == "budget" {
					m.Limits.ArtifactBytes = 1
				}
				return w.publish(m, f)
			}
			code, err := runWith(context.Background(), o, d)
			if code != 3 || err == nil {
				t.Fatal(code, err)
			}
			if _, err := os.Stat(filepath.Join(o.Out, "collection.json")); !os.IsNotExist(err) {
				t.Fatal("promoted failed bundle", err)
			}
		})
	}
}

func TestCancellationAndTLS(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		o, d := setup(t, &simulation{})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		code, err := runWith(ctx, o, d)
		if code != 3 {
			t.Fatal(code, err)
		}
		m := readManifest(t, o.Out)
		if m.Inventory.Readiness != "unavailable" || len(m.Operations) != 0 {
			t.Fatal(m.Inventory)
		}
	})
	t.Run("TLS", func(t *testing.T) {
		s := &simulation{override: func(*http.Request, int) (*http.Response, error, bool) { return nil, x509.UnknownAuthorityError{}, true }}
		o, d := setup(t, s)
		code, err := runWith(context.Background(), o, d)
		if code != 3 {
			t.Fatal(code, err)
		}
		m := readManifest(t, o.Out)
		if len(m.Operations) != 1 {
			t.Fatal(m.Operations)
		}
	})
}

func TestSecretReflection(t *testing.T) {
	for _, token := range []string{testToken, "secret<&>token"} {
		s := &simulation{}
		o, d := setup(t, s)
		d.getenv = func(string) string { return token }
		d.do = func(req *http.Request) (*http.Response, error) {
			req.Header.Set("Authorization", "Bearer "+testToken)
			m := metadata("experimental")
			m["owner"].(map[string]any)["type"] = token
			return response(200, m), nil
		}
		code, err := runWith(context.Background(), o, d)
		if code != 3 || err == nil {
			t.Fatal(code, err)
		}
		if _, err := os.Stat(filepath.Join(o.Out, "collection.json")); !os.IsNotExist(err) {
			t.Fatal("reflection published")
		}
	}
}

func TestManifestValidation(t *testing.T) {
	o, d := setup(t, &simulation{})
	var original Manifest
	var files map[string][]byte
	d.publish = func(w workspace, m Manifest, f map[string][]byte) error {
		original = m
		files = f
		return w.publish(m, f)
	}
	if code, err := runWith(context.Background(), o, d); code != 0 {
		t.Fatal(code, err)
	}
	for _, change := range []func(*Manifest){func(m *Manifest) { m.ExitCode = 2 }, func(m *Manifest) { m.Counts.ContextsIncluded++ }, func(m *Manifest) { m.Repositories[0].BindingVerified = false }, func(m *Manifest) { m.Inventory.Artifact.SHA256 = strings.Repeat("0", 64) }, func(m *Manifest) { m.Operations[0].ID = 999 }, func(m *Manifest) { m.Repositories[0].Snapshot.Workflows[0].Artifact.File = "../escape" }, func(m *Manifest) { m.Inventory.Provenance[1].ObservedSHA = ptr(rootSHA) }, func(m *Manifest) { m.Inventory.Provenance[1].SelectionPointer = "/repositories/0" }, func(m *Manifest) { m.Inventory.Provenance = m.Inventory.Provenance[1:] }, func(m *Manifest) { m.Repositories[0].SelectionPointer = "/repositories/0" }} {
		b, _ := json.Marshal(original)
		var m Manifest
		json.Unmarshal(b, &m)
		change(&m)
		if err := validateManifest(m, files); err == nil {
			t.Fatal("accepted inconsistent manifest")
		}
	}
	var independent struct {
		Version        int               `json:"version"`
		Status         string            `json:"status"`
		Exit           int               `json:"exit_code"`
		Analysis       bool              `json:"analysis_performed"`
		Scope          string            `json:"scope"`
		Request        json.RawMessage   `json:"request"`
		Authentication string            `json:"authentication"`
		API            json.RawMessage   `json:"api"`
		Collector      json.RawMessage   `json:"collector"`
		Started        string            `json:"started_at"`
		Finished       string            `json:"finished_at"`
		Limits         json.RawMessage   `json:"limits"`
		Counts         json.RawMessage   `json:"counts"`
		Repositories   []json.RawMessage `json:"repositories"`
		Inventory      json.RawMessage   `json:"inventory"`
		Operations     []json.RawMessage `json:"operations"`
		Issues         []json.RawMessage `json:"issues"`
		Qualifications []json.RawMessage `json:"qualifications"`
	}
	b, _ := os.ReadFile(filepath.Join(o.Out, "collection.json"))
	decode(t, b, &independent)
	var fields map[string]json.RawMessage
	json.Unmarshal(b, &fields)
	want := []string{"version", "status", "exit_code", "analysis_performed", "scope", "request", "authentication", "api", "collector", "started_at", "finished_at", "limits", "counts", "repositories", "inventory", "operations", "issues", "qualifications"}
	if len(fields) != len(want) || independent.Version != 1 || independent.Status != "complete" || independent.Analysis {
		t.Fatal(independent)
	}
	for _, k := range want {
		if _, ok := fields[k]; !ok {
			t.Fatal(k)
		}
	}
}

func TestOrdering(t *testing.T) {
	var baseline []byte
	for _, reverse := range []bool{false, true} {
		s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
			if strings.HasSuffix(req.URL.Path, "/tags") {
				rows := []any{map[string]any{"name": "z", "commit": map[string]any{"sha": commitSHA}}, map[string]any{"name": "A", "commit": map[string]any{"sha": commitSHA}}}
				if reverse {
					rows[0], rows[1] = rows[1], rows[0]
				}
				return response(200, rows), nil, true
			}
			return nil, nil, false
		}}
		o, d := setup(t, s)
		code, err := runWith(context.Background(), o, d)
		if code != 0 {
			t.Fatal(code, err)
		}
		b, _ := os.ReadFile(filepath.Join(o.Out, "inventory.json"))
		if baseline == nil {
			baseline = b
		} else if !bytes.Equal(baseline, b) {
			t.Fatal(string(b), string(baseline))
		}
	}
}

func TestSafeErrors(t *testing.T) {
	if Code(errors.New(testToken)) != "collection_failed" {
		t.Fatal("unsafe error")
	}
}
