package githubcollect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCaseAndExpectedIDs(t *testing.T) {
	s := &simulation{}
	o, d := setup(t, s)
	r := testRequest("auto")
	r.Repositories[0].Repository = "GHOSTID-LAB/PRODUCTION-DEPLOY"
	r.Repositories[0].ExpectedOwnerID = ptr("123456")
	r.Repositories[0].ExpectedRepositoryID = ptr("456789")
	b, _ := json.Marshal(r)
	os.WriteFile(o.Request, b, 0600)
	original := d.do
	d.do = func(req *http.Request) (*http.Response, error) {
		req.URL.Path = strings.ToLower(req.URL.Path)
		return original(req)
	}
	if code, err := runWith(context.Background(), o, d); code != 0 {
		t.Fatal(code, err)
	}
	m := readManifest(t, o.Out)
	if m.Repositories[1].Before.FullName != "ghostid-lab/production-deploy" {
		t.Fatal(m.Repositories)
	}
	o, d = setup(t, &simulation{})
	r = testRequest("auto")
	r.Repositories[0].ExpectedRepositoryID = ptr("1")
	b, _ = json.Marshal(r)
	os.WriteFile(o.Request, b, 0600)
	if code, _ := runWith(context.Background(), o, d); code != 3 {
		t.Fatal(code)
	}
	m = readManifest(t, o.Out)
	if len(m.Inventory.IncludedRepositories) != 1 {
		t.Fatal(m.Inventory)
	}
}

func TestGlobalLinkFailure(t *testing.T) {
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if strings.HasSuffix(req.URL.Path, "/tags") {
			return response(200, []any{}, "Link", "<https://evil.example/data?page=2&per_page=100>; rel=\"next\""), nil, true
		}
		return nil, nil, false
	}}
	o, d := setup(t, s)
	if code, _ := runWith(context.Background(), o, d); code != 3 {
		t.Fatal(code)
	}
	m := readManifest(t, o.Out)
	if len(m.Operations) != 3 || m.Counts.RepositoriesNotAttempted != 1 {
		t.Fatal(m.Counts)
	}
	for _, path := range s.calls {
		if strings.Contains(path, "evil") {
			t.Fatal(path)
		}
	}
}

func TestPageAndTotalFailures(t *testing.T) {
	for _, name := range []string{"page_limit", "empty_null", "total_drift", "cycle"} {
		t.Run(name, func(t *testing.T) {
			s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
				if strings.HasSuffix(req.URL.Path, "/environments") {
					if name == "empty_null" {
						return response(200, map[string]any{"total_count": 0, "environments": nil}), nil, true
					}
					if name == "total_drift" {
						return response(200, map[string]any{"total_count": 1, "environments": []any{}}), nil, true
					}
					page := "2"
					if name == "cycle" {
						page = "1"
					}
					return response(200, map[string]any{"total_count": 0, "environments": []any{}}, "Link", "<https://api.github.com"+req.URL.Path+"?page="+page+"&per_page=100>; rel=\"next\""), nil, true
				}
				return nil, nil, false
			}}
			o, d := setup(t, s)
			if name == "page_limit" {
				d.limits.Pages = 1
			}
			code, _ := runWith(context.Background(), o, d)
			want := 2
			if name == "empty_null" || name == "cycle" {
				want = 3
			}
			if code != want {
				t.Fatal(code)
			}
			m := readManifest(t, o.Out)
			if m.Inventory.Readiness == "full" {
				t.Fatal(m.Inventory)
			}
		})
	}
}

func TestClosingUnavailable(t *testing.T) {
	s := &simulation{override: func(req *http.Request, n int) (*http.Response, error, bool) {
		if strings.Contains(req.URL.Path, "production-deploy") && strings.HasSuffix(req.URL.Path, "/branches/main") && n == 2 {
			return response(404, nil), nil, true
		}
		return nil, nil, false
	}}
	o, d := setup(t, s)
	if code, _ := runWith(context.Background(), o, d); code != 2 {
		t.Fatal(code)
	}
	m := readManifest(t, o.Out)
	if m.Repositories[1].Stable || len(m.Inventory.IncludedRepositories) != 1 {
		t.Fatal(m.Inventory)
	}
}

func TestRequestDeadline(t *testing.T) {
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		<-req.Context().Done()
		return nil, req.Context().Err(), true
	}}
	o, d := setup(t, s)
	d.limits.RequestSeconds = 0
	if code, err := runWith(context.Background(), o, d); code != 2 {
		t.Fatal(code, err)
	}
	m := readManifest(t, o.Out)
	if m.Counts.HTTPAttempts != 6 {
		t.Fatal(m.Counts)
	}
}

func TestWaitCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if wait(ctx, time.Hour) == nil {
		t.Fatal("ignored cancellation")
	}
	if err := wait(context.Background(), time.Nanosecond); err != nil {
		t.Fatal(err)
	}
}

func TestReservationAndSymlink(t *testing.T) {
	o, _ := setup(t, &simulation{})
	w, err := prepare(o.Out)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if _, err := prepare(o.Out); err == nil {
		t.Fatal("accepted concurrent reservation")
	}
	root := t.TempDir()
	target := filepath.Join(root, "target")
	os.Mkdir(target, 0700)
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err == nil {
		if _, err := outputPath(filepath.Join(link, "out")); err == nil {
			t.Fatal("accepted symlink ancestor")
		}
	}
}

type truncatedBody struct{}

func (truncatedBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (truncatedBody) Close() error             { return nil }

func TestTruncatedBody(t *testing.T) {
	s := &simulation{override: func(*http.Request, int) (*http.Response, error, bool) {
		r := response(200, nil)
		r.Body = truncatedBody{}
		return r, nil, true
	}}
	o, d := setup(t, s)
	if code, _ := runWith(context.Background(), o, d); code != 3 {
		t.Fatal(code)
	}
	m := readManifest(t, o.Out)
	if len(m.Operations) != 2 {
		t.Fatal(m.Operations)
	}
}
