package githubcollect

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func invoke(t *testing.T, binary string, args ...string) ([]byte, int) {
	t.Helper()
	c := exec.Command(binary, args...)
	var out, errs bytes.Buffer
	c.Stdout, c.Stderr = &out, &errs
	err := c.Run()
	code := 0
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else {
			t.Fatal(err)
		}
	}
	if errs.Len() != 0 {
		t.Fatalf("stderr: %s", errs.String())
	}
	return out.Bytes(), code
}

func TestOfflineConsumption(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "ghostid")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, "./cmd/ghostid")
	build.Dir = filepath.Join("..", "..")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	for _, format := range []string{"legacy", "immutable"} {
		t.Run(format, func(t *testing.T) {
			s := &simulation{format: format}
			o, d := setup(t, s)
			if code, err := runWith(context.Background(), o, d); code != 0 {
				t.Fatal(code, err)
			}
			candidateBytes, code := invoke(t, binary, "generate", "--inventory", filepath.Join(o.Out, "inventory.json"))
			if code != 0 {
				t.Fatal(code)
			}
			prod := "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
			experimental := "repo:ghostid-lab/experimental:ref:refs/heads/main"
			pattern := "repo:ghostid-lab/*:ref:refs/heads/main"
			if format == "immutable" {
				prod = "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main"
				experimental = "repo:ghostid-lab@123456/experimental@987654:ref:refs/heads/main"
				pattern = "repo:ghostid-lab@123456/*:ref:refs/heads/main"
			}
			var candidates []identityOutput
			decode(t, candidateBytes, &candidates)
			want := []identityOutput{{testProvider, "sts.amazonaws.com", experimental}, {testProvider, "sts.amazonaws.com", prod}}
			if !reflect.DeepEqual(candidates, want) {
				t.Fatal(candidates)
			}
			role := "arn:aws:iam::123456789012:role/production-deploy"
			files := map[string]any{"contract.json": map[string]any{"version": 1, "roleArn": role, "approvedIdentities": []identityOutput{{testProvider, "sts.amazonaws.com", prod}}}}
			statement := func(effect, operator, sub string) map[string]any {
				return map[string]any{"Effect": effect, "Action": "sts:AssumeRoleWithWebIdentity", "Principal": map[string]any{"Federated": testProvider}, "Condition": map[string]any{"StringEquals": map[string]any{"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}, operator: map[string]any{"token.actions.githubusercontent.com:sub": sub}}}
			}
			// The scalar exact clause needs both keys in its one operator object.
			exact := func(effect, sub string) map[string]any {
				return map[string]any{"Effect": effect, "Action": "sts:AssumeRoleWithWebIdentity", "Principal": map[string]any{"Federated": testProvider}, "Condition": map[string]any{"StringEquals": map[string]any{"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": sub}}}
			}
			files["narrow.json"] = map[string]any{"Version": "2012-10-17", "Statement": []any{exact("Allow", prod)}}
			files["broad.json"] = map[string]any{"Version": "2012-10-17", "Statement": []any{statement("Allow", "StringLike", pattern)}}
			files["corrected.json"] = map[string]any{"Version": "2012-10-17", "Statement": []any{statement("Allow", "StringLike", pattern), exact("Deny", experimental)}}
			for name, v := range files {
				b, _ := json.Marshal(v)
				if err := os.WriteFile(filepath.Join(o.Out, name), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			candidatesPath := filepath.Join(o.Out, "candidates.json")
			os.WriteFile(candidatesPath, candidateBytes, 0600)
			for _, mode := range []string{"narrow", "broad", "corrected"} {
				for _, report := range []string{"json", "text"} {
					args := []string{"check", "--policy", filepath.Join(o.Out, mode+".json"), "--contract", filepath.Join(o.Out, "contract.json"), "--identities", candidatesPath, "--role", role, "--format", report}
					b, code := invoke(t, binary, args...)
					expected := 0
					if mode == "broad" {
						expected = 1
					}
					if code != expected {
						t.Fatalf("%s %s exit %d: %s", mode, report, code, b)
					}
					if report == "json" {
						var result checkOutput
						decode(t, b, &result)
						wantCounts := checkCounts{Checked: 2, Approved: 1, NotAdmitted: 1}
						if mode == "broad" {
							wantCounts = checkCounts{Checked: 2, Approved: 1, Violations: 1}
						}
						if result.Counts != wantCounts || len(result.Candidates) != 2 {
							t.Fatal(result)
						}
						for i, r := range result.Candidates {
							if r.Pointer != "/"+strconv.Itoa(i) || r.Identity != want[i] || r.Approved != (i == 1) {
								t.Fatal(r)
							}
						}
						exp := result.Candidates[0]
						if mode == "broad" {
							var v struct {
								Role     string   `json:"roleArn"`
								Contract string   `json:"contract_pointer"`
								Allowed  []string `json:"allowed_by"`
								Reason   string   `json:"reason"`
							}
							decode(t, exp.Violation, &v)
							if !reflect.DeepEqual(v.Allowed, []string{"/Statement/0"}) {
								t.Fatal(v)
							}
						}
						if mode == "corrected" && (exp.Evaluation.Resolution != "explicit_deny" || !reflect.DeepEqual(exp.Evaluation.DeniedBy, []string{"/Statement/1"})) {
							t.Fatal(exp)
						}
					} else {
						for _, sub := range []string{prod, experimental} {
							if !bytes.Contains(b, []byte(sub)) {
								t.Fatal(string(b))
							}
						}
						if mode == "broad" && !bytes.Contains(b, []byte("allowed_by: policy \"/Statement/0\"")) {
							t.Fatal(string(b))
						}
						if mode == "corrected" && !bytes.Contains(b, []byte("denied_by: policy \"/Statement/1\"")) {
							t.Fatal(string(b))
						}
					}
				}
			}
			for _, tc := range []struct {
				before, after                                                                       string
				code, added, removed, new, resolved, persistent, admitted, notAdmitted, noViolation int
			}{
				{"narrow", "broad", 1, 1, 0, 1, 0, 0, 1, 0, 1}, {"broad", "corrected", 0, 0, 1, 0, 1, 0, 1, 0, 1}, {"broad", "broad", 0, 0, 0, 0, 0, 1, 2, 0, 1}, {"narrow", "narrow", 0, 0, 0, 0, 0, 0, 1, 1, 2},
			} {
				for _, report := range []string{"json", "text"} {
					b, code := invoke(t, binary, "diff", "--before-policy", filepath.Join(o.Out, tc.before+".json"), "--after-policy", filepath.Join(o.Out, tc.after+".json"), "--contract", filepath.Join(o.Out, "contract.json"), "--identities", candidatesPath, "--role", role, "--format", report)
					if code != tc.code {
						t.Fatal(code, string(b))
					}
					if report == "json" {
						var result diffOutput
						decode(t, b, &result)
						want := diffCounts{Compared: 2, Added: tc.added, Removed: tc.removed, New: tc.new, Resolved: tc.resolved, Persistent: tc.persistent, Admitted: tc.admitted, NotAdmitted: tc.notAdmitted, NoViolation: tc.noViolation}
						if result.Counts != want {
							t.Fatal(result.Counts, want)
						}
					} else if !bytes.Contains(b, []byte("overall diff status:")) {
						t.Fatal(string(b))
					}
				}
			}
			testAdditionalConsumption(t, binary, format, o.Out, role)
		})
	}
}

func testAdditionalConsumption(t *testing.T, binary, format, policies, role string) {
	t.Helper()
	s := &simulation{format: format, override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if strings.Contains(req.URL.Path, "production-deploy") && strings.HasSuffix(req.URL.Path, "/git/blobs/"+blobSHA) {
			return response(403, nil), nil, true
		}
		if strings.HasSuffix(req.URL.Path, "/branches") {
			return response(200, []any{map[string]any{"name": "main", "commit": map[string]any{"sha": commitSHA}}, map[string]any{"name": "feature/demo", "commit": map[string]any{"sha": commitSHA}}}), nil, true
		}
		if strings.HasSuffix(req.URL.Path, "/tags") {
			return response(200, []any{map[string]any{"name": "v1", "commit": map[string]any{"sha": commitSHA}}}), nil, true
		}
		if strings.HasSuffix(req.URL.Path, "/environments") {
			return response(200, map[string]any{"total_count": 3, "environments": []any{map[string]any{"id": 1, "name": "A:B"}, map[string]any{"id": 2, "name": "A%3AB"}, map[string]any{"id": 3, "name": "déploy"}}}), nil, true
		}
		return nil, nil, false
	}}
	o, d := setup(t, s)
	r := testRequest("auto")
	r.Repositories[0].IncludePullRequestProbe = true
	r.Repositories[1].IncludePullRequestProbe = true
	b, _ := json.Marshal(r)
	os.WriteFile(o.Request, b, 0600)
	if code, err := runWith(context.Background(), o, d); code != 2 {
		t.Fatal(code, err)
	}
	m := readManifest(t, o.Out)
	if m.Inventory.Readiness != "partial" || m.Counts.ContextsIncluded != 14 {
		t.Fatal(m.Inventory, m.Counts)
	}
	b, code := invoke(t, binary, "generate", "--inventory", filepath.Join(o.Out, "inventory.partial.json"))
	if code != 0 {
		t.Fatal(code)
	}
	var ids []identityOutput
	decode(t, b, &ids)
	prefixes := []string{"repo:ghostid-lab/experimental", "repo:ghostid-lab/production-deploy"}
	if format == "immutable" {
		prefixes = []string{"repo:ghostid-lab@123456/experimental@987654", "repo:ghostid-lab@123456/production-deploy@456789"}
	}
	want := []identityOutput{}
	for _, prefix := range prefixes {
		for _, suffix := range []string{":ref:refs/heads/feature/demo", ":ref:refs/heads/main", ":ref:refs/tags/v1", ":environment:A%3AB", ":environment:déploy", ":pull_request"} {
			want = append(want, identityOutput{testProvider, "sts.amazonaws.com", prefix + suffix})
		}
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatal(ids, want)
	}
	candidateFile := filepath.Join(o.Out, "generated.json")
	os.WriteFile(candidateFile, b, 0600)
	for _, report := range []string{"json", "text"} {
		b, code := invoke(t, binary, "check", "--policy", filepath.Join(policies, "broad.json"), "--contract", filepath.Join(policies, "contract.json"), "--identities", candidateFile, "--role", role, "--format", report)
		if code != 2 {
			t.Fatal(code, string(b))
		}
		if report == "json" {
			var result checkOutput
			decode(t, b, &result)
			if result.Counts != (checkCounts{Checked: 12, Approved: 1, Violations: 1, NotAdmitted: 8, Indeterminate: 2}) {
				t.Fatal(result.Counts)
			}
			if result.Candidates[1].Status != "violation" || result.Candidates[4].Status != "indeterminate" || result.Candidates[10].Status != "indeterminate" {
				t.Fatal(result.Candidates)
			}
		} else if !bytes.Contains(b, []byte("status: indeterminate")) || !bytes.Contains(b, []byte("finding: Concrete static counterexample")) {
			t.Fatal(string(b))
		}
	}
}

func TestCollectorChild(t *testing.T) {
	if os.Getenv("GHOSTID_GITHUB_TEST_CHILD") != "1" {
		return
	}
	args := os.Args
	at := 0
	for i, a := range args {
		if a == "--" {
			at = i + 1
			break
		}
	}
	if at == 0 || len(args) < at+3 {
		os.Exit(3)
	}
	s := &simulation{}
	if args[at+2] == "partial" {
		s.override = func(req *http.Request, _ int) (*http.Response, error, bool) {
			if strings.HasSuffix(req.URL.Path, "/tags") {
				return response(403, map[string]any{"message": testToken}), nil, true
			}
			return nil, nil, false
		}
	}
	if args[at+2] == "error" {
		s.override = func(req *http.Request, _ int) (*http.Response, error, bool) {
			if strings.HasSuffix(req.URL.Path, "/tags") {
				return response(401, map[string]any{"message": testToken}), nil, true
			}
			return nil, nil, false
		}
	}
	d := deps{s.do, func() time.Time { return time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC) }, func(context.Context, time.Duration) error { return nil }, func(string) string { return testToken }, defaultLimits(), func(w workspace, m Manifest, f map[string][]byte) error { return w.publish(m, f) }}
	code, _ := runWith(context.Background(), Options{Request: args[at], Out: args[at+1]}, d)
	os.Exit(code)
}

func TestCompiledCollectionExits(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		mode string
		exit int
	}{{"complete", 0}, {"partial", 2}, {"error", 3}} {
		t.Run(tc.mode, func(t *testing.T) {
			o, _ := setup(t, &simulation{})
			cmd := exec.Command(binary, "-test.run=^TestCollectorChild$", "--", o.Request, o.Out, tc.mode)
			cmd.Env = append(os.Environ(), "GHOSTID_GITHUB_TEST_CHILD=1")
			var out, errs bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errs
			err := cmd.Run()
			code := 0
			if err != nil {
				if ex, ok := err.(*exec.ExitError); ok {
					code = ex.ExitCode()
				} else {
					t.Fatal(err)
				}
			}
			if code != tc.exit || out.Len() != 0 || errs.Len() != 0 {
				t.Fatal(code, out.String(), errs.String())
			}
			m := readManifest(t, o.Out)
			if m.ExitCode != tc.exit {
				t.Fatal(m.ExitCode)
			}
		})
	}
}
