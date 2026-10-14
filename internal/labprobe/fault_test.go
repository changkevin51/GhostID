package labprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

func TestComparison(t *testing.T) {
	for _, tc := range []struct {
		decision  policy.Decision
		obs       string
		qualified bool
		want      string
	}{
		{policy.MatchesTrust, "session_confirmed", true, "admission_agreement"},
		{policy.DoesNotMatchTrust, "authorization_denied", true, "nonadmission_consistent"},
		{policy.DoesNotMatchTrust, "session_confirmed", true, "discrepancy"},
		{policy.MatchesTrust, "authorization_denied", true, "discrepancy"},
		{policy.Indeterminate, "session_confirmed", true, "inconclusive"},
		{policy.DoesNotMatchTrust, "token_provider_error", true, "inconclusive"},
		{policy.DoesNotMatchTrust, "authorization_denied", false, "pending_phase_validation"},
		{policy.MatchesTrust, "transient_error", true, "inconclusive"},
	} {
		if got := compare(tc.decision, tc.obs, tc.qualified); got.Status != tc.want {
			t.Fatalf("%+v got %s", tc, got.Status)
		}
	}
}

func TestTokenBoundary(t *testing.T) {
	f := testFixture(t, "immutable")
	ids, _ := check.ParseCandidates(f.f.files["candidates.json"])
	r := RunInfo{Repository: f.e.Repositories["approved"].Name, Commit: strings.Repeat("c", 40), WorkflowRef: f.e.Repositories["approved"].Name + "/.github/workflows/ghostid-probe.yml@refs/heads/main", WorkflowSHA: strings.Repeat("c", 40), ID: "1001", Attempt: "1"}
	c := Claims{issuer, audience, ids[0].Identity.Sub, r.Repository, "456789", "ghostid-lab", "123456", "refs/heads/main", "workflow_dispatch", f.clock.Unix(), f.clock.Unix(), f.clock.Unix() + 300, r.ID, r.Attempt, r.Commit, r.WorkflowRef, r.WorkflowSHA}
	for _, tc := range []struct {
		name, key string
		value     any
	}{
		{"issuer", "iss", "https://invalid.example"}, {"audience", "aud", "other"}, {"array_audience", "aud", []string{audience}},
		{"expired", "exp", f.clock.Unix() - 1}, {"future", "iat", f.clock.Unix() + 120}, {"stale", "iat", f.clock.Unix() - 300}, {"nbf", "nbf", f.clock.Unix() + 120},
		{"context", "ref", "refs/heads/feature/demo"}, {"event", "event_name", "pull_request"}, {"repo_id", "repository_id", "987654"},
		{"owner_id", "repository_owner_id", "999999"}, {"run", "run_id", "1002"}, {"workflow", "workflow_sha", strings.Repeat("d", 40)},
		{"environment", "environment", "production"}, {"runner", "runner_environment", "self-hosted"}, {"legacy", "sub", "repo:ghostid-lab/production-deploy:ref:refs/heads/main"},
		{"uncovered", "sub", "repo:ghostid-lab@123456/missing@999999:ref:refs/heads/main"}, {"missing", "aud", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := json.Marshal(c)
			var m map[string]any
			json.Unmarshal(b, &m)
			m["runner_environment"] = "github-hosted"
			m[tc.key] = tc.value
			b, _ = json.Marshal(m)
			token := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + base64.RawURLEncoding.EncodeToString(b) + ".synthetic"
			got, err := tokenClaims(token, f.e, "approved", r, ids, f.clock)
			if err == nil || !reflect.DeepEqual(got, Claims{}) {
				t.Fatal("invalid token context retained")
			}
		})
	}
	if _, err := tokenClaims(testJWT(c), f.e, "approved", r, ids, f.clock); err != nil {
		t.Fatal(err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTokenHTTP(t *testing.T) {
	called := 0
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		called++
		if r.Header.Get("Authorization") != "Bearer PRIVATE_BEARER_SENTINEL" || r.URL.Query().Get("audience") != audience {
			t.Fatal("request encoding")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"value":"synthetic.token.value"}`)), Header: http.Header{}}, nil
	})}
	got, err := fetchToken(context.Background(), "https://pipelines.actions.githubusercontent.com/oidc?existing=a%20b", "PRIVATE_BEARER_SENTINEL", client)
	if err != nil || got != "synthetic.token.value" || called != 1 {
		t.Fatal("request failed")
	}
	for _, endpoint := range []string{"http://pipelines.actions.githubusercontent.com/oidc", "https://evil.example/oidc", "https://actions.githubusercontent.com.evil.example/oidc", "https://user:pass@pipelines.actions.githubusercontent.com/oidc", "https://pipelines.actions.githubusercontent.com:444/oidc", "https://pipelines.actions.githubusercontent.com/oidc#fragment"} {
		if _, err := fetchToken(context.Background(), endpoint, "PRIVATE_BEARER_SENTINEL", client); err == nil {
			t.Fatal("unsafe endpoint")
		}
	}
	if called != 1 {
		t.Fatal("bearer sent to rejected endpoint")
	}
	client.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		called++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://evil.example"}}, Body: io.NopCloser(strings.NewReader("SECRET_BODY_SENTINEL"))}, nil
	})
	_, err = fetchToken(context.Background(), "https://pipelines.actions.githubusercontent.com/oidc", "PRIVATE_BEARER_SENTINEL", client)
	if err == nil || strings.Contains(err.Error(), "SENTINEL") || called != 2 {
		t.Fatal("redirect or raw error")
	}
}

func TestStructuredErrors(t *testing.T) {
	n := 254
	for _, tc := range []struct{ code, want string }{{"AccessDenied", "authorization_denied"}, {"InvalidIdentityToken", "token_provider_error"}, {"ExpiredToken", "token_provider_error"}, {"IDPRejectedClaim", "token_provider_error"}, {"IDPCommunicationError", "token_provider_error"}, {"ThrottlingException", "transient_error"}, {"NoCredentials", "configuration_error"}} {
		b, _ := json.Marshal(map[string]string{"Code": tc.code, "Message": "SECRET_MESSAGE_SENTINEL"})
		kind, code, _, err := errorObservation(capture{errs: b, exit: &n})
		if err != nil || kind != tc.want || code == nil || *code != tc.code {
			t.Fatalf("%s: %s", tc.code, kind)
		}
	}
	for _, b := range []string{`{"Code":"AccessDenied"}`, `{"Code":"SECRET_CODE_SENTINEL","Message":"secret"}`, `{"Code":"AccessDenied","Message":"x","Code":"AccessDenied"}`, `An error occurred (AccessDenied)`, ``} {
		kind, code, _, err := errorObservation(capture{errs: []byte(b), exit: &n})
		if err == nil || kind != "protocol_error" || code != nil || strings.Contains(err.Error(), "SENTINEL") {
			t.Fatal("unsupported error accepted")
		}
	}
}

func TestIsolationAndCleanup(t *testing.T) {
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ENDPOINT_URL_STS", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "HTTPS_PROXY", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "PYTHONPATH"} {
		t.Setenv(k, "AMBIENT_SENTINEL")
	}
	home, err := privateDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	if strings.Contains(strings.Join(isolatedEnv(home), "\n"), "AMBIENT_SENTINEL") {
		t.Fatal("ambient credentials/settings survived")
	}
	f := testFixture(t, "legacy")
	s := f.snapshot(t, "narrow", "before", f.clock, filepath.Join(f.root, "before"))
	claims := Claims{Issued: f.clock.Unix(), Expires: f.clock.Unix() + 300}
	a := assume(context.Background(), func(context.Context, string, []string, []string) capture {
		return capture{err: fail("process_timeout", 2)}
	}, "unused", home, f.e, s, "safe-session", "TOKEN_SENTINEL", claims, func() time.Time { return f.clock })
	if a.Observation != "transient_error" {
		t.Fatal(a.Observation)
	}
	if _, err := os.Stat(filepath.Join(home, "token")); !os.IsNotExist(err) {
		t.Fatal("token remains")
	}
	if buildRevision(testGhost, "ghostid-probe", f.e.Revision) == nil {
		t.Fatal("wrong build provenance accepted")
	}
	if err := publish(filepath.Join(f.root, "fresh"), map[string][]byte{"summary.md": []byte("safe")}); err != nil {
		t.Fatal(err)
	}
	if publish(filepath.Join(f.root, "fresh"), map[string][]byte{"summary.md": []byte("stale")}) == nil {
		t.Fatal("stale output reused")
	}
}

func TestPolicyEncoding(t *testing.T) {
	v := map[string]any{"Version": "2012-10-17", "Statement": []any{}}
	b, kind, err := extractPolicy(v)
	if err != nil || kind != "decoded_object" {
		t.Fatal(err)
	}
	encoded := "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%7D"
	b2, kind, err := extractPolicy(encoded)
	if err != nil || kind != "url_encoded_string" {
		t.Fatal(err)
	}
	h, _ := canonical(b)
	h2, _ := canonical(b2)
	if h != h2 {
		t.Fatal("encoding mismatch")
	}
	if _, _, err := extractPolicy(string(b)); err == nil {
		t.Fatal("ambiguous string decoded")
	}
	v = map[string]any{"Version": "2012-10-17", "Statement": []any{}, "opaque": "literal%3A+value"}
	b, _, err = extractPolicy(v)
	if err != nil || !strings.Contains(string(b), "literal%3A+value") {
		t.Fatal("double decoding")
	}
}

func TestIncompleteAndDrift(t *testing.T) {
	f := testFixture(t, "legacy")
	at := f.clock
	snap := filepath.Join(f.root, "snapshots", "broad", "before")
	f.snapshot(t, "broad", "before", at, snap)
	f.clock = at.Add(time.Second)
	a := filepath.Join(f.root, "runs", "approved")
	f.probe(t, snap, "approved", "success", "", a)
	f.clock = at.Add(10 * time.Second)
	f.probe(t, snap, "experimental", "success", a, filepath.Join(f.root, "runs", "experimental"))
	after := filepath.Join(f.root, "snapshots", "broad", "after")
	s := f.snapshot(t, "broad", "after", at.Add(35*time.Second), after)
	s.Role.ID = "AROADIFFERENT123456789"
	s.Readbacks[0].RoleID = s.Role.ID
	b, _ := jsonBytes(s)
	put(after, "snapshot.json", b)
	suite, err := collect(Options{Runs: filepath.Join(f.root, "runs"), Snapshots: filepath.Join(f.root, "snapshots"), Cleanup: filepath.Join(f.root, "absent")}, f.e, f.eb)
	if err != nil || suite.Exit != 2 || suite.Completion != "implementation_ready" || suite.Counts.OutsideContract != 1 || suite.Counts.NotRun != 4 {
		t.Fatalf("%+v %v", suite, err)
	}
	for _, row := range suite.Cases {
		if row.Phase == "broad" && row.Comparison.Status != "inconclusive" {
			t.Fatal("drift became agreement")
		}
	}
	if len(suite.Errors) == 0 || !strings.Contains(string(suiteSummary(suite)), "outside-contract") {
		t.Fatal("known finding lost")
	}
}

func TestUnexpectedSuccessRetained(t *testing.T) {
	p := Probe{Case: "experimental", Phase: "narrow", Static: &Static{Row: check.CandidateResult{Evaluation: policy.Result{Decision: policy.DoesNotMatchTrust}}}, ClaimedToken: &Claims{}, Attempts: []Attempt{{Observation: "session_confirmed"}, {Observation: "authorization_denied"}}}
	if probeVerdict(p, true) != 1 {
		t.Fatal("later denial erased unexpected success")
	}
}

func TestStrictInputsAndEscaping(t *testing.T) {
	f := testFixture(t, "legacy")
	for _, data := range [][]byte{[]byte(`{"version":1}`), append(f.eb, []byte(`{}`)...), []byte(strings.Replace(string(f.eb), `"version": 1`, `"version": 1.0`, 1)), []byte(strings.Replace(string(f.eb), `"region": "us-east-1"`, `"region": "us-gov-west-1"`, 1))} {
		var e Experiment
		if strict(data, &e) == nil && validateExperiment(e) == nil {
			t.Fatal("bad input accepted")
		}
	}
	s := quoted("quotes\" backslash\\\n\t\x1b\x7f\u200b\u202eé <script> ` ::error::")
	for _, r := range s {
		if r > 127 || r == '\n' || r == '\x1b' {
			t.Fatal("unsafe display")
		}
	}
	if strings.Contains(s, "<script>") || strings.Contains(s, "`") {
		t.Fatal("markup unescaped")
	}
}

func TestAWSCLIProtocol(t *testing.T) {
	tool := os.Getenv("GHOSTID_PROBE_AWSCLI")
	if tool == "" {
		t.Skip("explicit installed AWS CLI protocol test")
	}
	binary, _, err := executable(tool)
	if err != nil {
		t.Fatal(err)
	}
	home, err := privateDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	if err := verifyAWS(context.Background(), execute, binary, isolatedEnv(home)); err != nil {
		t.Fatal(err)
	}
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get("Authorization") != "" {
			t.Error("synthetic unsigned request authenticated")
		}
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(403)
		io.WriteString(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>SYNTHETIC_ERROR_SENTINEL</Message></Error><RequestId>11111111-2222-3333-4444-555555555555</RequestId></ErrorResponse>`)
	}))
	defer server.Close()
	args := []string{"sts", "get-caller-identity", "--no-sign-request", "--endpoint-url", server.URL}
	args = append(args, commonAWS("us-east-1")...)
	c := execute(context.Background(), binary, args, isolatedEnv(home))
	kind, code, _, err := errorObservation(c)
	if err != nil || kind != "authorization_denied" || code == nil || *code != "AccessDenied" || requests != 1 {
		t.Fatalf("installed protocol: %s %v, requests=%d", kind, err, requests)
	}
}
