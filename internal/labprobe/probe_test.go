package labprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/lab"
	"github.com/changkevin51/ghostid/internal/policy"
)

var testGhost string

func TestMain(m *testing.M) {
	if os.Getenv("GHOSTID_PROBE_TEST_CHILD") == "overflow" {
		fmt.Print(strings.Repeat("x", maxBytes+1))
		os.Exit(0)
	}
	d, err := os.MkdirTemp("", "ghostid-probe-tests-")
	if err != nil {
		panic(err)
	}
	testGhost = filepath.Join(d, "GhostID with spaces")
	if runtime.GOOS == "windows" {
		testGhost += ".exe"
	}
	c := exec.Command("go", "build", "-o", testGhost, "./cmd/ghostid")
	c.Dir = "../.."
	c.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off")
	if b, err := c.CombinedOutput(); err != nil {
		fmt.Fprintln(os.Stderr, string(b))
		os.RemoveAll(d)
		os.Exit(1)
	}
	n := m.Run()
	os.RemoveAll(d)
	os.Exit(n)
}

type fixture struct {
	e     Experiment
	eb    []byte
	f     frozen
	root  string
	clock time.Time
}

func testFixture(t *testing.T, style string) *fixture {
	t.Helper()
	root := t.TempDir()
	provider := "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	arn := "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust"
	// Runtime synthetic documents, not claimed Terraform or AWS captures.
	subs := []string{
		"repo:ghostid-lab/production-deploy:ref:refs/heads/main",
		"repo:ghostid-lab/production-deploy:ref:refs/heads/feature/demo",
		"repo:ghostid-lab/production-deploy:ref:refs/tags/v1",
		"repo:ghostid-lab/production-deploy:environment:production",
		"repo:ghostid-lab/production-deploy:pull_request",
		"repo:ghostid-lab/experimental:ref:refs/heads/main",
	}
	pattern := "repo:ghostid-lab/*:ref:refs/heads/main"
	if style == "immutable" {
		subs = []string{
			"repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main",
			"repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/feature/demo",
			"repo:ghostid-lab@123456/production-deploy@456789:ref:refs/tags/v1",
			"repo:ghostid-lab@123456/production-deploy@456789:environment:production",
			"repo:ghostid-lab@123456/production-deploy@456789:pull_request",
			"repo:ghostid-lab@123456/experimental@987654:ref:refs/heads/main",
		}
		pattern = "repo:ghostid-lab@123456/*:ref:refs/heads/main"
	}
	ids := []policy.Identity{}
	for _, s := range subs {
		ids = append(ids, policy.Identity{ProviderArn: provider, Aud: audience, Sub: s})
	}
	candidates, _ := jsonBytes(ids)
	contract, _ := jsonBytes(map[string]any{"version": 1, "roleArn": arn, "approvedIdentities": ids[:1]})
	inv, err := os.ReadFile("../../lab/terraform/examples/" + style + ".tfvars.json")
	if err != nil {
		t.Fatal(err)
	}
	var vars struct {
		Lab map[string]string `json:"lab"`
	}
	if json.Unmarshal(inv, &vars) != nil {
		t.Fatal("variables")
	}
	ib, err := os.ReadFile("../../testdata/inventories/six-contexts.json")
	if err != nil {
		t.Fatal(err)
	}
	if style == "immutable" {
		var m map[string]any
		json.Unmarshal(ib, &m)
		for i, r := range m["repositories"].([]any) {
			x := r.(map[string]any)
			x["subjectFormat"] = "immutable"
			x["ownerId"] = "123456"
			x["repositoryId"] = []string{"456789", "987654"}[i]
		}
		ib, _ = jsonBytes(m)
	}
	statement := func(effect, op, subject string) string {
		return fmt.Sprintf(`{"Effect":%q,"Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},%q:{"token.actions.githubusercontent.com:sub":%q}}}`, effect, provider, op, subject)
	}
	// Avoid duplicate StringEquals blocks in the exact statements.
	exact := func(effect, subject string) string {
		return fmt.Sprintf(`{"Effect":%q,"Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":%q}}}`, effect, provider, subject)
	}
	policies := map[string][]byte{
		"narrow":    []byte(`{"Version":"2012-10-17","Statement":[` + exact("Allow", subs[0]) + `]}` + "\n"),
		"broad":     []byte(`{"Version":"2012-10-17","Statement":[` + statement("Allow", "StringLike", pattern) + `]}` + "\n"),
		"corrected": []byte(`{"Version":"2012-10-17","Statement":[` + statement("Allow", "StringLike", pattern) + `,` + exact("Deny", subs[5]) + `]}` + "\n"),
	}
	parameters := vars.Lab
	parameters["role_name"] = "ghostid-lab-trust"
	parameters["role_path"] = "/ghostid-lab/"
	parameters["main_branch"] = "main"
	parameters["provider_mode"] = "reuse"
	files := map[string][]byte{"candidates.json": candidates, "contract.json": contract, "inventory.json": ib, "input.tfvars.json": inv, "role.txt": []byte(arn + "\n"), "resource.txt": []byte(resource + "\n")}
	for k, b := range policies {
		files["policy-"+k+".json"] = b
	}
	m := lab.Manifest{Version: 1, SourceKind: "configuration_render", TerraformVersion: lab.TerraformVersion, RoleArn: arn, ResourceAddress: resource, Parameters: parameters, Sources: []lab.Hash{}, Artifacts: []lab.Hash{}, GhostIDSHA256: strings.Repeat("a", 64)}
	for _, k := range []string{"candidates.json", "contract.json", "input.tfvars.json", "inventory.json", "policy-broad.json", "policy-corrected.json", "policy-narrow.json", "resource.txt", "role.txt"} {
		m.Artifacts = append(m.Artifacts, lab.Hash{Path: k, SHA256: digest(files[k])})
	}
	mb, _ := jsonBytes(m)
	e := Experiment{Version: 1, ID: "synthetic-block12", BundleHash: digest(mb), Revision: strings.Repeat("a", 40), Region: "us-east-1", Target: Target{"123456789012", arn, provider, resource, "reuse"}, Repositories: map[string]Repository{"approved": {"ghostid-lab/production-deploy", "456789", "123456", "refs/heads/main"}, "experimental": {"ghostid-lab/experimental", "987654", "123456", "refs/heads/main"}}, Inputs: FixedInputs{digest(contract), digest(ib), digest(candidates)}, Cleanup: CleanupPlan{"restore_narrow", digest(policies["narrow"])}}
	eb, _ := jsonBytes(e)
	if err := validateExperiment(e); err != nil {
		t.Fatal(err)
	}
	if err := publish(filepath.Join(root, "bundle"), files); err != nil {
		t.Fatal(err)
	}
	put(filepath.Join(root, "bundle"), "manifest.json", mb)
	put(root, "experiment.json", eb)
	f, err := loadBundle(e, eb, filepath.Join(root, "bundle"))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{e, eb, f, root, time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)}
}

func (f *fixture) snapshot(t *testing.T, phase, capture string, at time.Time, dir string) Snapshot {
	t.Helper()
	b := f.f.files["policy-"+phase+".json"]
	h, _ := canonical(b)
	s := Snapshot{Version: 1, Kind: "snapshot", Experiment: f.e.ID, ExperimentHash: digest(f.eb), Phase: phase, Capture: capture, Started: at.Add(-30 * time.Second), Captured: at, Account: f.e.Target.Account, Role: Role{f.e.Target.RoleArn, "ghostid-lab-trust", "/ghostid-lab/", "AROASYNTHETIC123456789", 3600, map[string]string{"Project": "GhostID", "ManagedBy": "Terraform", "Purpose": "oidc-trust-lab", "GitHubOwner": "ghostid-lab"}}, Provider: Provider{f.e.Target.ProviderArn, "token.actions.githubusercontent.com", []string{audience}, []string{strings.Repeat("1", 40)}}, PolicyEncoding: "decoded_object", PolicyHash: digest(b), PolicyCanonical: h, ExpectedPolicyCanonical: h, Inputs: f.e.Inputs, AWSVersion: AWSVersion, AWSDigest: strings.Repeat("b", 64), Artifacts: []Hash{}, Readbacks: []Readback{}}
	provider, _ := jsonBytes(s.Provider)
	if capture != "before" {
		s.Started = at.Add(-time.Second)
	}
	rb := Readback{at, s.Role.ID, h, digest(provider)}
	if capture == "before" {
		first := rb
		first.Captured = at.Add(-15 * time.Second)
		s.Readbacks = append(s.Readbacks, first)
	}
	s.Readbacks = append(s.Readbacks, rb)
	files := map[string][]byte{"policy.json": b, "contract.json": f.f.files["contract.json"], "inventory.json": f.f.files["inventory.json"], "candidates.json": f.f.files["candidates.json"]}
	for _, k := range []string{"candidates.json", "contract.json", "inventory.json", "policy.json"} {
		s.Artifacts = append(s.Artifacts, Hash{k, digest(files[k])})
	}
	sb, _ := jsonBytes(s)
	files["snapshot.json"] = sb
	if err := publish(dir, files); err != nil {
		t.Fatal(err)
	}
	return s
}

func testJWT(c Claims) string {
	b, _ := json.Marshal(c)
	var m map[string]any
	json.Unmarshal(b, &m)
	m["runner_environment"] = "github-hosted"
	b, _ = json.Marshal(m)
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + base64.RawURLEncoding.EncodeToString(b) + ".SYNTHETIC_SIGNATURE_SENTINEL"
}

func (f *fixture) deps(t *testing.T, s Snapshot, which, behavior string) dependencies {
	t.Helper()
	repo := f.e.Repositories[which]
	r := RunInfo{Repository: repo.Name, Commit: strings.Repeat("c", 40), WorkflowRef: repo.Name + "/.github/workflows/ghostid-probe.yml@" + repo.Ref, WorkflowSHA: strings.Repeat("c", 40), ID: "1001", Attempt: "1"}
	if which == "experimental" {
		r.ID = "1002"
	}
	var active Claims
	counter := 0
	d := defaults()
	d.prove = func(string, string, string) error { return nil }
	d.context = func(Experiment, string) (RunInfo, error) { return r, nil }
	d.now = func() time.Time { f.clock = f.clock.Add(100 * time.Millisecond); return f.clock }
	d.wait = func(context.Context, time.Duration) error { f.clock = f.clock.Add(3 * time.Second); return nil }
	d.token = func(context.Context) (string, error) {
		ids, _ := check.ParseCandidates(f.f.files["candidates.json"])
		index := 0
		if which == "experimental" {
			index = 5
		}
		active = Claims{issuer, audience, ids[index].Identity.Sub, repo.Name, repo.ID, "ghostid-lab", repo.OwnerID, repo.Ref, "workflow_dispatch", f.clock.Unix(), f.clock.Unix(), f.clock.Unix() + 300, r.ID, r.Attempt, r.Commit, r.WorkflowRef, r.WorkflowSHA}
		return testJWT(active), nil
	}
	d.run = func(ctx context.Context, binary string, args, env []string) capture {
		if len(args) > 0 && args[0] == "check" {
			return execute(ctx, binary, args, env)
		}
		zero := 0
		if reflect.DeepEqual(args, []string{"--version"}) {
			return capture{out: []byte("aws-cli/" + AWSVersion + " Python/3 synthetic\n"), exit: &zero}
		}
		get := func(flag string) string {
			for i, k := range args {
				if k == flag && i+1 < len(args) {
					return args[i+1]
				}
			}
			return ""
		}
		if args[1] == "assume-role-with-web-identity" {
			counter++
			if !contains(args, "--no-sign-request") || get("--endpoint-url") != stsEndpoint(f.e) {
				t.Fatal("unsigned endpoint isolation")
			}
			path := strings.TrimPrefix(get("--web-identity-token"), "file://")
			token, err := os.ReadFile(path)
			if err != nil || string(token) != testJWT(active) {
				t.Fatal("same token not submitted")
			}
			for _, arg := range args {
				if strings.Contains(arg, "SYNTHETIC_SIGNATURE") {
					t.Fatal("JWT in arguments")
				}
			}
			code := ""
			switch behavior {
			case "denied":
				code = "AccessDenied"
			case "invalid":
				code = "InvalidIdentityToken"
			case "throttle":
				code = "ThrottlingException"
			case "retry":
				if counter == 1 {
					code = "ThrottlingException"
				}
			}
			if code != "" {
				n := 254
				return capture{errs: []byte(fmt.Sprintf(`{"Code":%q,"Message":"SECRET_ERROR_SENTINEL"}`, code)), exit: &n}
			}
			session := get("--role-session-name")
			userID := s.Role.ID + ":" + session
			arn := sessionARN(f.e, session)
			if behavior == "wrong-role" {
				arn = strings.Replace(arn, "ghostid-lab-trust", "other", 1)
			}
			b, _ := json.Marshal(map[string]any{"Credentials": map[string]any{"AccessKeyId": "ACCESS_KEY_SENTINEL", "SecretAccessKey": "SECRET_KEY_SENTINEL", "SessionToken": "SESSION_TOKEN_SENTINEL", "Expiration": f.clock.Add(900 * time.Second).UTC().Format(time.RFC3339)}, "AssumedRoleUser": map[string]string{"Arn": arn, "AssumedRoleId": userID}, "SubjectFromWebIdentityToken": active.Subject, "Audience": active.Audience})
			return capture{out: b, exit: &zero}
		}
		if args[1] == "get-caller-identity" {
			if contains(args, "--no-sign-request") {
				t.Fatal("identity call unsigned")
			}
			entries := strings.Join(env, "\n")
			for _, v := range []string{"AWS_ACCESS_KEY_ID=ACCESS_KEY_SENTINEL", "AWS_SECRET_ACCESS_KEY=SECRET_KEY_SENTINEL", "AWS_SESSION_TOKEN=SESSION_TOKEN_SENTINEL"} {
				if !strings.Contains(entries, v) {
					t.Fatal("fresh child credentials absent")
				}
			}
			// Recover the private correlation session from the only submitted request.
			session := "g12-" + s.Phase + "-" + which + "-" + digest([]byte(r.Repository + r.ID + "/" + r.Attempt))[:12] + "-" + fmt.Sprint(counter)
			account := f.e.Target.Account
			if behavior == "wrong-account" {
				account = "999999999999"
			}
			b, _ := json.Marshal(map[string]string{"Account": account, "Arn": sessionARN(f.e, session), "UserId": s.Role.ID + ":" + session})
			return capture{out: b, exit: &zero}
		}
		t.Fatalf("unexpected child %v", args)
		return capture{}
	}
	return d
}

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func (f *fixture) probe(t *testing.T, snapshot, which, behavior, control, out string) Probe {
	t.Helper()
	s, _, _, err := loadSnapshot(f.e, f.eb, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	o := Options{Experiment: filepath.Join(f.root, "experiment.json"), Snapshot: snapshot, Case: which, GhostID: testGhost, AWS: self, Control: control, Out: out}
	_, err = runWith(context.Background(), "run", o, f.deps(t, s, which, behavior))
	if err != nil {
		t.Fatal(err)
	}
	b, err := read(filepath.Join(out, "probe.json"))
	if err != nil {
		t.Fatal(err)
	}
	var p Probe
	if err := strict(b, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCanonicalMatrix(t *testing.T) {
	for _, style := range []string{"legacy", "immutable"} {
		t.Run(style, func(t *testing.T) {
			f := testFixture(t, style)
			base := f.clock
			for i, phase := range []string{"narrow", "broad", "corrected"} {
				at := base.Add(time.Duration(i) * 2 * time.Minute)
				snap := filepath.Join(f.root, "snapshots", phase, "before")
				f.snapshot(t, phase, "before", at, snap)
				f.clock = at.Add(time.Second)
				approved := filepath.Join(f.root, "runs", phase, "approved")
				a := f.probe(t, snap, "approved", "success", "", approved)
				if a.Exit != 0 || a.Static.Row.Pointer != "/0" || !a.Static.Row.Approved || a.Static.Row.Status != check.ApprovedAccess || a.Static.Row.Evaluation.Decision != policy.MatchesTrust || a.Attempts[0].Observation != "session_confirmed" {
					t.Fatalf("approved %s: %+v", phase, a)
				}
				f.clock = at.Add(10 * time.Second)
				behavior := "denied"
				want := policy.DoesNotMatchTrust
				status := check.NotAdmitted
				resolution := policy.NoAllowMatch
				if phase == "broad" {
					behavior = "success"
					want = policy.MatchesTrust
					status = check.ViolationFound
					resolution = policy.AllowMatch
				}
				if phase == "corrected" {
					resolution = policy.ExplicitDeny
				}
				x := f.probe(t, snap, "experimental", behavior, approved, filepath.Join(f.root, "runs", phase, "experimental"))
				if x.Exit != 0 || x.Static.Row.Pointer != "/5" || x.Static.Row.Approved || x.Static.Row.Status != status || x.Static.Row.Evaluation.Decision != want || x.Static.Row.Evaluation.Resolution != resolution {
					t.Fatalf("experimental %s: %+v", phase, x)
				}
				if phase == "broad" && !reflect.DeepEqual(x.Static.Row.Violation.AllowedBy, []string{"/Statement/0"}) {
					t.Fatal("Allow proof")
				}
				if phase == "corrected" && !reflect.DeepEqual(x.Static.Row.Evaluation.DeniedBy, []string{"/Statement/1"}) {
					t.Fatal("Deny proof")
				}
				f.snapshot(t, phase, "after", at.Add(35*time.Second), filepath.Join(f.root, "snapshots", phase, "after"))
			}
			cleanup := filepath.Join(f.root, "cleanup")
			f.snapshot(t, "narrow", "cleanup", base.Add(5*time.Minute), cleanup)
			s, err := collect(Options{Runs: filepath.Join(f.root, "runs"), Snapshots: filepath.Join(f.root, "snapshots"), Cleanup: cleanup}, f.e, f.eb)
			if err != nil {
				t.Fatal(err)
			}
			if s.Exit != 0 || s.Completion != "live_verified" || s.Counts != (Counts{Required: 6, Observed: 6, Agreements: 6, OutsideContract: 1}) || s.Cleanup != "restored_narrow" {
				t.Fatalf("suite %+v", s)
			}
			if !strings.Contains(string(suiteSummary(s)), "outside-contract") {
				t.Fatal("finding hidden")
			}
		})
	}
}

func TestFaultObservations(t *testing.T) {
	for _, test := range []struct {
		behavior    string
		exit        int
		observation string
	}{{"invalid", 2, "token_provider_error"}, {"throttle", 2, "transient_error"}, {"wrong-role", 2, "credentials_unconfirmed"}, {"wrong-account", 2, "credentials_unconfirmed"}, {"retry", 0, "session_confirmed"}, {"denied", 1, "authorization_denied"}} {
		t.Run(test.behavior, func(t *testing.T) {
			f := testFixture(t, "legacy")
			at := f.clock
			snap := filepath.Join(f.root, "before")
			f.snapshot(t, "narrow", "before", at, snap)
			f.clock = at.Add(time.Second)
			out := filepath.Join(f.root, "report")
			p := f.probe(t, snap, "approved", test.behavior, "", out)
			if p.Exit != test.exit || p.Attempts[len(p.Attempts)-1].Observation != test.observation {
				t.Fatalf("exit %d observation %s", p.Exit, p.Attempts[len(p.Attempts)-1].Observation)
			}
			if !p.Cleanup.Removed {
				t.Fatal("private files remain")
			}
			if (test.behavior == "wrong-role" || test.behavior == "wrong-account") && (!p.Attempts[0].CredentialsIssued || p.Attempts[0].CredentialExpiration == nil) {
				t.Fatal("issued credentials lost expiration evidence")
			}
			filepath.WalkDir(out, func(path string, d os.DirEntry, err error) error {
				if err != nil {
					t.Fatal(err)
				}
				if !d.IsDir() {
					b, _ := os.ReadFile(path)
					for _, s := range []string{"SYNTHETIC_SIGNATURE_SENTINEL", "ACCESS_KEY_SENTINEL", "SECRET_KEY_SENTINEL", "SESSION_TOKEN_SENTINEL", "SECRET_ERROR_SENTINEL"} {
						if strings.Contains(string(b), s) {
							t.Fatalf("secret in %s", path)
						}
					}
				}
				return nil
			})
		})
	}
}
