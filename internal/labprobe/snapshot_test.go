package labprobe

import (
	"context"
	"encoding/json"
	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/lab"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOperatorSnapshot(t *testing.T) {
	f := testFixture(t, "immutable")
	at := f.clock
	expected := f.snapshot(t, "narrow", "before", at, filepath.Join(f.root, "sample"))
	zero := 0
	calls := []string{}
	d := defaults()
	d.now = func() time.Time { f.clock = f.clock.Add(time.Second); return f.clock }
	d.wait = func(context.Context, time.Duration) error { f.clock = f.clock.Add(15 * time.Second); return nil }
	d.run = func(_ context.Context, _ string, args, env []string) capture {
		if reflect.DeepEqual(args, []string{"--version"}) {
			return capture{out: []byte("aws-cli/" + AWSVersion + " synthetic\n"), exit: &zero}
		}
		if !contains(args, "operator-profile") || contains(args, "--no-sign-request") {
			t.Fatal("operator profile not explicit")
		}
		calls = append(calls, args[1])
		var value any
		switch args[1] {
		case "get-caller-identity":
			value = map[string]string{"Account": "123456789012"}
		case "get-role":
			var p any
			json.Unmarshal(f.f.files["policy-narrow.json"], &p)
			value = map[string]any{"Role": map[string]any{"Arn": expected.Role.Arn, "RoleName": expected.Role.Name, "Path": expected.Role.Path, "RoleId": expected.Role.ID, "MaxSessionDuration": 3600, "AssumeRolePolicyDocument": p, "Tags": []map[string]string{{"Key": "Project", "Value": "GhostID"}, {"Key": "ManagedBy", "Value": "Terraform"}, {"Key": "Purpose", "Value": "oidc-trust-lab"}, {"Key": "GitHubOwner", "Value": "ghostid-lab"}}}}
		case "list-role-policies":
			value = map[string]any{"PolicyNames": []string{}, "IsTruncated": false}
		case "list-attached-role-policies":
			value = map[string]any{"AttachedPolicies": []string{}, "IsTruncated": false}
		case "get-open-id-connect-provider":
			value = map[string]any{"Url": "token.actions.githubusercontent.com", "ClientIDList": []string{audience}, "ThumbprintList": []string{strings.Repeat("1", 40)}}
		default:
			t.Fatal("unbounded read")
		}
		b, _ := json.Marshal(value)
		return capture{out: b, exit: &zero}
	}
	self, _ := os.Executable()
	out := filepath.Join(f.root, "snapshot")
	code, err := runWith(context.Background(), "snapshot", Options{Experiment: filepath.Join(f.root, "experiment.json"), Bundle: filepath.Join(f.root, "bundle"), Phase: "narrow", Capture: "before", AWS: self, Profile: "operator-profile", Out: out}, d)
	if err != nil || code != 0 {
		t.Fatalf("snapshot %d %v", code, err)
	}
	s, _, _, err := loadSnapshot(f.e, f.eb, out)
	if err != nil {
		t.Fatal(err)
	}
	if !settled(s) || len(s.Readbacks) != 2 || s.Readbacks[1].Captured.Sub(s.Readbacks[0].Captured) < 15*time.Second || len(calls) != 10 {
		t.Fatal("settle/read coverage")
	}
	if !reflect.DeepEqual(s.Role, expected.Role) || s.Inputs != f.e.Inputs {
		t.Fatal("selected readback changed")
	}
}

func TestCollectionMutations(t *testing.T) {
	for _, mutation := range []string{"missing-check", "hash", "wrong-effect", "missing-after", "duplicate", "cleanup-failed"} {
		t.Run(mutation, func(t *testing.T) {
			f := testFixture(t, "legacy")
			at := f.clock
			snap := filepath.Join(f.root, "snapshots", "broad", "before")
			f.snapshot(t, "broad", "before", at, snap)
			f.clock = at.Add(time.Second)
			a := filepath.Join(f.root, "runs", "approved")
			f.probe(t, snap, "approved", "success", "", a)
			f.clock = at.Add(10 * time.Second)
			x := filepath.Join(f.root, "runs", "experimental")
			p := f.probe(t, snap, "experimental", "success", a, x)
			switch mutation {
			case "cleanup-failed":
				p.Cleanup.Removed = false
				p.Exit = 3
				p.Errors = []string{"private_cleanup_failed"}
				b, _ := jsonBytes(p)
				put(x, "probe.json", b)
			case "missing-check":
				os.Remove(filepath.Join(x, "check.json"))
			case "hash":
				put(x, "contract.json", []byte("{}"))
			case "wrong-effect":
				p.Static.Row.Evaluation.Effect = "Deny"
				b, _ := jsonBytes(p)
				put(x, "probe.json", b)
			case "duplicate":
				dup := filepath.Join(f.root, "runs", "duplicate")
				os.MkdirAll(dup, 0700)
				entries, _ := os.ReadDir(x)
				for _, e := range entries {
					b, _ := read(filepath.Join(x, e.Name()))
					put(dup, e.Name(), b)
				}
			}
			s, err := collect(Options{Runs: filepath.Join(f.root, "runs"), Snapshots: filepath.Join(f.root, "snapshots"), Cleanup: filepath.Join(f.root, "absent")}, f.e, f.eb)
			if err != nil {
				t.Fatal(err)
			}
			if s.Exit == 0 || s.Completion == "live_verified" {
				t.Fatal("corrupt collection passed")
			}
			if mutation == "duplicate" && s.Exit != 3 {
				t.Fatal("duplicate not error")
			}
			if mutation == "cleanup-failed" && (s.Exit != 3 || s.Counts.OutsideContract != 1) {
				t.Fatal("cleanup failure hid the known session")
			}
		})
	}
}

func TestProcessLimitsAndFreshFailure(t *testing.T) {
	self, _ := os.Executable()
	c := execute(context.Background(), self, nil, append(os.Environ(), "GHOSTID_PROBE_TEST_CHILD=overflow"))
	if c.err == nil || Code(c.err) != "process_output_limit" {
		t.Fatalf("limit %v", c.err)
	}
	c = execute(context.Background(), filepath.Join(t.TempDir(), "missing"), nil, os.Environ())
	if c.err == nil || Code(c.err) != "process_start_or_signal" {
		t.Fatal("missing tool accepted")
	}
	f := testFixture(t, "legacy")
	snap := filepath.Join(f.root, "before")
	s := f.snapshot(t, "narrow", "before", f.clock, snap)
	f.clock = f.clock.Add(time.Second)
	d := f.deps(t, s, "approved", "success")
	d.token = func(context.Context) (string, error) { return "", fail("oidc_transport", 2) }
	out := filepath.Join(f.root, "failed")
	code, err := runWith(context.Background(), "run", Options{Experiment: filepath.Join(f.root, "experiment.json"), Snapshot: snap, Case: "approved", GhostID: testGhost, AWS: self, Out: out}, d)
	if code != 2 || err == nil {
		t.Fatal("token failure passed")
	}
	b, _ := read(filepath.Join(out, "probe.json"))
	var p Probe
	if strict(b, &p) != nil || len(p.Attempts) != 0 || p.ClaimedToken != nil || p.Exit != 2 || !p.Cleanup.Removed {
		t.Fatal("failure reused observation")
	}
	code, err = runWith(context.Background(), "run", Options{Experiment: filepath.Join(f.root, "experiment.json"), Snapshot: snap, Case: "approved", GhostID: testGhost, AWS: self, Out: out}, d)
	if code != 3 || Code(err) != "output_exists" {
		t.Fatal("stale output adopted")
	}
}

func TestRepeatedReports(t *testing.T) {
	f := testFixture(t, "legacy")
	at := f.clock
	snap := filepath.Join(f.root, "before")
	f.snapshot(t, "broad", "before", at, snap)
	f.clock = at.Add(time.Second)
	out := filepath.Join(f.root, "report")
	p := f.probe(t, snap, "approved", "success", "", out)
	want, _ := jsonBytes(p)
	summary := string(probeSummary(p))
	for i := 0; i < 50; i++ {
		got, _ := jsonBytes(p)
		if string(got) != string(want) || string(probeSummary(p)) != summary {
			t.Fatal("recorded report unstable")
		}
	}
}

func TestTerraformRenderIntegration(t *testing.T) {
	tool := os.Getenv("GHOSTID_PROBE_TERRAFORM")
	if tool == "" {
		t.Skip("explicit provider-free Terraform integration")
	}
	if _, _, err := executable(tool); err != nil {
		t.Fatal(err)
	}
	// The actual Block 11 helper supplies inputs; none are checked-in policy copies.
	for _, style := range []string{"legacy", "immutable"} {
		t.Run(style, func(t *testing.T) {
			f := testFixture(t, style)
			out := filepath.Join(f.root, "actual-render")
			root, err := filepath.Abs("../../lab/terraform")
			if err != nil {
				t.Fatal(err)
			}
			if err := lab.Run(context.Background(), "render", lab.Options{Terraform: tool, LabRoot: root, Vars: filepath.Join(root, "examples", style+".tfvars.json"), GhostID: testGhost, Out: out}); err != nil {
				t.Fatal(err)
			}
			mb, err := read(filepath.Join(out, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			var m lab.Manifest
			if strict(mb, &m) != nil {
				t.Fatal("manifest")
			}
			f.e.BundleHash = digest(mb)
			for _, h := range m.Artifacts {
				switch h.Path {
				case "contract.json":
					f.e.Inputs.Contract = h.SHA256
				case "inventory.json":
					f.e.Inputs.Inventory = h.SHA256
				case "candidates.json":
					f.e.Inputs.Candidates = h.SHA256
				case "policy-narrow.json":
					f.e.Cleanup.Policy = h.SHA256
				}
			}
			f.eb, _ = jsonBytes(f.e)
			f.f, err = loadBundle(f.e, f.eb, out)
			if err != nil {
				t.Fatal(err)
			}
			put(f.root, "experiment.json", f.eb)
			for _, phase := range []string{"narrow", "broad", "corrected"} {
				snapshot := filepath.Join(f.root, phase)
				s := f.snapshot(t, phase, "before", f.clock, snapshot)
				home, err := privateDir()
				if err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(home)
				_, files, _, err := loadSnapshot(f.e, f.eb, snapshot)
				if err != nil {
					t.Fatal(err)
				}
				r, _, _, code, err := staticCheck(context.Background(), execute, testGhost, home, f.e, files)
				if err != nil {
					t.Fatal(err)
				}
				want := check.Counts{Checked: 6, ApprovedAccess: 1, NotAdmitted: 5}
				exit := 0
				if phase == "broad" {
					want = check.Counts{Checked: 6, ApprovedAccess: 1, Violations: 1, NotAdmitted: 4}
					exit = 1
				}
				if r.Counts != want || code != exit || s.Role.Arn != f.e.Target.RoleArn {
					t.Fatal("actual render semantic matrix")
				}
			}
		})
	}
}
