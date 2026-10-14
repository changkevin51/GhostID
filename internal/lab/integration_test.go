package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"testing"

	"github.com/changkevin51/ghostid/internal/terraformplan"
)

// These are projections with handwritten semantic expectations. Existing CLI
// tests independently check the complete public schemas and unknown fields.
type labIdentity struct {
	ProviderArn string `json:"providerArn"`
	Aud         string `json:"aud"`
	Sub         string `json:"sub"`
}
type labCounts struct {
	Checked        int `json:"checked"`
	ApprovedAccess int `json:"approved_access"`
	Violations     int `json:"violations"`
	NotAdmitted    int `json:"not_admitted"`
	Indeterminate  int `json:"indeterminate"`
}
type labRow struct {
	Pointer    string      `json:"pointer"`
	Identity   labIdentity `json:"identity"`
	Approved   bool        `json:"approved"`
	Status     string      `json:"status"`
	Evaluation struct {
		Resolution string   `json:"resolution"`
		DeniedBy   []string `json:"denied_by"`
	} `json:"evaluation"`
	Violation *struct {
		AllowedBy []string `json:"allowed_by"`
	} `json:"violation"`
}
type labCheck struct {
	Status     string    `json:"status"`
	Counts     labCounts `json:"counts"`
	Candidates []labRow  `json:"candidates"`
}
type labDiffCounts struct {
	Compared      int `json:"compared"`
	Added         int `json:"access_added"`
	Removed       int `json:"access_removed"`
	Admitted      int `json:"unchanged_admitted"`
	Rejected      int `json:"unchanged_not_admitted"`
	Indeterminate int `json:"indeterminate"`
	New           int `json:"new_violations"`
	Resolved      int `json:"resolved_violations"`
	Persistent    int `json:"persistent_violations"`
	None          int `json:"no_violation"`
}

func TestTerraformIntegration(t *testing.T) {
	if os.Getenv("GHOSTID_LAB_INTEGRATION") == "" {
		t.Skip("explicit Terraform integration opt-in required")
	}
	if os.Getenv("GHOSTID_LAB_INTEGRATION") != "1" {
		t.Fatal("GHOSTID_LAB_INTEGRATION must be 1")
	}
	tool := os.Getenv("GHOSTID_LAB_TERRAFORM")
	mirror := os.Getenv("GHOSTID_LAB_PROVIDER_MIRROR")
	if tool == "" || mirror == "" {
		t.Fatal("configured Terraform and provider mirror are required")
	}
	if _, e := exec.LookPath(tool); e != nil {
		t.Fatal(e)
	}
	if fi, e := os.Stat(mirror); e != nil || !fi.IsDir() {
		t.Fatal("missing provider mirror")
	}
	repo, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(repo, "lab", "terraform")
	temp := t.TempDir()
	ghost := filepath.Join(temp, "GhostID executable")
	if runtime.GOOS == "windows" {
		ghost += ".exe"
	}
	build := exec.Command("go", "build", "-o", ghost, "./cmd/ghostid")
	build.Dir = repo
	build.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build: %s %v", b, e)
	}
	helper := filepath.Join(temp, "Lab helper executable")
	if runtime.GOOS == "windows" {
		helper += ".exe"
	}
	build = exec.Command("go", "build", "-o", helper, "./cmd/ghostid-lab")
	build.Dir = repo
	build.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("helper build: %s %v", b, e)
	}
	// Export-only calls run from an initialized root so Terraform can load the
	// pinned local schema. Preparation belongs to this test, never export-plan.
	exportRoot := filepath.Join(temp, "export source")
	_, sources, e := sourceFiles(root)
	if e != nil {
		t.Fatal(e)
	}
	if e = copySources(exportRoot, sources); e != nil {
		t.Fatal(e)
	}
	g, e := startGuard()
	if e != nil {
		t.Fatal(e)
	}
	defer g.close()
	config := filepath.Join(temp, "export.tfrc")
	mirrorJSON, _ := json.Marshal(filepath.ToSlash(mirror))
	if e = os.WriteFile(config, []byte("disable_checkpoint = true\nprovider_installation {\n filesystem_mirror {\n path = "+string(mirrorJSON)+"\n }\n}\n"), 0600); e != nil {
		t.Fatal(e)
	}
	exportDir := filepath.Join(exportRoot, "cloud")
	env := isolatedEnv(exportRoot, config, g.endpoint())
	init := execute(context.Background(), exportDir, tool, []string{"init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color"}, env)
	if init.err != nil || init.exit == nil || *init.exit != 0 || g.count.Load() != 0 {
		t.Fatalf("export schema init failed: %s %v", init.stderr, init.err)
	}
	runCLI := func(args []string, want int) []byte {
		t.Helper()
		cmd := exec.Command(ghost, args...)
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		e := cmd.Run()
		code := 0
		if e != nil {
			ee, ok := e.(*exec.ExitError)
			if !ok {
				t.Fatal(e)
			}
			code = ee.ExitCode()
		}
		if code != want || errs.Len() != 0 {
			t.Fatalf("%v: exit=%d want=%d stderr=%q", args, code, want, errs.Bytes())
		}
		return out.Bytes()
	}
	role := "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust"
	provider := "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	for _, style := range []string{"immutable", "legacy"} {
		t.Run(style, func(t *testing.T) {
			out := filepath.Join(temp, style+" render with spaces")
			o := Options{Terraform: tool, LabRoot: root, Vars: filepath.Join(root, "examples", style+".tfvars.json"), GhostID: ghost, Out: out}
			if e := Run(context.Background(), "render", o); e != nil {
				t.Fatal(e)
			}
			stem := "repo:ghostid-lab/production-deploy"
			exp := "repo:ghostid-lab/experimental"
			if style == "immutable" {
				stem = "repo:ghostid-lab@123456/production-deploy@456789"
				exp = "repo:ghostid-lab@123456/experimental@987654"
			}
			subjects := []string{
				stem + ":ref:refs/heads/main", stem + ":ref:refs/heads/feature/demo",
				stem + ":ref:refs/tags/v1", stem + ":environment:production", stem + ":pull_request",
				exp + ":ref:refs/heads/main",
			}
			var ids []labIdentity
			if e := json.Unmarshal(testRead(t, filepath.Join(out, "candidates.json")), &ids); e != nil {
				t.Fatal(e)
			}
			if len(ids) != 6 {
				t.Fatalf("rows=%d", len(ids))
			}
			for i, sub := range subjects {
				if ids[i] != (labIdentity{provider, "sts.amazonaws.com", sub}) {
					t.Fatalf("tuple %d: %+v", i, ids[i])
				}
			}
			var manifest Manifest
			if e := strict(testRead(t, filepath.Join(out, "manifest.json")), &manifest); e != nil {
				t.Fatal(e)
			}
			if *manifest.Exits.Plan != 2 || manifest.RoleArn != role || manifest.GhostIDSHA256 != digest(testRead(t, ghost)) || manifest.GuardConnections != 0 {
				t.Fatalf("manifest=%+v", manifest)
			}
			if e := verifyArtifacts(out, manifest); e != nil {
				t.Fatal(e)
			}
			for _, mode := range []string{"narrow", "broad", "corrected"} {
				wantExit := 0
				counts := labCounts{6, 1, 0, 5, 0}
				status := "no_violations_found"
				if mode == "broad" {
					wantExit = 1
					counts = labCounts{6, 1, 1, 4, 0}
					status = "violations_found"
				}
				for _, format := range []string{"json", "text"} {
					args := []string{"check", "--policy", filepath.Join(out, "policy-"+mode+".json"), "--contract", filepath.Join(out, "contract.json"), "--identities", filepath.Join(out, "candidates.json"), "--role", role, "--format", format}
					b := runCLI(args, wantExit)
					if format == "json" {
						var r labCheck
						if e := json.Unmarshal(b, &r); e != nil {
							t.Fatal(e)
						}
						assertLabCheck(t, r, counts, status, ids, mode)
					} else {
						for i, sub := range subjects {
							if !bytes.Contains(b, []byte("candidate "+strconv.Quote(fmt.Sprintf("/%d", i)))) || !bytes.Contains(b, []byte(strconv.Quote(sub))) {
								t.Fatalf("text lost row %d", i)
							}
						}
						if !bytes.Contains(b, []byte("status: "+status)) {
							t.Fatal("text status")
						}
						if mode == "broad" && !bytes.Contains(b, []byte(`allowed_by: policy "/Statement/0"`)) {
							t.Fatal("missing Allow proof")
						}
						if mode == "corrected" && (!bytes.Contains(b, []byte("resolution=explicit_deny")) || !bytes.Contains(b, []byte(`denied_by: policy "/Statement/1"`))) {
							t.Fatal("missing Deny proof")
						}
					}
				}
				sample := filepath.Join(temp, style+" sample "+mode)
				if e := Run(context.Background(), "plan-sample", Options{Terraform: tool, LabRoot: root, Bundle: out, Mode: mode, ProviderMirror: mirror, Out: sample}); e != nil {
					t.Fatal(e)
				}
				var sm Manifest
				if e := strict(testRead(t, filepath.Join(sample, "manifest.json")), &sm); e != nil {
					t.Fatal(e)
				}
				if sm.SourceKind != "fresh_state_saved_plan" || sm.ProviderVersion != "6.68.0" || *sm.Exits.Plan != 2 || sm.GuardConnections != 0 || sm.ParentSHA256 != digest(testRead(t, filepath.Join(out, "manifest.json"))) {
					t.Fatalf("sample manifest=%+v", sm)
				}
				if !bytes.Equal(testRead(t, filepath.Join(out, "candidates.json")), testRead(t, filepath.Join(sample, "candidates.json"))) {
					t.Fatal("sample regenerated/changed candidates")
				}
				for _, format := range []string{"json", "text"} {
					b := runCLI([]string{"check-plan", "--plan", filepath.Join(sample, "plan.json"), "--resource", "module.lab.aws_iam_role.this", "--contract", filepath.Join(out, "contract.json"), "--identities", filepath.Join(out, "candidates.json"), "--role", role, "--format", format}, wantExit)
					if format == "json" {
						var r struct {
							Status string `json:"status"`
							Source struct {
								RoleBinding string `json:"role_binding"`
							} `json:"source"`
							Check *labCheck `json:"check"`
						}
						if e := json.Unmarshal(b, &r); e != nil {
							t.Fatal(e)
						}
						if r.Source.RoleBinding != "declared_role_only" || r.Check == nil || r.Status != status {
							t.Fatalf("fresh create binding=%+v", r)
						}
						assertLabCheck(t, *r.Check, counts, status, ids, mode)
					} else if !bytes.Contains(b, []byte("declared_role_only")) {
						t.Fatal("text lost unknown-ARN binding")
					}
				}
				export := filepath.Join(temp, style+" exported "+mode)
				exportCmd := exec.Command(helper, "export-plan", "--terraform", tool, "--plan", filepath.Join(sample, "plan.tfplan"), "--out", export)
				exportCmd.Dir = exportDir
				if b, e := exportCmd.CombinedOutput(); e != nil {
					t.Fatalf("export: %s %v", b, e)
				}
				if !bytes.Equal(testRead(t, filepath.Join(sample, "plan.json")), testRead(t, filepath.Join(export, "plan.json"))) {
					t.Fatal("export changed genuine plan JSON")
				}
			}
			for _, c := range []struct {
				before, after string
				exit          int
				counts        labDiffCounts
			}{
				{"narrow", "broad", 1, labDiffCounts{Compared: 6, Added: 1, Admitted: 1, Rejected: 4, New: 1, None: 5}},
				{"broad", "corrected", 0, labDiffCounts{Compared: 6, Removed: 1, Admitted: 1, Rejected: 4, Resolved: 1, None: 5}},
				{"broad", "broad", 0, labDiffCounts{Compared: 6, Admitted: 2, Rejected: 4, Persistent: 1, None: 5}},
				{"narrow", "narrow", 0, labDiffCounts{Compared: 6, Admitted: 1, Rejected: 5, None: 6}},
			} {
				for _, format := range []string{"json", "text"} {
					b := runCLI([]string{"diff", "--before-policy", filepath.Join(out, "policy-"+c.before+".json"), "--after-policy", filepath.Join(out, "policy-"+c.after+".json"), "--contract", filepath.Join(out, "contract.json"), "--identities", filepath.Join(out, "candidates.json"), "--role", role, "--format", format}, c.exit)
					if format == "json" {
						var r struct {
							Counts labDiffCounts `json:"counts"`
							After  labCheck      `json:"after"`
						}
						if e := json.Unmarshal(b, &r); e != nil {
							t.Fatal(e)
						}
						if r.Counts != c.counts {
							t.Fatalf("%s->%s counts=%+v want=%+v", c.before, c.after, r.Counts, c.counts)
						}
						if c.before == "broad" && c.after == "broad" && r.After.Counts.Violations != 1 {
							t.Fatal("persistent violation hidden")
						}
					} else if c.before == "broad" && c.after == "broad" && !bytes.Contains(b, []byte("after=1 persistent=1")) {
						t.Fatal("text hid persistent violation")
					}
				}
			}
		})
	}
	t.Run("owned_provider", func(t *testing.T) {
		var v map[string]any
		if e := json.Unmarshal(testRead(t, filepath.Join(root, "examples", "immutable.tfvars.json")), &v); e != nil {
			t.Fatal(e)
		}
		parameters := v["lab"].(map[string]any)
		delete(parameters, "existing_provider_arn")
		parameters["provider_mode"] = "create"
		b, _ := json.Marshal(v)
		vars := filepath.Join(temp, "create.tfvars.json")
		if e := os.WriteFile(vars, b, 0600); e != nil {
			t.Fatal(e)
		}
		bundle := filepath.Join(temp, "owned render")
		if e := Run(context.Background(), "render", Options{Terraform: tool, LabRoot: root, Vars: vars, GhostID: ghost, Out: bundle}); e != nil {
			t.Fatal(e)
		}
		sample := filepath.Join(temp, "owned plan")
		if e := Run(context.Background(), "plan-sample", Options{Terraform: tool, LabRoot: root, Bundle: bundle, Mode: "corrected", ProviderMirror: mirror, Out: sample}); e != nil {
			t.Fatal(e)
		}
		var plan struct {
			Changes []struct {
				Address string `json:"address"`
				Change  struct {
					Actions []string       `json:"actions"`
					After   map[string]any `json:"after"`
					Unknown map[string]any `json:"after_unknown"`
				} `json:"change"`
			} `json:"resource_changes"`
		}
		if e := json.Unmarshal(testRead(t, filepath.Join(sample, "plan.json")), &plan); e != nil {
			t.Fatal(e)
		}
		if len(plan.Changes) != 2 {
			t.Fatalf("owned resource count=%d", len(plan.Changes))
		}
		addresses := []string{"module.lab.aws_iam_openid_connect_provider.github[0]", "module.lab.aws_iam_role.this"}
		for i, c := range plan.Changes {
			if c.Address != addresses[i] || !reflect.DeepEqual(c.Change.Actions, []string{"create"}) {
				t.Fatalf("change=%+v", c)
			}
			if i == 1 && (c.Change.Unknown["arn"] != true || c.Change.Unknown["assume_role_policy"] == true) {
				t.Fatal("owned-provider dependency made trust unknown")
			}
		}
	})
}

func assertLabCheck(t *testing.T, r labCheck, counts labCounts, status string, ids []labIdentity, mode string) {
	t.Helper()
	if r.Counts != counts || r.Status != status || len(r.Candidates) != 6 {
		t.Fatalf("check=%+v want=%+v/%s", r.Counts, counts, status)
	}
	pointers := []string{"/0", "/1", "/2", "/3", "/4", "/5"}
	for i, row := range r.Candidates {
		want := "not_admitted"
		if i == 0 {
			want = "approved_access"
		}
		if i == 5 && mode == "broad" {
			want = "violation"
		}
		if row.Pointer != pointers[i] || row.Identity != ids[i] || row.Approved != (i == 0) || row.Status != want {
			t.Fatalf("row %d=%+v", i, row)
		}
	}
	row := r.Candidates[5]
	if mode == "broad" && (row.Violation == nil || !reflect.DeepEqual(row.Violation.AllowedBy, []string{"/Statement/0"})) {
		t.Fatal("missing exact Allow pointer")
	}
	if mode == "corrected" && (row.Evaluation.Resolution != "explicit_deny" || !reflect.DeepEqual(row.Evaluation.DeniedBy, []string{"/Statement/1"})) {
		t.Fatal("missing exact Deny pointer")
	}
}

func TestRuntimeSyntheticUnknownPolicy(t *testing.T) {
	// This hand-built runtime document is an adapter test, not a Terraform export.
	// Existing known-ARN tests remain in internal/terraformplan.
	data := []byte(`{"format_version":"1.2","terraform_version":"1.16.5","resource_changes":[{"address":"module.lab.aws_iam_role.this","mode":"managed","type":"aws_iam_role","name":"this","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["update"],"before":{"assume_role_policy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"},"after":{"assume_role_policy":null,"arn":null},"after_unknown":{"assume_role_policy":true,"arn":true},"after_sensitive":{}}}]}`)
	// A strict JSON sanity check guards accidental fixture corruption; semantics
	// are asserted using the existing adapter without changing its implementation.
	if e := validatePlanJSON(data); e != nil {
		t.Fatal(e)
	}
	e, err := terraformplan.Parse(data, "module.lab.aws_iam_role.this")
	if err != nil || e.Policy != nil || len(e.Issues) == 0 {
		t.Fatalf("unknown policy became definitive: %+v %v", e, err)
	}
}

func TestRuntimeSyntheticKnownARN(t *testing.T) {
	// Runtime synthetic adapter document. It is deliberately not called a
	// genuine Terraform export or deployment observation.
	change := map[string]any{"actions": []string{"create"}, "before": nil,
		"after":         map[string]any{"assume_role_policy": testBundle(t).Policies["narrow"], "arn": "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust"},
		"after_unknown": map[string]any{}, "after_sensitive": map[string]any{}}
	data, _ := json.Marshal(map[string]any{"format_version": "1.2", "terraform_version": "1.16.5",
		"resource_changes": []any{map[string]any{"address": ResourceAddress, "mode": "managed", "type": "aws_iam_role", "name": "this", "provider_name": "registry.terraform.io/hashicorp/aws", "change": change}}})
	e, err := terraformplan.Parse(data, ResourceAddress)
	if err != nil || e.Policy == nil || !e.Bindable || len(e.Issues) != 0 || e.ARN != "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust" {
		t.Fatalf("known ARN extraction=%+v err=%v", e, err)
	}
}
