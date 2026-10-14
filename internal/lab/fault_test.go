package lab

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExportFaultsAndPublication(t *testing.T) {
	tool, _ := os.Executable()
	for _, fault := range []string{"", "show", "truncated", "unexpected-exit", "start", "timeout", "write", "guard"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			plan := filepath.Join(dir, "saved plan.tfplan")
			original := []byte("original saved plan bytes")
			if e := os.WriteFile(plan, original, 0600); e != nil {
				t.Fatal(e)
			}
			out := filepath.Join(dir, "output")
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			if fault != "timeout" {
				ctx = context.Background()
			}
			child := func(ctx context.Context, working, binary string, args, env []string) capture {
				code := 0
				r := capture{exit: &code}
				if args[0] == "version" {
					r.stdout = []byte(`{"terraform_version":"1.16.5","provider_selections":{"registry.terraform.io/hashicorp/aws":"6.68.0"}}`)
					return r
				}
				if args[0] != "show" {
					t.Fatalf("export invoked %v", args)
				}
				r.stdout = []byte(`{"terraform_version":"1.16.5","format_version":"1.2","resource_changes":[]}`)
				switch fault {
				case "show":
					code = 1
				case "truncated":
					r.stdout = []byte("{")
				case "unexpected-exit":
					code = 2
				case "start":
					r.err = os.ErrNotExist
					r.exit = nil
				case "timeout":
					<-ctx.Done()
					r.err = ctx.Err()
					r.exit = nil
				case "write":
					if e := os.WriteFile(out, []byte("appeared"), 0600); e != nil {
						t.Fatal(e)
					}
				case "guard":
					for _, e := range env {
						if strings.HasPrefix(e, "HTTP_PROXY=") {
							requestGuard(t, strings.TrimPrefix(e, "HTTP_PROXY="))
						}
					}
				}
				return r
			}
			e := run(ctx, "export-plan", Options{Terraform: tool, Plan: plan, Out: out}, child)
			if fault == "" {
				if e != nil {
					t.Fatal(e)
				}
				var m Manifest
				if e := strict(testRead(t, filepath.Join(out, "manifest.json")), &m); e != nil {
					t.Fatal(e)
				}
				if m.SourceKind != "supplied_saved_plan" || len(m.Artifacts) != 2 || m.ProviderVersion != "6.68.0" ||
					m.Exits.Init != nil || m.Exits.Plan != nil || m.Exits.Generate != nil || *m.Exits.Show != 0 {
					t.Fatalf("manifest=%+v", m)
				}
				if string(testRead(t, filepath.Join(out, "plan.tfplan"))) != string(original) {
					t.Fatal("plan bytes changed")
				}
			} else {
				if e == nil {
					t.Fatal("fault accepted")
				}
				if fault != "write" {
					if _, e := os.Stat(out); !os.IsNotExist(e) {
						t.Fatal("partial export published")
					}
				}
			}
			if string(testRead(t, plan)) != string(original) {
				t.Fatal("supplied plan modified")
			}
		})
	}
}

func requestGuard(t *testing.T, endpoint string) {
	t.Helper()
	// Only this deliberately injected local fault connects. No external request.
	g, e := http.Get(endpoint)
	if e != nil {
		t.Fatal(e)
	}
	g.Body.Close()
}

func TestFrozenBundleInputs(t *testing.T) {
	tool, _ := os.Executable()
	for _, fault := range []string{"artifact", "source", "missing-manifest", "wrong-role"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "lab")
			_, data, e := sourceFiles("../../lab/terraform")
			if e != nil {
				t.Fatal(e)
			}
			if e = copySources(root, data); e != nil {
				t.Fatal(e)
			}
			bundle := filepath.Join(dir, "bundle")
			if e = run(context.Background(), "render", Options{Terraform: tool, GhostID: tool, LabRoot: root, Vars: "../../lab/terraform/examples/legacy.tfvars.json", Out: bundle}, fakeRunner(t, "")); e != nil {
				t.Fatal(e)
			}
			var m Manifest
			if e = strict(testRead(t, filepath.Join(bundle, "manifest.json")), &m); e != nil {
				t.Fatal(e)
			}
			switch fault {
			case "artifact":
				if e = put(bundle, "candidates.json", []byte("[]")); e != nil {
					t.Fatal(e)
				}
			case "source":
				file := "modules/model/main.tf"
				if e = put(root, file, append(data[file], []byte("\n# changed\n")...)); e != nil {
					t.Fatal(e)
				}
			case "missing-manifest":
				if e = os.Remove(filepath.Join(bundle, "manifest.json")); e != nil {
					t.Fatal(e)
				}
			case "wrong-role":
				m.RoleArn = "arn:aws:iam::123456789012:role/different"
				b, e := marshal(m)
				if e != nil {
					t.Fatal(e)
				}
				if e = put(bundle, "manifest.json", b); e != nil {
					t.Fatal(e)
				}
			}
			mirror := filepath.Join(dir, "mirror")
			if e = os.Mkdir(mirror, 0700); e != nil {
				t.Fatal(e)
			}
			calls := 0
			child := func(ctx context.Context, working, binary string, args, env []string) capture {
				calls++
				if args[0] != "version" {
					t.Fatalf("corrupt bundle reached child operation %v", args)
				}
				code := 0
				return capture{stdout: []byte(`{"terraform_version":"1.16.5"}`), exit: &code}
			}
			out := filepath.Join(dir, "sample")
			e = run(context.Background(), "plan-sample", Options{Terraform: tool, LabRoot: root, Bundle: bundle, Mode: "broad", ProviderMirror: mirror, Out: out}, child)
			if e == nil || calls != 1 {
				t.Fatalf("tamper accepted/reached plan: calls=%d err=%v", calls, e)
			}
			if (fault == "artifact" || fault == "source") && !strings.Contains(e.Error(), "hash") {
				t.Fatalf("unrelated failure: %v", e)
			}
			if _, e = os.Stat(out); !os.IsNotExist(e) {
				t.Fatal("corrupt bundle promoted")
			}
		})
	}
}

func TestSampleConsumesVerifiedSnapshot(t *testing.T) {
	dir := t.TempDir()
	tool, _ := os.Executable()
	root := filepath.Join(dir, "lab")
	_, data, e := sourceFiles("../../lab/terraform")
	if e != nil {
		t.Fatal(e)
	}
	if e = copySources(root, data); e != nil {
		t.Fatal(e)
	}
	bundle := filepath.Join(dir, "bundle")
	if e = run(context.Background(), "render", Options{Terraform: tool, GhostID: tool, LabRoot: root, Vars: "../../lab/terraform/examples/legacy.tfvars.json", Out: bundle}, fakeRunner(t, "")); e != nil {
		t.Fatal(e)
	}
	original := testRead(t, filepath.Join(bundle, "candidates.json"))
	mirror := filepath.Join(dir, "mirror")
	if e = os.Mkdir(mirror, 0700); e != nil {
		t.Fatal(e)
	}
	export, _ := json.Marshal(testExport(t))
	// Fault injection only: the real semantic matrix uses the compiled CLI.
	child := func(ctx context.Context, working, binary string, args, env []string) capture {
		code := 0
		r := capture{exit: &code}
		switch args[0] {
		case "version":
			r.stdout = []byte(`{"terraform_version":"1.16.5","provider_selections":{"registry.terraform.io/hashicorp/aws":"6.68.0"}}`)
		case "init":
		case "plan":
			code = 2
			if e := put(bundle, "candidates.json", []byte("[]")); e != nil {
				t.Fatal(e)
			}
			if e := put(working, "plan.tfplan", []byte("fault-test saved plan")); e != nil {
				t.Fatal(e)
			}
		case "show":
			r.stdout = export
		default:
			t.Fatalf("unexpected sample command %v", args)
		}
		return r
	}
	out := filepath.Join(dir, "sample")
	if e = run(context.Background(), "plan-sample", Options{Terraform: tool, LabRoot: root, Bundle: bundle, Mode: "broad", ProviderMirror: mirror, Out: out}, child); e != nil {
		t.Fatal(e)
	}
	if string(testRead(t, filepath.Join(out, "candidates.json"))) != string(original) {
		t.Fatal("sample reread modified parent bytes after verification")
	}
}
