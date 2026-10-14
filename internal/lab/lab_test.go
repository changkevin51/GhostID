package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testRead(t *testing.T, path string) []byte {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func testBundle(t *testing.T) Bundle {
	t.Helper()
	root := filepath.Join("..", "..", "testdata")
	p := func(name string) string { return string(testRead(t, filepath.Join(root, "policies", name+".json"))) }
	var vars struct {
		Lab map[string]string `json:"lab"`
	}
	if e := json.Unmarshal(testRead(t, "../../lab/terraform/examples/legacy.tfvars.json"), &vars); e != nil {
		t.Fatal(e)
	}
	vars.Lab["role_name"] = "ghostid-lab-trust"
	vars.Lab["role_path"] = "/ghostid-lab/"
	vars.Lab["main_branch"] = "main"
	vars.Lab["provider_mode"] = "reuse"
	contract := string(testRead(t, filepath.Join(root, "contracts", "prod-main.json")))
	contract = strings.ReplaceAll(contract, "arn:aws:iam::123456789012:role/production-deploy", "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust")
	return Bundle{
		Version: 1, ResourceAddress: ResourceAddress,
		RoleArn:    "arn:aws:iam::123456789012:role/ghostid-lab/ghostid-lab-trust",
		Parameters: vars.Lab,
		Policies:   map[string]string{"narrow": p("prod-main"), "broad": p("org-wildcard-stringlike"), "corrected": p("org-main-except-experimental")},
		Contract:   contract,
		Inventory:  string(testRead(t, filepath.Join(root, "inventories", "six-contexts.json"))),
	}
}

func testExport(t *testing.T) map[string]any {
	b, e := json.Marshal(testBundle(t))
	if e != nil {
		t.Fatal(e)
	}
	return map[string]any{
		"format_version": "1.2", "terraform_version": TerraformVersion, "errored": false,
		"planned_values": map[string]any{"outputs": map[string]any{"bundle_json": map[string]any{"value": string(b), "type": "string", "sensitive": false}}},
		"output_changes": map[string]any{"bundle_json": map[string]any{"after": string(b), "after_unknown": false, "after_sensitive": false}},
	}
}

func TestSavedPlanOutputBoundary(t *testing.T) {
	valid := testExport(t)
	data, _ := json.Marshal(valid)
	b, e := extractBundle(data)
	if e != nil || b.ResourceAddress != "module.lab.aws_iam_role.this" {
		t.Fatalf("bundle=%+v err=%v", b, e)
	}
	for _, fault := range []string{"unknown", "sensitive", "missing", "errored", "object", "wrong-version", "different-after"} {
		t.Run(fault, func(t *testing.T) {
			m := testExport(t)
			output := m["planned_values"].(map[string]any)["outputs"].(map[string]any)["bundle_json"].(map[string]any)
			change := m["output_changes"].(map[string]any)["bundle_json"].(map[string]any)
			switch fault {
			case "unknown":
				change["after_unknown"] = true
			case "sensitive":
				output["sensitive"] = true
			case "missing":
				delete(m, "output_changes")
			case "errored":
				m["errored"] = true
			case "object":
				output["value"] = map[string]any{}
			case "wrong-version":
				m["terraform_version"] = "1.0.0"
			case "different-after":
				change["after"] = "{}"
			}
			data, _ := json.Marshal(m)
			if b, e := extractBundle(data); e == nil || !reflect.DeepEqual(b, Bundle{}) {
				t.Fatalf("accepted %s: %+v %v", fault, b, e)
			}
		})
	}
}

func TestStrictVars(t *testing.T) {
	for _, input := range []string{
		`{"lab":{"owner_id":123456}}`, `{"lab":{"owner_id":null}}`, `{"lab":[]}`,
		`{"lab":{"a":"b"},"aws_profile":"real"}`, `{"lab":{},"lab":{}}`,
		`{"lab":{"a":"b"},"trust_mode":"BROAD"}`, `{"lab":{"a":"b"}} {}`,
	} {
		if validateVars([]byte(input)) == nil {
			t.Fatalf("accepted %s", input)
		}
	}
	if e := validateVars(testRead(t, "../../lab/terraform/examples/immutable.tfvars.json")); e != nil {
		t.Fatal(e)
	}
}

func TestCredentialIsolationAndGuard(t *testing.T) {
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_PROFILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "TF_CLI_ARGS_plan", "TF_VAR_lab", "TF_PLUGIN_CACHE_DIR", "HTTP_PROXY"} {
		t.Setenv(k, "HOSTILE_SENTINEL")
	}
	env := isolatedEnv("private home", "private cli", "http://127.0.0.1:1")
	for _, e := range env {
		if strings.Contains(e, "HOSTILE_SENTINEL") {
			t.Fatalf("inherited credential/override: %s", e)
		}
	}
	g, e := startGuard()
	if e != nil {
		t.Fatal(e)
	}
	defer g.close()
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	r, e := client.Get(g.endpoint())
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 503 || g.count.Load() != 1 {
		t.Fatalf("guard status=%d count=%d", r.StatusCode, g.count.Load())
	}
}

func fakeRunner(t *testing.T, fault string) runner {
	t.Helper()
	data, _ := json.Marshal(testExport(t))
	return func(ctx context.Context, dir, binary string, args, env []string) capture {
		code := 0
		r := capture{exit: &code}
		if ctx.Err() != nil {
			r.err = ctx.Err()
			r.exit = nil
			return r
		}
		switch args[0] {
		case "version":
			r.stdout = []byte(`{"terraform_version":"1.16.5"}`)
		case "init":
			if fault == "init" {
				code = 1
			}
		case "plan":
			code = 2
			if fault == "plan" {
				code = 1
				r.stderr = []byte("validation failed")
			}
		case "show":
			r.stdout = data
			if fault == "show" {
				code = 1
				r.stdout = []byte("{partial")
			}
			if fault == "unknown" {
				r.stdout = bytes.Replace(data, []byte(`"after_unknown":false`), []byte(`"after_unknown":true`), 1)
			}
		case "generate":
			r.stdout = testRead(t, "../../testdata/candidates/prod-and-experimental.json")
			if fault == "generate" {
				code = 3
			}
			if fault == "empty" {
				r.stdout = []byte("[]")
			}
			if fault == "stderr" {
				r.stderr = []byte("warning")
			}
		default:
			t.Fatalf("unexpected child command %v", args)
		}
		return r
	}
}

func TestBufferedPublication(t *testing.T) {
	root := filepath.Join("..", "..", "lab", "terraform")
	tool, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, fault := range []string{"", "init", "plan", "show", "unknown", "generate", "empty", "stderr"} {
		t.Run("fault-"+fault, func(t *testing.T) {
			parent := t.TempDir()
			out := filepath.Join(parent, "reports with spaces")
			o := Options{Vars: filepath.Join(root, "examples", "legacy.tfvars.json"), LabRoot: root, Terraform: tool, GhostID: tool, Out: out}
			e := run(context.Background(), "render", o, fakeRunner(t, fault))
			if fault == "" {
				if e != nil {
					t.Fatal(e)
				}
				var m Manifest
				if e := strict(testRead(t, filepath.Join(out, "manifest.json")), &m); e != nil {
					t.Fatal(e)
				}
				if m.SourceKind != "configuration_render" || *m.Exits.Plan != 2 || *m.Exits.Generate != 0 || len(m.Artifacts) != 9 || m.GuardConnections != 0 {
					t.Fatalf("manifest=%+v", m)
				}
				if e := verifyArtifacts(out, m); e != nil {
					t.Fatal(e)
				}
				if e := validateRenderedDirectory(out, m); e != nil {
					t.Fatal(e)
				}
				if e := run(context.Background(), "render", o, fakeRunner(t, "")); e == nil {
					t.Fatal("stale output accepted")
				}
				if e := put(out, "candidates.json", []byte("[]")); e != nil {
					t.Fatal(e)
				}
				if verifyArtifacts(out, m) == nil {
					t.Fatal("hash mismatch accepted")
				}
			} else {
				if e == nil {
					t.Fatal("fault accepted")
				}
				failure := e
				if _, e := os.Stat(out); !os.IsNotExist(e) {
					t.Fatal("partial output published")
				}
				diag, e := filepath.Glob(out + ".diagnostics-*")
				if e != nil || len(diag) != 1 {
					t.Fatalf("missing diagnostic: %v %v; collection: %v", diag, e, failure)
				}
			}
		})
	}
}

func TestFailuresAndHashes(t *testing.T) {
	if hclLiteral("path/${name}/%{if x}/with spaces") != "path/$${name}/%%{if x}/with spaces" {
		t.Fatal("HCL path was interpreted as a template")
	}
	if digest([]byte("abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("incorrect SHA-256")
	}
	for _, p := range []string{"../x", "a/../b", "a\\b", "/x", "C:/x", "a//b", "a/./b", "a\x00b"} {
		if canonical(p) {
			t.Fatalf("unsafe path %q", p)
		}
	}
	if verifySources([]Hash{{"x", "a"}}, []Hash{{"x", "b"}}) == nil {
		t.Fatal("source mismatch accepted")
	}
	if e := Run(context.Background(), "apply", Options{Out: filepath.Join(t.TempDir(), "out")}); e == nil {
		t.Fatal("apply available")
	}
	if e := Run(context.Background(), "export-plan", Options{Plan: "missing", Terraform: "ghostid-absent-tool", Out: filepath.Join(t.TempDir(), "out")}); e == nil {
		t.Fatal("missing tool accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tool, _ := os.Executable()
	out := filepath.Join(t.TempDir(), "out")
	if e := run(ctx, "render", Options{Out: out, Vars: "../../lab/terraform/examples/legacy.tfvars.json", GhostID: tool, Terraform: tool, LabRoot: "../../lab/terraform"}, fakeRunner(t, "")); e == nil {
		t.Fatal("cancelled process accepted")
	}
	if _, e := os.Stat(out); !os.IsNotExist(e) {
		t.Fatal("cancelled output published")
	}
}
