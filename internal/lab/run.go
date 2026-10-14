package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/input"
)

// Run prepares artifacts only. No apply operation exists.
func Run(ctx context.Context, command string, o Options) error {
	return run(ctx, command, o, execute)
}

func run(ctx context.Context, command string, o Options, child runner) (err error) {
	if o.Terraform == "" {
		o.Terraform = "terraform"
	}
	if o.LabRoot == "" {
		o.LabRoot = "lab/terraform"
	}
	if o.Out == "" {
		return fmt.Errorf("out is required")
	}
	if command != "render" && command != "plan-sample" && command != "export-plan" {
		return fmt.Errorf("unknown operation %q", command)
	}
	if command == "render" && (o.Vars == "" || o.GhostID == "") ||
		command == "plan-sample" && (o.Bundle == "" || o.ProviderMirror == "" || !mode(o.Mode)) ||
		command == "export-plan" && o.Plan == "" {
		return fmt.Errorf("missing or invalid operation arguments")
	}
	o.Out, err = filepath.Abs(o.Out)
	if err != nil {
		return err
	}
	if _, e := os.Lstat(o.Out); !os.IsNotExist(e) {
		return fmt.Errorf("output must not exist: %q", o.Out)
	}
	if err = os.MkdirAll(filepath.Dir(o.Out), 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(o.Out), ".ghostid-lab-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	art := filepath.Join(tmp, "artifacts")
	work := filepath.Join(tmp, "work")
	if err = os.MkdirAll(art, 0700); err != nil {
		return err
	}
	if err = os.MkdirAll(work, 0700); err != nil {
		return err
	}
	// Failures never publish the requested directory. Diagnostics are a separate,
	// fresh sibling, so a later attempt cannot treat partial output as a bundle.
	defer func() {
		if err != nil {
			diag := filepath.Join(tmp, "diagnostics")
			_ = put(diag, "error.txt", []byte(fmt.Sprintf("%q\n", err.Error())))
			target := o.Out + ".diagnostics-" + filepath.Base(tmp)
			if e := os.Rename(diag, target); e != nil {
				err = fmt.Errorf("%w; retaining diagnostics: %v", err, e)
			} else {
				err = fmt.Errorf("%w; diagnostics: %q", err, target)
			}
		}
	}()
	g, err := startGuard()
	if err != nil {
		return err
	}
	defer g.close()
	config := filepath.Join(tmp, "terraform.tfrc")
	cli := "disable_checkpoint = true\nprovider_installation {}\n"
	if command == "plan-sample" {
		mirror, e := filepath.Abs(o.ProviderMirror)
		if e != nil {
			return e
		}
		fi, e := os.Stat(mirror)
		if e != nil || !fi.IsDir() {
			return fmt.Errorf("provider mirror is unavailable")
		}
		// Keep template introducers literal as well as quoting JSON/HCL escapes.
		// There is intentionally no direct installation fallback.
		path, _ := json.Marshal(hclLiteral(filepath.ToSlash(mirror)))
		cli = "disable_checkpoint = true\nprovider_installation {\n filesystem_mirror {\n path = " + string(path) + "\n include = [\"registry.terraform.io/hashicorp/aws\"]\n }\n}\n"
	}
	if err = os.WriteFile(config, []byte(cli), 0600); err != nil {
		return err
	}
	env := isolatedEnv(work, config, g.endpoint())
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	tool, err := exec.LookPath(o.Terraform)
	if err != nil {
		return fmt.Errorf("Terraform tool: %w", err)
	}
	tool, err = filepath.Abs(tool)
	if err != nil {
		return err
	}
	m := Manifest{Version: 1, Sources: []Hash{}, Artifacts: []Hash{}}
	call := func(name, dir, binary string, args []string, exits ...int) (capture, error) {
		r := child(ctx, dir, binary, args, env)
		if e := put(filepath.Join(tmp, "diagnostics"), name+".stdout", r.stdout); e != nil {
			return r, e
		}
		if e := put(filepath.Join(tmp, "diagnostics"), name+".stderr", r.stderr); e != nil {
			return r, e
		}
		native, e := marshal(struct {
			Exit *int `json:"exit"`
		}{r.exit})
		if e != nil {
			return r, e
		}
		if e = put(filepath.Join(tmp, "diagnostics"), name+".exit.json", native); e != nil {
			return r, e
		}
		if r.err != nil {
			return r, fmt.Errorf("%s: %w", name, r.err)
		}
		if g.count.Load() != 0 {
			return r, fmt.Errorf("%s: offline guard rejected %d connection(s)", name, g.count.Load())
		}
		for _, code := range exits {
			if r.exit != nil && *r.exit == code {
				return r, nil
			}
		}
		return r, fmt.Errorf("%s: unexpected native exit (see diagnostics)", name)
	}
	versionDir := work
	if command == "export-plan" {
		versionDir, err = os.Getwd()
		if err != nil {
			return err
		}
	}
	version, err := call("version", versionDir, tool, []string{"version", "-json"}, 0)
	if err != nil {
		return err
	}
	if err = versionInfo(version.stdout, &m, false); err != nil {
		return err
	}
	var data map[string][]byte
	if command != "export-plan" {
		m.Sources, data, err = sourceFiles(o.LabRoot)
		if err != nil {
			return err
		}
		if err = copySources(work, data); err != nil {
			return err
		}
	}
	var vars []byte
	if command == "render" {
		m.SourceKind = "configuration_render"
		vars, err = regular(o.Vars)
		if err != nil {
			return err
		}
		if err = validateVars(vars); err != nil {
			return err
		}
		m.Sources = append(m.Sources, Hash{"input.tfvars.json", digest(vars)})
		ghost, e := exec.LookPath(o.GhostID)
		if e != nil {
			return fmt.Errorf("GhostID tool: %w", e)
		}
		ghost, e = filepath.Abs(ghost)
		if e != nil {
			return e
		}
		binary, e := regular(ghost)
		if e != nil {
			return e
		}
		m.GhostIDSHA256 = digest(binary)
		dir := filepath.Join(work, "render")
		if err = put(dir, "input.tfvars.json", vars); err != nil {
			return err
		}
		init, e := call("init", dir, tool, []string{"init", "-backend=false", "-input=false", "-no-color"}, 0)
		m.Exits.Init = init.exit
		if e != nil {
			return e
		}
		plan, e := call("plan", dir, tool, []string{"plan", "-refresh=false", "-input=false", "-no-color", "-detailed-exitcode", "-var-file=input.tfvars.json", "-out=render.tfplan"}, 0, 2)
		m.Exits.Plan = plan.exit
		if e != nil {
			return e
		}
		show, e := call("show", dir, tool, []string{"show", "-json", "render.tfplan"}, 0)
		m.Exits.Show = show.exit
		if e != nil {
			return e
		}
		b, e := extractBundle(show.stdout)
		if e != nil {
			return e
		}
		m.RoleArn, m.ResourceAddress, m.Parameters = b.RoleArn, b.ResourceAddress, b.Parameters
		for _, key := range []string{"narrow", "broad", "corrected"} {
			if err = put(art, "policy-"+key+".json", []byte(b.Policies[key]+"\n")); err != nil {
				return err
			}
		}
		for path, value := range map[string]string{"contract.json": b.Contract + "\n", "inventory.json": b.Inventory + "\n", "role.txt": b.RoleArn + "\n", "resource.txt": b.ResourceAddress + "\n"} {
			if err = put(art, path, []byte(value)); err != nil {
				return err
			}
		}
		if err = put(art, "input.tfvars.json", vars); err != nil {
			return err
		}
		gen, e := call("generate", art, ghost, []string{"generate", "--inventory", filepath.Join(art, "inventory.json")}, 0)
		m.Exits.Generate = gen.exit
		if e != nil {
			return e
		}
		if len(gen.stderr) != 0 {
			return fmt.Errorf("generate: unexpected stderr")
		}
		if _, err = check.ParseCandidates(gen.stdout); err != nil {
			return fmt.Errorf("generate: %w", err)
		}
		if err = put(art, "candidates.json", gen.stdout); err != nil {
			return err
		}
	} else if command == "plan-sample" {
		m.SourceKind, m.TrustMode = "fresh_state_saved_plan", o.Mode
		parentBytes, e := regular(filepath.Join(o.Bundle, "manifest.json"))
		if e != nil {
			return e
		}
		var parent Manifest
		if e = strict(parentBytes, &parent); e != nil {
			return e
		}
		if parent.Version != 1 || parent.SourceKind != "configuration_render" || parent.TerraformVersion != TerraformVersion ||
			parent.ResourceAddress != ResourceAddress || parent.GhostIDSHA256 == "" {
			return fmt.Errorf("invalid parent bundle manifest")
		}
		parentData, e := loadArtifacts(o.Bundle, parent)
		if e != nil {
			return e
		}
		if e = validateRenderedData(parentData, parent); e != nil {
			return e
		}
		vars = parentData["input.tfvars.json"]
		if e = validateVars(vars); e != nil {
			return e
		}
		expected := append(append([]Hash{}, m.Sources...), Hash{"input.tfvars.json", digest(vars)})
		sortedHashes(expected)
		if e = verifySources(expected, parent.Sources); e != nil {
			return e
		}
		m.RoleArn, m.ResourceAddress, m.Parameters = parent.RoleArn, parent.ResourceAddress, parent.Parameters
		m.ParentSHA256 = digest(parentBytes)
		m.Sources = expected
		dir := filepath.Join(work, "offline-plan")
		if err = put(dir, "input.tfvars.json", vars); err != nil {
			return err
		}
		if err = put(dir, "empty-config", nil); err != nil {
			return err
		}
		init, e := call("init", dir, tool, []string{"init", "-backend=false", "-input=false", "-no-color", "-lockfile=readonly"}, 0)
		m.Exits.Init = init.exit
		if e != nil {
			return e
		}
		ver, e := call("provider-version", dir, tool, []string{"version", "-json"}, 0)
		if e != nil {
			return e
		}
		if e = versionInfo(ver.stdout, &m, true); e != nil {
			return e
		}
		plan, e := call("plan", dir, tool, []string{"plan", "-refresh=false", "-input=false", "-no-color", "-detailed-exitcode", "-var-file=input.tfvars.json", "-var=trust_mode=" + o.Mode, "-var=guard_endpoint=" + g.endpoint(), "-out=plan.tfplan"}, 0, 2)
		m.Exits.Plan = plan.exit
		if e != nil {
			return e
		}
		show, e := call("show", dir, tool, []string{"show", "-json", "plan.tfplan"}, 0)
		m.Exits.Show = show.exit
		if e != nil {
			return e
		}
		sampleBundle, e := extractBundle(show.stdout)
		if e != nil {
			return e
		}
		if sampleBundle.RoleArn != parent.RoleArn || sampleBundle.ResourceAddress != parent.ResourceAddress {
			return fmt.Errorf("sample: declared role/resource differs from parent bundle")
		}
		if e = validatePlanJSON(show.stdout); e != nil {
			return e
		}
		if err = put(art, "plan.json", show.stdout); err != nil {
			return err
		}
		saved, e := regular(filepath.Join(dir, "plan.tfplan"))
		if e != nil {
			return e
		}
		if err = put(art, "plan.tfplan", saved); err != nil {
			return err
		}
		for _, path := range []string{"contract.json", "candidates.json", "role.txt", "resource.txt", "input.tfvars.json"} {
			if err = put(art, path, parentData[path]); err != nil {
				return err
			}
		}
	} else {
		m.SourceKind = "supplied_saved_plan"
		path, e := filepath.Abs(o.Plan)
		if e != nil {
			return e
		}
		b, e := regular(path)
		if e != nil {
			return e
		}
		// Copy first to bind the exported bytes to the manifest's saved-plan hash.
		if err = put(work, "plan.tfplan", b); err != nil {
			return err
		}
		m.Sources = []Hash{{"supplied-plan", digest(b)}}
		// Terraform show needs the installed schema in the caller's initialized
		// working directory. Do not initialize, refresh, or infer another root.
		cwd, e := os.Getwd()
		if e != nil {
			return e
		}
		show, e := call("show", cwd, tool, []string{"show", "-json", filepath.Join(work, "plan.tfplan")}, 0)
		m.Exits.Show = show.exit
		if e != nil {
			return e
		}
		if e = validatePlanJSON(show.stdout); e != nil {
			return e
		}
		if err = put(art, "plan.json", show.stdout); err != nil {
			return err
		}
		if err = put(art, "plan.tfplan", b); err != nil {
			return err
		}
	}
	if err = filepath.WalkDir(art, func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		b, e := regular(path)
		if e != nil {
			return e
		}
		rel, e := filepath.Rel(art, path)
		if e != nil {
			return e
		}
		m.Artifacts = append(m.Artifacts, Hash{filepath.ToSlash(rel), digest(b)})
		return nil
	}); err != nil {
		return err
	}
	m.GuardConnections = g.count.Load()
	if m.GuardConnections != 0 {
		return fmt.Errorf("offline guard rejected %d connection(s)", m.GuardConnections)
	}
	sortedHashes(m.Sources)
	sortedHashes(m.Artifacts)
	metadata, err := marshal(m)
	if err != nil {
		return err
	}
	if err = put(art, "manifest.json", metadata); err != nil {
		return err
	}
	if _, e := os.Lstat(o.Out); !os.IsNotExist(e) {
		return fmt.Errorf("output appeared during collection")
	}
	return os.Rename(art, o.Out)
}

func versionInfo(data []byte, m *Manifest, provider bool) error {
	v, err := input.Decode(data)
	if err != nil {
		return err
	}
	obj, _ := v.(map[string]any)
	if obj["terraform_version"] != TerraformVersion {
		return fmt.Errorf("requires Terraform %s", TerraformVersion)
	}
	m.TerraformVersion = TerraformVersion
	p, _ := obj["provider_selections"].(map[string]any)
	selected, present := p["registry.terraform.io/hashicorp/aws"]
	if provider || present {
		if selected != ProviderVersion {
			return fmt.Errorf("requires AWS provider %s", ProviderVersion)
		}
		m.ProviderVersion = ProviderVersion
	}
	return nil
}

func validatePlanJSON(data []byte) error {
	v, err := input.Decode(data)
	if err != nil {
		return err
	}
	obj, _ := v.(map[string]any)
	format, _ := obj["format_version"].(string)
	if format != "1.2" || obj["terraform_version"] != TerraformVersion || obj["errored"] == true {
		return fmt.Errorf("invalid or errored Terraform saved-plan JSON")
	}
	return nil
}

func hclLiteral(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "${", "$${"), "%{", "%%{")
}
