package cigate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/changkevin51/ghostid/internal/check"
)

// Run collects reports and metadata even for ordinary analysis failures.
// An error return means the collection could not be published completely.
func Run(ctx context.Context, o Options) (Metadata, error) {
	return run(ctx, o, execute)
}

func run(ctx context.Context, o Options, child runner) (m Metadata, err error) {
	m = Metadata{Version: 1, Status: "orchestration_error", Stage: "initialization", GateExit: 3,
		Inputs: []Input{}, ControlsChanged: []string{}, Errors: []Failure{}, ArtifactName: o.ArtifactName}
	if m.ArtifactName == "" {
		m.ArtifactName = "local-ci-reports"
	}
	if !artifactPattern.MatchString(m.ArtifactName) {
		return m, fmt.Errorf("invalid artifact name")
	}
	if shaPattern.MatchString(o.BaseSHA) {
		m.BaseSHA = &o.BaseSHA
	}
	if shaPattern.MatchString(o.HeadSHA) {
		m.HeadSHA = &o.HeadSHA
	}
	for _, p := range []*string{&o.BaseRoot, &o.HeadRoot, &o.Binary, &o.Out} {
		if *p == "" {
			return m, fmt.Errorf("all six primary arguments are required")
		}
		*p, err = filepath.Abs(*p)
		if err != nil {
			return m, err
		}
	}
	if err = prepareOutput(o.Out); err != nil {
		return m, err
	}
	defer func() {
		sort.Slice(m.Inputs, func(i, j int) bool {
			if m.Inputs[i].Revision != m.Inputs[j].Revision {
				return m.Inputs[i].Revision < m.Inputs[j].Revision
			}
			return m.Inputs[i].Path < m.Inputs[j].Path
		})
		err = publish(o.Out, &m)
	}()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	m.Stage = "acquisition"
	base, e := readTree(ctx, o.BaseRoot, o.BaseSHA)
	if e != nil {
		m.fail(m.Stage, "base_revision", e)
		return m, nil
	}
	head, e := readTree(ctx, o.HeadRoot, o.HeadSHA)
	if e != nil {
		m.fail(m.Stage, "head_revision", e)
		return m, nil
	}
	m.Stage = "initialization"
	for _, p := range []string{configPath, "cmd/ghostid-ci/main.go", ".github/workflows/ci.yml", ".github/workflows/policy-gate.yml"} {
		if _, ok := base.files[p]; !ok {
			m.fail(m.Stage, "initialization_unavailable", fmt.Errorf("base lacks %q; no head fallback", p))
			m.Status = "initialization_unavailable"
			return m, nil
		}
	}
	read := func(t tree, p string, consumed bool) ([]byte, error) {
		data, i, e := t.blob(ctx, p, consumed)
		if i.BlobID != "" {
			m.recordInput(i)
		}
		return data, e
	}
	configBytes, e := read(base, configPath, true)
	if e != nil {
		m.fail("snapshot", "base_config", e)
		return m, nil
	}
	c, e := parseConfig(configBytes)
	if e != nil {
		m.fail("initialization", "base_config", e)
		return m, nil
	}
	m.Config = &c
	for _, p := range []string{c.Policy, c.Contract, c.Inventory, "internal/cigate/run.go"} {
		if _, ok := base.files[p]; !ok {
			m.fail("initialization", "initialization_unavailable", fmt.Errorf("base lacks %q; no head fallback", p))
			m.Status = "initialization_unavailable"
			return m, nil
		}
	}
	m.ControlsChanged = controlChanges(base, head, c)
	if len(m.ControlsChanged) > 0 {
		m.Errors = append(m.Errors, Failure{"snapshot", "control_change", "control change requires separate review; base controls retained"})
	}
	m.Stage = "build"
	if e = evaluatorProvenance(o.Binary, base.sha, &m); e != nil {
		m.fail(m.Stage, "evaluator_provenance", e)
		return m, nil
	}
	m.Stage = "snapshot"
	// Inspect all protected base files without treating a symlink/LFS helper as
	// usable initialization. Proposed control objects are never consumed.
	for _, t := range []tree{base, head} {
		var paths []string
		for p := range t.files {
			if protected(p, c) && !(t.sha == base.sha && p == configPath) &&
				p != c.Contract && p != c.Inventory {
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
		for _, p := range paths {
			_, e := read(t, p, t.root == base.root)
			if e != nil && t.root == base.root {
				m.fail(m.Stage, "base_control", e)
				return m, nil
			}
		}
	}
	snapshot, e := os.MkdirTemp("", "ghostid-ci-snapshot-")
	if e != nil {
		m.fail(m.Stage, "snapshot_directory", e)
		return m, nil
	}
	defer os.RemoveAll(snapshot)
	paths := map[string]string{}
	for _, item := range []struct {
		name, path string
		t          tree
	}{{"before.json", c.Policy, base}, {"after.json", c.Policy, head},
		{"contract.json", c.Contract, base}, {"inventory.json", c.Inventory, base}} {
		data, e := read(item.t, item.path, true)
		if e != nil {
			m.fail(m.Stage, "snapshot_input", e)
			return m, nil
		}
		dest := filepath.Join(snapshot, item.name)
		if e = os.WriteFile(dest, data, 0600); e != nil {
			m.fail(m.Stage, "snapshot_write", e)
			return m, nil
		}
		paths[item.name] = dest
	}
	// Record proposed contract/inventory provenance without consuming its bytes.
	for _, p := range []string{c.Contract, c.Inventory} {
		if _, ok := head.files[p]; ok {
			_, _ = read(head, p, false)
		}
	}
	m.Stage = "generate"
	g := child(ctx, snapshot, o.Binary, []string{"generate", "--inventory", paths["inventory.json"]})
	m.Exits.Generate = g.exit
	if e = diagnostics(o.Out, "generate", g); e != nil {
		m.fail("report", "diagnostic_write", e)
		return m, nil
	}
	if g.err != nil || g.exit == nil || *g.exit != 0 || len(g.stderr) != 0 {
		m.fail(m.Stage, "generation", fmt.Errorf("generation did not complete with exit 0 and empty stderr: %v", g.err))
		return m, nil
	}
	candidates, e := check.ParseCandidates(g.stdout)
	if e != nil {
		m.fail(m.Stage, "generation_protocol", e)
		return m, nil
	}
	hash, n := digest(g.stdout), len(candidates)
	m.CandidateSHA256, m.CandidateCount = &hash, &n
	candidatePath := filepath.Join(snapshot, "candidates.json")
	if e = os.WriteFile(candidatePath, g.stdout, 0600); e != nil {
		m.fail(m.Stage, "candidate_snapshot", e)
		return m, nil
	}
	if e = os.WriteFile(filepath.Join(o.Out, "candidates.json"), g.stdout, 0600); e != nil {
		m.fail("report", "candidate_write", e)
		return m, nil
	}
	m.Stage = "diff"
	args := []string{"diff", "--before-policy", paths["before.json"], "--after-policy", paths["after.json"],
		"--contract", paths["contract.json"], "--identities", candidatePath, "--role", c.RoleArn}
	j := child(ctx, snapshot, o.Binary, append(append([]string{}, args...), "--format", "json"))
	t := child(ctx, snapshot, o.Binary, append(append([]string{}, args...), "--format", "text"))
	m.Exits.JSON, m.Exits.Text = j.exit, t.exit
	for _, item := range []struct {
		format string
		result capture
	}{{"json", j}, {"text", t}} {
		if e = diagnostics(o.Out, "diff-"+item.format, item.result); e != nil {
			m.fail("report", "diagnostic_write", e)
		}
		if item.result.err != nil || item.result.exit == nil || *item.result.exit < 0 || *item.result.exit > 3 {
			m.fail("diff", "process", fmt.Errorf("%s execution failed: %v", item.format, item.result.err))
		} else if *item.result.exit == 3 {
			m.Errors = append(m.Errors, Failure{"diff", "analysis_error", item.format + " analysis returned exit 3; see diagnostics"})
		} else if len(item.result.stderr) != 0 {
			m.fail("report", "stderr", fmt.Errorf("%s successful analysis had stderr", item.format))
		}
	}
	m.Stage = "report"
	var comparison *Comparison
	if j.err == nil && j.exit != nil && *j.exit <= 2 && *j.exit >= 0 && len(j.stderr) == 0 {
		comparison, e = validateJSON(j.stdout, c.RoleArn, n, *j.exit)
		if e != nil {
			m.fail(m.Stage, "json_protocol", e)
		} else {
			m.Comparison = comparison
			if e = os.WriteFile(filepath.Join(o.Out, "diff.json"), j.stdout, 0600); e != nil {
				m.fail(m.Stage, "json_write", e)
			}
		}
	}
	if t.err == nil && t.exit != nil && *t.exit <= 2 && *t.exit >= 0 && len(t.stderr) == 0 {
		status := []string{"no_new_violations_found", "new_violations_found", "indeterminate"}[*t.exit]
		if e = validateText(t.stdout, status); e != nil {
			m.fail(m.Stage, "text_protocol", e)
		} else if e = os.WriteFile(filepath.Join(o.Out, "diff.txt"), t.stdout, 0600); e != nil {
			m.fail(m.Stage, "text_write", e)
		}
	}
	if j.exit != nil && t.exit != nil && *j.exit != *t.exit {
		m.fail(m.Stage, "exit_disagreement", fmt.Errorf("JSON and text native exits disagree"))
	}
	// Choose the final result only after both formats have been collected.
	m.Stage = "complete"
	m.Status, m.GateExit = "passed", 0
	if comparison == nil || j.exit == nil || t.exit == nil {
		m.Status, m.GateExit = "analysis_error", 3
	} else {
		switch *j.exit {
		case 1:
			m.Status, m.GateExit = "new_violations", 1
		case 2:
			m.Status, m.GateExit = "indeterminate", 2
		case 3:
			m.Status, m.GateExit = "analysis_error", 3
		}
	}
	if len(m.ControlsChanged) > 0 {
		m.Status, m.GateExit = "control_change", 3
	}
	for _, failure := range m.Errors {
		if failure.Code == "analysis_error" {
			if m.Status != "orchestration_error" {
				m.Status, m.GateExit = "analysis_error", 3
			}
		} else if failure.Code != "control_change" {
			m.Status, m.GateExit = "orchestration_error", 3
		}
	}
	return m, nil
}

func publish(dir string, m *Metadata) error {
	writeMetadata := func() error {
		data, e := json.MarshalIndent(m, "", "  ")
		if e != nil {
			return e
		}
		return os.WriteFile(filepath.Join(dir, "ci.json"), append(data, '\n'), 0600)
	}
	e := writeMetadata()
	if e != nil {
		m.fail("report", "metadata_write", e)
	}
	summaryError := os.WriteFile(filepath.Join(dir, "summary.md"), summary(*m), 0600)
	if summaryError != nil {
		m.fail("report", "summary_write", summaryError)
		// If metadata remains writable, preserve the effective failure instead
		// of leaving a passed result after summary publication failed.
		if retry := writeMetadata(); retry != nil && e == nil {
			e = retry
		}
	}
	if e != nil {
		return e
	}
	return summaryError
}

func (m *Metadata) fail(stage, code string, err error) {
	m.Stage, m.Status, m.GateExit = stage, "orchestration_error", 3
	m.Errors = append(m.Errors, Failure{stage, code, err.Error()})
}

func (m *Metadata) recordInput(i Input) {
	for n, prior := range m.Inputs {
		if prior.Revision == i.Revision && prior.Path == i.Path {
			i.Consumed = i.Consumed || prior.Consumed
			m.Inputs[n] = i
			return
		}
	}
	m.Inputs = append(m.Inputs, i)
}

func prepareOutput(dir string) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("report directory must be a real directory")
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 || (name != "ci.json" && name != "summary.md" && name != "diagnostics") {
			return fmt.Errorf("report directory contains stale or unexpected output %q", name)
		}
		if name != "diagnostics" && entry.IsDir() {
			return fmt.Errorf("metadata output is a directory")
		}
	}
	return os.MkdirAll(filepath.Join(dir, "diagnostics"), 0700)
}

func diagnostics(dir, name string, r capture) error {
	for _, stream := range []struct {
		suffix string
		data   []byte
	}{{"stdout", r.stdout}, {"stderr", r.stderr}} {
		p := filepath.Join(dir, "diagnostics", name+"."+stream.suffix)
		if info, e := os.Lstat(p); e == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("diagnostic destination is not a regular file")
		}
		if e := os.WriteFile(p, stream.data, 0600); e != nil {
			return e
		}
	}
	return nil
}
