package cigate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testCommand(t *testing.T, dir, binary string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(binary, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local", "GIT_CONFIG_NOSYSTEM=1")
	data, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", binary, args, err, data)
	}
	return data
}

func testWrite(t *testing.T, root, path string, data []byte) {
	t.Helper()
	dest := filepath.Join(root, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func fixtureBytes(t *testing.T, kind, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", kind, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testCommit(t *testing.T, root string) string {
	t.Helper()
	testCommand(t, root, "git", "add", "--all")
	testCommand(t, root, "git", "-c", "user.name=GhostID test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "temporary test snapshot")
	return strings.TrimSpace(string(testCommand(t, root, "git", "rev-parse", "HEAD")))
}

type realBase struct{ root, sha, binary, helper string }

func cleanBase(t *testing.T, before, inventory string) realBase {
	t.Helper()
	root := filepath.Join(t.TempDir(), "base with spaces")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"cmd", "internal", "examples/ci", ".github/workflows", "go.mod"} {
		source := filepath.Join("..", "..", filepath.FromSlash(path))
		err := filepath.WalkDir(source, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(filepath.Join("..", ".."), p)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			testWrite(t, root, rel, b)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	testWrite(t, root, "examples/ci/trust-policy.json", fixtureBytes(t, "policies", before))
	testWrite(t, root, "examples/ci/inventory.json", fixtureBytes(t, "inventories", inventory))
	testCommand(t, root, "git", "init", "--quiet")
	testCommand(t, root, "git", "config", "core.autocrlf", "false")
	sha := testCommit(t, root)
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	bin := filepath.Join(t.TempDir(), "ghostid"+suffix)
	helper := filepath.Join(t.TempDir(), "ghostid-ci"+suffix)
	testCommand(t, root, "go", "build", "-buildvcs=true", "-o", bin, "./cmd/ghostid")
	testCommand(t, root, "go", "build", "-buildvcs=true", "-o", helper, "./cmd/ghostid-ci")
	return realBase{root, sha, bin, helper}
}

func (b realBase) proposed(t *testing.T, mutate func(string)) Options {
	t.Helper()
	head := filepath.Join(t.TempDir(), "proposed with spaces")
	testCommand(t, "", "git", "clone", "--quiet", "--local", "--no-hardlinks", b.root, head)
	testCommand(t, head, "git", "config", "core.autocrlf", "false")
	mutate(head)
	sha := testCommit(t, head)
	return Options{BaseRoot: b.root, HeadRoot: head, BaseSHA: b.sha, HeadSHA: sha,
		Binary: b.binary, Out: filepath.Join(t.TempDir(), "reports"), ArtifactName: "local-test-reports"}
}

func collect(t *testing.T, o Options) Metadata {
	t.Helper()
	m, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	ci, err := os.ReadFile(filepath.Join(o.Out, "ci.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recorded Metadata
	if err := json.Unmarshal(ci, &recorded); err != nil {
		t.Fatal(err)
	}
	// Publication must reflect the returned effective verdict, including failures.
	if recorded.GateExit != m.GateExit || recorded.Status != m.Status {
		t.Fatalf("recorded verdict differs: %s", ci)
	}
	return m
}

func TestRealCLI(t *testing.T) {
	narrow := cleanBase(t, "prod-main", "six-contexts")
	broad := cleanBase(t, "org-wildcard-stringlike", "six-contexts")
	unicode := cleanBase(t, "prod-main", "unicode-boundary")
	cases := []struct {
		name, after, status string
		base                realBase
		exit                int
		counts              Counts
		controls            string
	}{
		{"unchanged", "prod-main", "passed", narrow, 0, Counts{Compared: 6, UnchangedAdmitted: 1, UnchangedNotAdmitted: 5, NoViolation: 6}, ""},
		{"new violation", "org-wildcard-stringlike", "new_violations", narrow, 1, Counts{Compared: 6, AccessAdded: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, NewViolations: 1, NoViolation: 5}, ""},
		{"persistent", "org-wildcard-stringlike", "passed", broad, 0, Counts{Compared: 6, UnchangedAdmitted: 2, UnchangedNotAdmitted: 4, PersistentViolations: 1, NoViolation: 5}, ""},
		{"corrected", "org-main-except-experimental", "passed", broad, 0, Counts{Compared: 6, AccessRemoved: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, ResolvedViolations: 1, NoViolation: 5}, ""},
		{"unsupported", "stringnotlike", "indeterminate", narrow, 2, Counts{Compared: 6, Indeterminate: 6}, ""},
		{"unicode", "org-wildcard-stringlike", "indeterminate", unicode, 2, Counts{Compared: 3, AccessAdded: 1, UnchangedAdmitted: 1, Indeterminate: 1, NewViolations: 1, NoViolation: 1}, ""},
		{"head approval", "org-wildcard-stringlike", "control_change", narrow, 3, Counts{Compared: 6, AccessAdded: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, NewViolations: 1, NoViolation: 5}, "contract"},
		{"head inventory", "org-wildcard-stringlike", "control_change", narrow, 3, Counts{Compared: 6, AccessAdded: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, NewViolations: 1, NoViolation: 5}, "inventory"},
		{"head helper", "org-wildcard-stringlike", "control_change", narrow, 3, Counts{Compared: 6, AccessAdded: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, NewViolations: 1, NoViolation: 5}, "helper"},
		{"unrelated", "prod-main", "passed", narrow, 0, Counts{Compared: 6, UnchangedAdmitted: 1, UnchangedNotAdmitted: 5, NoViolation: 6}, "unrelated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.base.proposed(t, func(head string) {
				testWrite(t, head, "examples/ci/trust-policy.json", fixtureBytes(t, "policies", tc.after))
				switch tc.controls {
				case "contract":
					testWrite(t, head, "examples/ci/contract.json", fixtureBytes(t, "contracts", "prod-and-experimental"))
				case "inventory":
					testWrite(t, head, "examples/ci/inventory.json", []byte("{}"))
				case "helper":
					testWrite(t, head, "cmd/ghostid-ci/main.go", []byte("a proposed helper that must never execute"))
					testWrite(t, head, "cmd/ghostid/main.go", []byte("a proposed evaluator that must never execute"))
				case "unrelated":
					testWrite(t, head, "unrelated.md", []byte("ordinary documentation change"))
				}
			})
			// A stale/hostile working copy is deliberately different from its Git tree.
			testWrite(t, o.HeadRoot, "examples/ci/trust-policy.json", []byte("working file must not be consumed"))
			m := collect(t, o)
			if m.GateExit != tc.exit || m.Status != tc.status || m.Comparison == nil || m.Comparison.Counts != tc.counts {
				t.Fatalf("expected %s/%d %+v; got %+v", tc.status, tc.exit, tc.counts, m)
			}
			if *m.Exits.JSON != *m.Exits.Text || *m.Exits.Generate != 0 {
				t.Fatalf("unexpected native exits: %+v", m.Exits)
			}
			if *m.EvaluatorSHA != o.BaseSHA || *m.EvaluatorDirty || *m.CandidateCount != tc.counts.Compared {
				t.Fatal("provenance or candidate count mismatch")
			}
			candidates, _ := os.ReadFile(filepath.Join(o.Out, "candidates.json"))
			wantHash := fmt.Sprintf("%x", sha256.Sum256(candidates))
			if *m.CandidateSHA256 != wantHash || digestMustRead(t, o.Binary) != *m.EvaluatorSHA256 {
				t.Fatal("hash mismatch")
			}
			var ids []map[string]string
			if err := json.Unmarshal(candidates, &ids); err != nil {
				t.Fatal(err)
			}
			last := 5
			if tc.counts.Compared == 3 {
				last = 2
			}
			if ids[0]["sub"] != "repo:ghostid-lab/production-deploy:ref:refs/heads/main" ||
				ids[last]["sub"] != "repo:ghostid-lab/experimental:ref:refs/heads/main" ||
				ids[last]["aud"] != "sts.amazonaws.com" {
				t.Fatalf("candidate tuple changed: %s", candidates)
			}
			report, _ := os.ReadFile(filepath.Join(o.Out, "diff.txt"))
			if !bytes.Contains(report, []byte("candidate \"/"+fmt.Sprint(last)+"\"")) {
				t.Fatal("experimental occurrence missing")
			}
			if tc.name == "corrected" && !bytes.Contains(report, []byte("denied_by: policy \"/Statement/1\"")) {
				t.Fatal("responsible correction Deny is missing")
			}
			s, _ := os.ReadFile(filepath.Join(o.Out, "summary.md"))
			if len(s) > 8192 || (tc.name == "persistent" && !bytes.Contains(s, []byte("Current violations remain despite no new"))) {
				t.Fatalf("persistent summary is misleading: %s", s)
			}
			// Snapshots, binaries and repository contents never enter the artifact.
			for _, name := range []string{"before.json", "after.json", "contract.json", "inventory.json", "ghostid", "base"} {
				if _, err := os.Stat(filepath.Join(o.Out, name)); !os.IsNotExist(err) {
					t.Fatalf("unexpected artifact %s", name)
				}
			}
		})
	}
	t.Run("malformed", func(t *testing.T) {
		o := narrow.proposed(t, func(h string) {
			testWrite(t, h, "examples/ci/trust-policy.json", fixtureBytes(t, "policies", "malformed"))
		})
		m := collect(t, o)
		if m.GateExit != 3 || m.Status != "analysis_error" || *m.Exits.JSON != 3 || *m.Exits.Text != 3 || m.Comparison != nil {
			t.Fatalf("malformed input produced invented analysis: %+v", m)
		}
		for _, name := range []string{"diff.json", "diff.txt"} {
			if _, err := os.Stat(filepath.Join(o.Out, name)); !os.IsNotExist(err) {
				t.Fatal("malformed input published a report")
			}
		}
	})
	t.Run("deleted", func(t *testing.T) {
		o := narrow.proposed(t, func(h string) {
			if err := os.Remove(filepath.Join(h, "examples/ci/trust-policy.json")); err != nil {
				t.Fatal(err)
			}
		})
		m := collect(t, o)
		if m.GateExit != 3 || m.Exits.Generate != nil || m.Comparison != nil {
			t.Fatal("deleted policy was substituted")
		}
	})
	t.Run("native helper", func(t *testing.T) {
		o := narrow.proposed(t, func(h string) {
			testWrite(t, h, "examples/ci/trust-policy.json", fixtureBytes(t, "policies", "org-wildcard-stringlike"))
		})
		r := execute(context.Background(), "", narrow.helper, []string{"--base-root", o.BaseRoot, "--head-root", o.HeadRoot,
			"--base-sha", o.BaseSHA, "--head-sha", o.HeadSHA, "--binary", o.Binary, "--out", o.Out})
		if r.err != nil || r.exit == nil || *r.exit != 1 || len(r.stdout) != 0 || len(r.stderr) != 0 {
			t.Fatalf("compiled helper: %+v", r)
		}
	})
}

func digestMustRead(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
