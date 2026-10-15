package evaluation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

var playgroundFiles = []string{
	"README.md",
	"contract.json",
	"inventory.json",
	"policy-narrow.json",
	"policy-broad.json",
	"policy-corrected.json",
	"plan.json",
	"demo.ps1",
	"demo.sh",
	"try.ps1",
}

func TestPlaygroundDemos(t *testing.T) {
	primary, primaryName := "", ""
	pwsh, pwshErr := exec.LookPath("pwsh")
	if runtime.GOOS == "windows" {
		var err error
		primary, err = exec.LookPath("powershell.exe")
		if err != nil {
			t.Fatal("powershell.exe not found:", err)
		}
		primaryName = "powershell"
	} else {
		var err error
		primary, err = exec.LookPath("sh")
		if err != nil {
			t.Fatal("sh not found:", err)
		}
		primaryName = "sh"
	}

	for _, layout := range []string{"repo", "archive"} {
		t.Run(layout+"/"+primaryName, func(t *testing.T) {
			runPlaygroundDemo(t, layout, primary, primaryName)
		})
		t.Run(layout+"/pwsh", func(t *testing.T) {
			if pwshErr != nil {
				t.Skip("pwsh not installed")
			}
			runPlaygroundDemo(t, layout, pwsh, "pwsh")
		})
	}

	t.Run("edited/"+primaryName, func(t *testing.T) {
		_, playground := copyPlayground(t, "repo")
		if err := removeResearchRepository(playground); err != nil {
			t.Fatal(err)
		}
		runDemo(t, primary, primaryName, playground, true, 1)
		runDemo(t, primary, primaryName, playground, false, 0)
		assertCandidates(t, playground)
	})

	if runtime.GOOS == "windows" {
		t.Run("repo/try-diff", func(t *testing.T) {
			root, playground := copyPlayground(t, "repo")
			bin := filepath.Join(root, "bin", "ghostid"+exeSuffix())
			ps, err := exec.LookPath("powershell.exe")
			if err != nil {
				t.Fatal("powershell.exe not found:", err)
			}
			script := filepath.Join(playground, "try.ps1")
			r, err := run(playground, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Mode", "diff", "-Exe", bin)
			if err != nil || r.exit != 1 {
				t.Fatalf("try.ps1 exit = %d, err = %v\nstdout:\n%s\nstderr:\n%s", r.exit, err, r.stdout, r.stderr)
			}
		})
	}
}

func runPlaygroundDemo(t *testing.T, layout, shell, shellName string) {
	t.Helper()
	_, playground := copyPlayground(t, layout)
	runDemo(t, shell, shellName, playground, true, 0)
	assertCandidates(t, playground)
}

func copyPlayground(t *testing.T, layout string) (string, string) {
	t.Helper()
	root := t.TempDir()
	playground := filepath.Join(root, "examples", "playground")
	if err := os.MkdirAll(playground, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range playgroundFiles {
		src := filepath.Join(repoRoot, "examples", "playground", name)
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(playground, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(root, "ghostid"+exeSuffix())
	if layout == "repo" {
		bin = filepath.Join(root, "bin", "ghostid"+exeSuffix())
		if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(ghost)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	return root, playground
}

func runDemo(t *testing.T, shell, shellName, playground string, verify bool, want int) {
	t.Helper()
	script := filepath.Join(playground, "demo.sh")
	args := []string{script, "--verify"}
	switch shellName {
	case "powershell":
		script = filepath.Join(playground, "demo.ps1")
		args = []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script}
		if verify {
			args = append(args, "-Verify")
		}
	case "pwsh":
		script = filepath.Join(playground, "demo.ps1")
		args = []string{"-NoProfile", "-NonInteractive"}
		if runtime.GOOS == "windows" {
			args = append(args, "-ExecutionPolicy", "Bypass")
		}
		args = append(args, "-File", script)
		if verify {
			args = append(args, "-Verify")
		}
	default:
		if !verify {
			args = []string{script}
		}
	}
	r, err := run(playground, shell, args...)
	if err != nil || r.exit != want {
		t.Fatalf("%s demo exit = %d, want %d; err = %v\nstdout:\n%s\nstderr:\n%s", shellName, r.exit, want, err, r.stdout, r.stderr)
	}
}

func assertCandidates(t *testing.T, playground string) {
	t.Helper()
	generated, err := run(playground, ghost, "generate", "--inventory", "inventory.json")
	if err != nil || generated.exit != 0 {
		t.Fatalf("direct generate exit = %d, err = %v\nstdout:\n%s\nstderr:\n%s", generated.exit, err, generated.stdout, generated.stderr)
	}
	candidatePath := filepath.Join(playground, "candidates.json")
	actual, err := os.ReadFile(candidatePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, generated.stdout) {
		t.Fatalf("candidates.json differs from generate stdout\nwant:\n%s\ngot:\n%s", generated.stdout, actual)
	}
	if bytes.HasPrefix(actual, []byte{0xef, 0xbb, 0xbf}) {
		t.Fatal("candidates.json starts with a UTF-8 BOM")
	}
	if _, err := os.Stat(filepath.Join(playground, "candidates.json.tmp")); !os.IsNotExist(err) {
		t.Fatalf("candidates.json.tmp exists or could not be checked: %v", err)
	}
}

func removeResearchRepository(playground string) error {
	path := filepath.Join(playground, "inventory.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var inventory map[string]json.RawMessage
	if err := json.Unmarshal(data, &inventory); err != nil {
		return err
	}
	var repositories []json.RawMessage
	if err := json.Unmarshal(inventory["repositories"], &repositories); err != nil {
		return err
	}
	kept := make([]json.RawMessage, 0, len(repositories))
	for _, repository := range repositories {
		var fields struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(repository, &fields); err != nil {
			return err
		}
		if fields.Name != "research-app" {
			kept = append(kept, repository)
		}
	}
	if len(kept) != 1 {
		return fmt.Errorf("kept %d repositories, want deploy-app only", len(kept))
	}
	updated, err := json.MarshalIndent(kept, "", "  ")
	if err != nil {
		return err
	}
	inventory["repositories"] = updated
	updated, err = json.MarshalIndent(inventory, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(updated, '\n'), 0o644)
}
