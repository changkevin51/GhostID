package evaluation

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

var (
	ghost     string
	ghostInfo binaryInfo
	repoRoot  string
)

type binaryInfo struct {
	SHA256    string  `json:"sha256"`
	GoVersion string  `json:"go_version"`
	Revision  *string `json:"vcs_revision"`
	Modified  *bool   `json:"vcs_modified"`
	Time      *string `json:"vcs_time"`
}

type result struct {
	stdout, stderr []byte
	exit           int
}

func TestMain(m *testing.M) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	repoRoot = root
	dir, err := os.MkdirTemp("", "ghostid-evaluation-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ghost = filepath.Join(dir, "ghostid"+exeSuffix())
	build := exec.Command("go", "build", "-o", ghost, "./cmd/ghostid")
	build.Dir = repoRoot
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build ghostid: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	if ghostInfo, err = describe(ghost); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func describe(path string) (binaryInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return binaryInfo{}, err
	}
	b, err := buildinfo.ReadFile(path)
	if err != nil {
		return binaryInfo{}, err
	}
	info := binaryInfo{SHA256: digest(data), GoVersion: b.GoVersion}
	for _, s := range b.Settings {
		v := s.Value
		switch s.Key {
		case "vcs.revision":
			info.Revision = &v
		case "vcs.time":
			info.Time = &v
		case "vcs.modified":
			modified := v == "true"
			info.Modified = &modified
		}
	}
	return info, nil
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// run executes one native process without a shell, keeping streams separate.
func run(dir, bin string, args ...string) (result, error) {
	c := exec.Command(bin, args...)
	c.Dir = dir
	var out, errs bytes.Buffer
	c.Stdout, c.Stderr = &out, &errs
	err := c.Run()
	r := result{out.Bytes(), errs.Bytes(), 0}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		r.exit = exit.ExitCode()
		return r, nil
	}
	return r, err
}

// evidenceDir creates a fresh leaf under GHOSTID_EVALUATION_OUT, or returns "" when unset.
func evidenceDir(t testing.TB, leaf string) string {
	t.Helper()
	parent := os.Getenv("GHOSTID_EVALUATION_OUT")
	if parent == "" {
		return ""
	}
	if !filepath.IsAbs(parent) {
		t.Fatal("GHOSTID_EVALUATION_OUT must be an absolute path")
	}
	if fi, err := os.Stat(parent); err != nil || !fi.IsDir() {
		t.Fatal("GHOSTID_EVALUATION_OUT must be an existing directory")
	}
	dir := filepath.Join(parent, leaf)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("evaluation output %s must be fresh: %v", leaf, err)
	}
	return dir
}
