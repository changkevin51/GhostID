package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPackagedDocumentationLinks(t *testing.T) {
	source, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(t.TempDir(), "release")
	files, err := stageSource(source, stage, "v0.1.0-rc.1")
	if err != nil {
		t.Fatal(err)
	}
	links := regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)\)`)
	for _, name := range files {
		if !strings.HasSuffix(name, ".md") {
			continue
		}
		file := filepath.Join(stage, filepath.FromSlash(name))
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range links.FindAllSubmatch(data, -1) {
			u, err := url.Parse(string(match[1]))
			if err != nil {
				t.Errorf("%s: invalid link %q: %v", name, match[1], err)
				continue
			}
			if u.IsAbs() || u.Host != "" || u.Path == "" {
				continue
			}
			target := filepath.Join(filepath.Dir(file), filepath.FromSlash(u.Path))
			rel, err := filepath.Rel(stage, target)
			if err != nil || filepath.IsAbs(u.Path) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				t.Errorf("%s: link %q escapes the archive", name, match[1])
				continue
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s: link %q has no packaged target: %v", name, match[1], err)
			}
		}
	}
}

func TestDeterministicArchives(t *testing.T) {
	root := t.TempDir()
	files := map[string][]byte{
		"LICENSE":                           []byte("GPL-3.0-only\n"),
		"ghostid":                           []byte("binary"),
		"examples/playground/demo.sh":       []byte("#!/bin/sh\nexit 0\n"),
		"README.md":                         []byte("release"),
		"docs/guide.md":                     []byte("guide"),
		"examples/playground/contract.json": []byte("{}\n"),
	}
	var names []string
	for name, data := range files {
		writeTestFile(t, root, name, data)
		names = append(names, name)
	}
	binaries := []string{"ghostid"}
	commitTime := time.Date(2025, time.January, 2, 3, 4, 6, 0, time.UTC)
	rootName := "ghostid-v1.2.3-linux-amd64"

	firstZip, err := buildZip(root, rootName, names, binaries, commitTime)
	if err != nil {
		t.Fatal(err)
	}
	secondZip, err := buildZip(root, rootName, names, binaries, commitTime)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstZip, secondZip) {
		t.Fatal("zip archives differ")
	}
	checkZipArchive(t, firstZip, files, rootName, commitTime)

	firstTar, err := buildTarGz(root, rootName, names, binaries, commitTime)
	if err != nil {
		t.Fatal(err)
	}
	secondTar, err := buildTarGz(root, rootName, names, binaries, commitTime)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstTar, secondTar) {
		t.Fatal("tar.gz archives differ")
	}
	checkTarArchive(t, firstTar, files, rootName, commitTime)
}

func checkZipArchive(t *testing.T, data []byte, files map[string][]byte, root string, modified time.Time) {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []string{
		root + "/",
		root + "/LICENSE",
		root + "/README.md",
		root + "/docs/",
		root + "/docs/guide.md",
		root + "/examples/",
		root + "/examples/playground/",
		root + "/examples/playground/contract.json",
		root + "/examples/playground/demo.sh",
		root + "/ghostid",
	}
	gotNames := make([]string, 0, len(reader.File))
	for _, file := range reader.File {
		gotNames = append(gotNames, file.Name)
		if !file.Modified.Equal(modified) {
			t.Errorf("%s mtime = %s, want %s", file.Name, file.Modified, modified)
		}
		if strings.HasSuffix(file.Name, "/") {
			if file.Method != zip.Store || file.Mode().Perm() != 0o755 {
				t.Errorf("%s dir method/mode = %d/%04o", file.Name, file.Method, file.Mode().Perm())
			}
			continue
		}
		if file.Method != zip.Deflate {
			t.Errorf("%s method = %d, want deflate", file.Name, file.Method)
		}
		rel := strings.TrimPrefix(file.Name, root+"/")
		wantMode := os.FileMode(0o644)
		if rel == "ghostid" || rel == "examples/playground/demo.sh" {
			wantMode = 0o755
		}
		if file.Mode().Perm() != wantMode {
			t.Errorf("%s mode = %04o, want %04o", file.Name, file.Mode().Perm(), wantMode)
		}
		stream, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		actual, readErr := io.ReadAll(stream)
		closeErr := stream.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		if !bytes.Equal(actual, files[rel]) {
			t.Errorf("%s contents changed", file.Name)
		}
	}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("zip names = %v, want %v", gotNames, wantNames)
	}
}

func checkTarArchive(t *testing.T, data []byte, files map[string][]byte, root string, modified time.Time) {
	t.Helper()
	compressed, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if compressed.Name != "" || !compressed.ModTime.IsZero() {
		t.Fatalf("gzip header name/time = %q/%s", compressed.Name, compressed.ModTime)
	}
	reader := tar.NewReader(compressed)
	wantNames := []string{
		root + "/",
		root + "/LICENSE",
		root + "/README.md",
		root + "/docs/",
		root + "/docs/guide.md",
		root + "/examples/",
		root + "/examples/playground/",
		root + "/examples/playground/contract.json",
		root + "/examples/playground/demo.sh",
		root + "/ghostid",
	}
	var gotNames []string
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		gotNames = append(gotNames, header.Name)
		if !header.ModTime.Equal(modified) || header.Uid != 0 || header.Gid != 0 || header.Uname != "" || header.Gname != "" {
			t.Errorf("%s tar metadata = mtime %s uid/gid %d/%d names %q/%q", header.Name, header.ModTime, header.Uid, header.Gid, header.Uname, header.Gname)
		}
		if header.Typeflag == tar.TypeDir {
			if header.Mode != 0o755 {
				t.Errorf("%s dir mode = %04o", header.Name, header.Mode)
			}
			continue
		}
		rel := strings.TrimPrefix(header.Name, root+"/")
		wantMode := int64(0o644)
		if rel == "ghostid" || rel == "examples/playground/demo.sh" {
			wantMode = 0o755
		}
		if header.Mode != wantMode {
			t.Errorf("%s mode = %04o, want %04o", header.Name, header.Mode, wantMode)
		}
		actual, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(actual, files[rel]) {
			t.Errorf("%s contents changed", header.Name)
		}
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("tar names = %v, want %v", gotNames, wantNames)
	}
}

func TestStageExclusions(t *testing.T) {
	t.Run("clean", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "README.md", []byte("clean"))
		if err := validateStage(root, []string{"README.md"}, nil); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unexpected file", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "README.md", []byte("clean"))
		writeTestFile(t, root, "unexpected.txt", []byte("extra"))
		if err := validateStage(root, []string{"README.md"}, nil); err == nil {
			t.Fatal("unexpected file was accepted")
		}
	})
	t.Run("missing file", func(t *testing.T) {
		root := t.TempDir()
		writeTestFile(t, root, "README.md", []byte("clean"))
		if err := validateStage(root, []string{"README.md", "docs/guide.md"}, nil); err == nil {
			t.Fatal("missing expected file was accepted")
		}
	})
	for _, denied := range []string{
		"candidates.json",
		"collection.json",
		"inventory.partial.json",
		".terraform/cache",
		"private/key",
		"outputs/result",
		"go-cache/cache",
		"state.tfstate",
		"state.tfstate.backup",
		"plan.tfplan",
		"bundle.bin",
	} {
		t.Run(strings.ReplaceAll(denied, "/", "_"), func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, root, "README.md", []byte("clean"))
			writeTestFile(t, root, denied, []byte("denied"))
			if err := validateStage(root, []string{"README.md"}, nil); err == nil {
				t.Fatalf("denied path %q was accepted", denied)
			}
		})
	}
	t.Run("secret-like content", func(t *testing.T) {
		root := t.TempDir()
		key := "A" + "KIA" + "ABCDEFGHIJKLMNOP"
		writeTestFile(t, root, "README.md", []byte("token="+key))
		if err := validateStage(root, []string{"README.md"}, nil); err == nil {
			t.Fatal("secret-like content was accepted")
		}
	})
}

func TestExtractorRejectsUnsafeEntries(t *testing.T) {
	malicious := []struct {
		name    string
		symlink bool
	}{
		{name: "../evil"},
		{name: "/abs"},
		{name: "C:/x"},
		{name: `root\x`},
		{name: "root/link", symlink: true},
		{name: "outside/file"},
	}
	for _, format := range []string{"zip", "tar.gz"} {
		for i, entry := range malicious {
			t.Run(fmt.Sprintf("%s/%d", format, i), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "bad."+format)
				var err error
				if format == "zip" {
					err = writeMaliciousZip(path, entry.name, entry.symlink)
				} else {
					err = writeMaliciousTarGz(path, entry.name, entry.symlink)
				}
				if err != nil {
					t.Fatal(err)
				}
				dest := filepath.Join(t.TempDir(), "unpack")
				if err := extractArchive(path, dest, "root"); err == nil {
					t.Fatalf("accepted unsafe %s entry %q", format, entry.name)
				}
			})
		}
	}
}

func TestExtractorRoundTrip(t *testing.T) {
	source := t.TempDir()
	files := map[string][]byte{
		"ghostid":                     []byte("binary"),
		"examples/playground/demo.sh": []byte("#!/bin/sh\n"),
		"README.md":                   []byte("release"),
	}
	var names []string
	for name, content := range files {
		writeTestFile(t, source, name, content)
		names = append(names, name)
	}
	for _, format := range []string{"zip", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			data, err := buildArchive(format, source, "root", names, []string{"ghostid"}, time.Unix(1_700_000_000, 0).UTC())
			if err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(t.TempDir(), "release."+format)
			if err := os.WriteFile(archivePath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "unpack")
			if err := extractArchive(archivePath, dest, "root"); err != nil {
				t.Fatal(err)
			}
			for name, want := range files {
				got, err := os.ReadFile(filepath.Join(dest, "root", filepath.FromSlash(name)))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Errorf("%s contents changed", name)
				}
			}
			for _, name := range []string{"ghostid", "examples/playground/demo.sh"} {
				info, err := os.Stat(filepath.Join(dest, "root", filepath.FromSlash(name)))
				if err != nil {
					t.Fatal(err)
				}
				if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
					t.Errorf("%s did not retain executable mode", name)
				}
			}
		})
	}
}

func TestParseFlags(t *testing.T) {
	parent := t.TempDir()
	validRevision := strings.Repeat("a", 40)
	validArgs := func(out string) []string {
		return []string{"-version", "v0.1.0-rc.1", "-revision", validRevision, "-out", out}
	}
	tests := []struct {
		name string
		args []string
	}{
		{name: "valid", args: validArgs(filepath.Join(parent, "release"))},
	}
	for _, version := range []string{"0.1.0", "v0.1", "v0.1.0-beta.1", "v0.1.0-rc."} {
		args := validArgs(filepath.Join(parent, "bad-version"))
		args[1] = version
		tests = append(tests, struct {
			name string
			args []string
		}{name: "version-" + version, args: args})
	}
	for _, revision := range []string{strings.Repeat("a", 39), strings.Repeat("A", 40)} {
		args := validArgs(filepath.Join(parent, "bad-revision"))
		args[3] = revision
		tests = append(tests, struct {
			name string
			args []string
		}{name: "revision-" + fmt.Sprint(len(revision)), args: args})
	}
	tests = append(tests,
		struct {
			name string
			args []string
		}{name: "missing-version", args: []string{"-revision", validRevision, "-out", filepath.Join(parent, "missing-version")}},
		struct {
			name string
			args []string
		}{name: "missing-revision", args: []string{"-version", "v0.1.0", "-out", filepath.Join(parent, "missing-revision")}},
		struct {
			name string
			args []string
		}{name: "missing-out", args: []string{"-version", "v0.1.0", "-revision", validRevision}},
		struct {
			name string
			args []string
		}{name: "missing-flags", args: nil},
		struct {
			name string
			args []string
		}{name: "missing-parent", args: validArgs(filepath.Join(parent, "absent", "release"))},
	)
	existing := filepath.Join(parent, "existing")
	if err := os.Mkdir(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	tests = append(tests, struct {
		name string
		args []string
	}{name: "existing-out", args: validArgs(existing)})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := parseFlags(test.args)
			if test.name == "valid" {
				if err != nil || cfg.Version != "v0.1.0-rc.1" || cfg.Revision != validRevision || cfg.Out != filepath.Join(parent, "release") {
					t.Fatalf("config/error = %+v/%v", cfg, err)
				}
			} else if err == nil {
				t.Fatal("invalid flags were accepted")
			}
		})
	}
}

func TestStageRequiresReleaseNotes(t *testing.T) {
	source := t.TempDir()
	writeTestFile(t, source, "LICENSE", []byte("GPL-3.0-only\n"))
	writeTestFile(t, source, "README.md", []byte("README"))
	writeTestFile(t, source, "assets/ghostid-banner.jpg", []byte("banner fixture"))
	writeTestFile(t, source, "docs/guide.md", []byte("docs"))
	for _, name := range requiredPlaygroundFiles {
		writeTestFile(t, source, filepath.ToSlash(filepath.Join("examples", "playground", name)), []byte("fixture"))
	}
	writeTestFile(t, source, "examples/github/selection.json", []byte("{}"))
	_, err := stageSource(source, filepath.Join(t.TempDir(), "stage"), "v0.1.0")
	if err == nil || !strings.Contains(err.Error(), "RELEASE-NOTES.md") {
		t.Fatalf("stage error = %v, want missing release notes", err)
	}
	writeTestFile(t, source, "docs/releases/v0.1.0.md", []byte("release notes"))
	stage := filepath.Join(t.TempDir(), "stage")
	if _, err := stageSource(source, stage, "v0.1.0"); err != nil {
		t.Fatal(err)
	}
	license, err := os.ReadFile(filepath.Join(stage, "LICENSE"))
	if err != nil || string(license) != "GPL-3.0-only\n" {
		t.Fatalf("staged license = %q, error = %v", license, err)
	}
}

func TestSmoke(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	buildRoot := t.TempDir()
	for _, name := range []string{"ghostid", "ghostid-aws", "ghostid-github"} {
		binName := name
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		output := filepath.Join(buildRoot, binName)
		cmd := exec.Command("go", "build", "-o", output, "./cmd/"+name)
		cmd.Dir = repoRoot
		target := targetSpec{goos: runtime.GOOS, arch: runtime.GOARCH}
		cmd.Env = buildEnvironment(target)
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, data)
		}
		if err := os.Chmod(output, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	root := filepath.Join(t.TempDir(), "release")
	copySmokeInputs(t, buildRoot, root)
	result, err := smoke(root)
	if err != nil {
		t.Fatal(err)
	}
	wantNames := []string{"aws-help", "github-help", "generate", "check-broad", "check-corrected", "diff-narrow-broad", "diff-broad-broad"}
	wantExits := []int{0, 0, 0, 1, 0, 1, 0}
	if result.Result != "passed" || len(result.Steps) != len(wantNames) {
		t.Fatalf("smoke result = %+v", result)
	}
	for i, step := range result.Steps {
		if step.Name != wantNames[i] || step.Exit != wantExits[i] {
			t.Errorf("step %d = %+v, want %s exit %d", i, step, wantNames[i], wantExits[i])
		}
	}

	editedRoot := filepath.Join(t.TempDir(), "release")
	copySmokeInputs(t, buildRoot, editedRoot)
	narrow, err := os.ReadFile(filepath.Join(repoRoot, "examples", "playground", "policy-narrow.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(editedRoot, "examples", "playground", "policy-broad.json"), narrow, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := smoke(editedRoot); err == nil {
		t.Fatal("smoke accepted the edited broad policy")
	}
}

func copySmokeInputs(t *testing.T, binaries, root string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "examples", "playground"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ghostid", "ghostid-aws", "ghostid-github"} {
		binName := name
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		data, err := os.ReadFile(filepath.Join(binaries, binName))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, binName), data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range requiredPlaygroundFiles {
		data, err := os.ReadFile(filepath.Join("..", "..", "examples", "playground", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "examples", "playground", name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func writeTestFile(t *testing.T, root, name string, data []byte) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeMaliciousZip(destination, name string, symlink bool) error {
	file, err := os.Create(destination)
	if err != nil {
		return err
	}
	writer := zip.NewWriter(file)
	header := &zip.FileHeader{Name: name, Method: zip.Store}
	if symlink {
		header.SetMode(os.ModeSymlink | 0o777)
	} else {
		header.SetMode(0o644)
	}
	entry, err := writer.CreateHeader(header)
	if err == nil && symlink {
		_, err = entry.Write([]byte("target"))
	}
	closeZipErr := writer.Close()
	closeFileErr := file.Close()
	if err != nil {
		return err
	}
	if closeZipErr != nil {
		return closeZipErr
	}
	return closeFileErr
}

func writeMaliciousTarGz(destination, name string, symlink bool) error {
	file, err := os.Create(destination)
	if err != nil {
		return err
	}
	compressed := gzip.NewWriter(file)
	writer := tar.NewWriter(compressed)
	header := &tar.Header{Name: name, Mode: 0o644, Typeflag: tar.TypeReg, Size: 1}
	if symlink {
		header.Typeflag = tar.TypeSymlink
		header.Linkname = "target"
		header.Size = 0
	}
	if err := writer.WriteHeader(header); err != nil {
		_ = writer.Close()
		_ = compressed.Close()
		_ = file.Close()
		return err
	}
	if !symlink {
		if _, err := writer.Write([]byte("x")); err != nil {
			_ = writer.Close()
			_ = compressed.Close()
			_ = file.Close()
			return err
		}
	}
	if err := writer.Close(); err != nil {
		_ = compressed.Close()
		_ = file.Close()
		return err
	}
	if err := compressed.Close(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
