package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const modulePath = "github.com/changkevin51/ghostid"

var (
	versionPattern  = regexp.MustCompile(`^v\d+\.\d+\.\d+(-rc\.\d+)?$`)
	revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type config struct {
	Version  string
	Revision string
	Out      string
}

type targetSpec struct {
	goos string
	arch string
}

type binaryManifest struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	MainVersion string `json:"main_version"`
	GoVersion   string `json:"go_version"`
	VCSRevision string `json:"vcs_revision"`
	VCSTime     string `json:"vcs_time"`
	VCSModified string `json:"vcs_modified"`
}

type archiveManifest struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type fileManifest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   string `json:"mode"`
}

type targetManifest struct {
	GOOS     string           `json:"goos"`
	GOARCH   string           `json:"goarch"`
	Archive  archiveManifest  `json:"archive"`
	Files    []fileManifest   `json:"files"`
	Binaries []binaryManifest `json:"binaries"`
	Smoke    smokeResult      `json:"smoke"`
}

type releaseManifest struct {
	Version          int              `json:"version"`
	ReleaseVersion   string           `json:"release_version"`
	Revision         string           `json:"revision"`
	CommitTime       string           `json:"commit_time"`
	Toolchain        toolchainInfo    `json:"toolchain"`
	BuildSettings    buildSettings    `json:"build_settings"`
	Targets          []targetManifest `json:"targets"`
	NotRedistributed []string         `json:"not_redistributed"`
	License          string           `json:"license"`
}

type toolchainInfo struct {
	GoVersion string `json:"go_version"`
	HostOS    string `json:"host_os"`
	HostArch  string `json:"host_arch"`
}

type buildSettings struct {
	CGOEnabled  string `json:"cgo_enabled"`
	Trimpath    bool   `json:"trimpath"`
	BuildVCS    bool   `json:"buildvcs"`
	GOFLAGS     string `json:"goflags"`
	GOENV       string `json:"goenv"`
	GOWORK      string `json:"gowork"`
	GOPROXY     string `json:"goproxy"`
	GOTOOLCHAIN string `json:"gotoolchain"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func parseFlags(args []string) (config, error) {
	flags := flag.NewFlagSet("release", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	version := flags.String("version", "", "release version")
	revision := flags.String("revision", "", "40-character lowercase commit revision")
	out := flags.String("out", "", "new output directory")
	if err := flags.Parse(args); err != nil {
		return config{}, err
	}
	if flags.NArg() != 0 {
		return config{}, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if *version == "" || *revision == "" || *out == "" {
		return config{}, fmt.Errorf("-version, -revision, and -out are required")
	}
	if !versionPattern.MatchString(*version) {
		return config{}, fmt.Errorf("invalid -version %q", *version)
	}
	if !revisionPattern.MatchString(*revision) {
		return config{}, fmt.Errorf("invalid -revision")
	}
	output := filepath.Clean(*out)
	if _, err := os.Lstat(output); err == nil {
		return config{}, fmt.Errorf("-out already exists: %s", output)
	} else if !os.IsNotExist(err) {
		return config{}, fmt.Errorf("check -out: %w", err)
	}
	parent := filepath.Dir(output)
	info, err := os.Stat(parent)
	if err != nil {
		return config{}, fmt.Errorf("check -out parent: %w", err)
	}
	if !info.IsDir() {
		return config{}, fmt.Errorf("-out parent is not a directory: %s", parent)
	}
	return config{Version: *version, Revision: *revision, Out: output}, nil
}

func run(args []string, stderr io.Writer) int {
	cfg, err := parseFlags(args)
	if err != nil {
		fmt.Fprintf(stderr, "release: %v\n", err)
		return 2
	}
	if err := packageRelease(cfg); err != nil {
		fmt.Fprintf(stderr, "release: %v\n", err)
		return 1
	}
	return 0
}

func packageRelease(cfg config) error {
	repo, err := commandOutput("", "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return fmt.Errorf("find repository: %w", err)
	}
	repo = strings.TrimSpace(repo)
	resolved, err := commandOutput(repo, "git", "rev-parse", "--verify", cfg.Revision+"^{commit}")
	if err != nil {
		return fmt.Errorf("verify revision: %w", err)
	}
	if strings.TrimSpace(resolved) != cfg.Revision {
		return fmt.Errorf("revision resolved to %s, want %s", strings.TrimSpace(resolved), cfg.Revision)
	}
	seconds, err := commandOutput(repo, "git", "show", "-s", "--format=%ct", cfg.Revision)
	if err != nil {
		return fmt.Errorf("read commit time: %w", err)
	}
	unixTime, err := strconv.ParseInt(strings.TrimSpace(seconds), 10, 64)
	if err != nil {
		return fmt.Errorf("parse commit time: %w", err)
	}
	commitTime := time.Unix(unixTime, 0).UTC()

	work, err := os.MkdirTemp("", "ghostid-release-work-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	source := filepath.Join(work, "src")
	if _, err := commandOutput("", "git", "clone", "--quiet", "--no-hardlinks", "--no-checkout", "-c", "core.autocrlf=false", repo, source); err != nil {
		return fmt.Errorf("clone repository: %w", err)
	}
	if _, err := commandOutput(source, "git", "checkout", "--quiet", "--detach", cfg.Revision); err != nil {
		return fmt.Errorf("checkout revision: %w", err)
	}

	out, err := filepath.Abs(cfg.Out)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("-out already exists: %s", out)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check -out: %w", err)
	}
	publish, err := os.MkdirTemp(filepath.Dir(out), ".release-")
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(publish)
		}
	}()

	goVersion, err := commandOutput("", "go", "version")
	if err != nil {
		return fmt.Errorf("read Go version: %w", err)
	}
	manifest := releaseManifest{
		Version:        1,
		ReleaseVersion: cfg.Version,
		Revision:       cfg.Revision,
		CommitTime:     commitTime.Format(time.RFC3339),
		Toolchain: toolchainInfo{
			GoVersion: strings.TrimSpace(goVersion),
			HostOS:    runtime.GOOS,
			HostArch:  runtime.GOARCH,
		},
		BuildSettings: buildSettings{
			CGOEnabled:  "0",
			Trimpath:    true,
			BuildVCS:    true,
			GOFLAGS:     "",
			GOENV:       "off",
			GOWORK:      "off",
			GOPROXY:     "off",
			GOTOOLCHAIN: "local",
		},
		NotRedistributed: []string{
			"AWS CLI",
			"Terraform",
			"Terraform provider caches and mirrors",
			"credentials and tokens",
			"collection captures",
		},
		License: "none granted (no LICENSE file)",
	}

	targets := []targetSpec{{goos: "windows", arch: "amd64"}, {goos: "linux", arch: "amd64"}, {goos: "darwin", arch: "arm64"}}
	for _, target := range targets {
		result, archivePath, err := buildTarget(source, work, publish, cfg, target, commitTime)
		if err != nil {
			return err
		}
		if runtime.GOOS == target.goos && runtime.GOARCH == target.arch {
			unpack, err := os.MkdirTemp(work, "ghostid-release-smoke-")
			if err != nil {
				return err
			}
			if err := extractArchive(archivePath, unpack, archiveRoot(cfg.Version, target)); err != nil {
				_ = os.RemoveAll(unpack)
				return fmt.Errorf("extract host archive: %w", err)
			}
			result.Smoke, err = smoke(filepath.Join(unpack, archiveRoot(cfg.Version, target)))
			_ = os.RemoveAll(unpack)
			if err != nil {
				return fmt.Errorf("host smoke: %w", err)
			}
		} else {
			result.Smoke = smokeResult{
				Result: "not_run",
				Reason: "cross-compiled; no native host",
				Steps:  []smokeStep{},
			}
		}
		manifest.Targets = append(manifest.Targets, result)
	}

	if err := writeChecksums(publish, manifest.Targets); err != nil {
		return err
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(publish, "build-manifest.json"), append(data, '\n'), 0o644); err != nil {
		return err
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("-out already exists: %s", out)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check -out before publish: %w", err)
	}
	if err := os.Rename(publish, out); err != nil {
		return fmt.Errorf("publish release directory: %w", err)
	}
	published = true
	return nil
}

func buildTarget(source, work, publish string, cfg config, target targetSpec, commitTime time.Time) (targetManifest, string, error) {
	rootName := archiveRoot(cfg.Version, target)
	stage := filepath.Join(work, "stage", target.goos+"-"+target.arch, rootName)
	staticFiles, err := stageSource(source, stage, cfg.Version)
	if err != nil {
		return targetManifest{}, "", fmt.Errorf("stage %s/%s: %w", target.goos, target.arch, err)
	}
	suffix := ""
	if target.goos == "windows" {
		suffix = ".exe"
	}
	names := []string{"ghostid", "ghostid-aws", "ghostid-github"}
	binaryPaths := make([]string, 0, len(names))
	binaryInfo := make([]binaryManifest, 0, len(names))
	for _, name := range names {
		binName := name + suffix
		binPath := filepath.Join(stage, binName)
		commandPath := "./cmd/" + name
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=true", "-o", binPath, commandPath)
		cmd.Dir = source
		cmd.Env = buildEnvironment(target)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return targetManifest{}, "", fmt.Errorf("build %s/%s %s: %w\n%s", target.goos, target.arch, name, err, out)
		}
		info, err := inspectBuild(binPath, commandPath, cfg.Revision, target)
		if err != nil {
			return targetManifest{}, "", fmt.Errorf("verify %s/%s %s: %w", target.goos, target.arch, name, err)
		}
		binaryPaths = append(binaryPaths, binName)
		info.Name = binName
		info.Path = rootName + "/" + binName
		binaryInfo = append(binaryInfo, info)
	}

	expected := append(append([]string(nil), staticFiles...), binaryPaths...)
	sort.Strings(expected)
	if err := validateStage(stage, expected, binaryPaths); err != nil {
		return targetManifest{}, "", fmt.Errorf("validate stage %s/%s: %w", target.goos, target.arch, err)
	}
	kind, suffix := "tar.gz", ".tar.gz"
	if target.goos == "windows" {
		kind, suffix = "zip", ".zip"
	}
	archiveName := rootName + suffix
	archiveData, err := buildArchive(kind, stage, rootName, expected, binaryPaths, commitTime)
	if err != nil {
		return targetManifest{}, "", fmt.Errorf("archive %s: %w", rootName, err)
	}
	archivePath := filepath.Join(publish, archiveName)
	if err := os.WriteFile(archivePath, archiveData, 0o644); err != nil {
		return targetManifest{}, "", err
	}
	hash := sha256.Sum256(archiveData)
	files := make([]fileManifest, 0, len(expected))
	binaries := make(map[string]struct{}, len(binaryPaths))
	for _, name := range binaryPaths {
		binaries[name] = struct{}{}
	}
	for _, rel := range expected {
		data, err := os.ReadFile(filepath.Join(stage, filepath.FromSlash(rel)))
		if err != nil {
			return targetManifest{}, "", err
		}
		sum := sha256.Sum256(data)
		files = append(files, fileManifest{
			Path:   rootName + "/" + filepath.ToSlash(rel),
			SHA256: hex.EncodeToString(sum[:]),
			Mode:   fmt.Sprintf("%04o", fileMode(rel, binaries).Perm()),
		})
	}
	return targetManifest{
		GOOS:     target.goos,
		GOARCH:   target.arch,
		Archive:  archiveManifest{Name: archiveName, Bytes: int64(len(archiveData)), SHA256: hex.EncodeToString(hash[:])},
		Files:    files,
		Binaries: binaryInfo,
	}, archivePath, nil
}

func inspectBuild(file, commandPath, revision string, target targetSpec) (binaryManifest, error) {
	info, err := buildinfo.ReadFile(file)
	if err != nil {
		return binaryManifest{}, err
	}
	wantPath := modulePath + strings.TrimPrefix(commandPath, ".")
	if info.Path != wantPath {
		return binaryManifest{}, fmt.Errorf("path = %q, want %q", info.Path, wantPath)
	}
	settings := make(map[string]string, len(info.Settings))
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	expected := map[string]string{
		"vcs":          "git",
		"vcs.revision": revision,
		"vcs.modified": "false",
		"GOOS":         target.goos,
		"GOARCH":       target.arch,
		"CGO_ENABLED":  "0",
		"-trimpath":    "true",
	}
	for key, value := range expected {
		if settings[key] != value {
			return binaryManifest{}, fmt.Errorf("setting %s = %q, want %q", key, settings[key], value)
		}
	}
	vcsTime := settings["vcs.time"]
	if vcsTime == "" {
		return binaryManifest{}, fmt.Errorf("missing vcs.time build setting")
	}
	return binaryManifest{
		MainVersion: info.Main.Version,
		GoVersion:   info.GoVersion,
		VCSRevision: settings["vcs.revision"],
		VCSTime:     vcsTime,
		VCSModified: settings["vcs.modified"],
	}, nil
}

func buildEnvironment(target targetSpec) []string {
	values := map[string]string{
		"CGO_ENABLED": "0",
		"GOOS":        target.goos,
		"GOARCH":      target.arch,
		"GOFLAGS":     "",
		"GOENV":       "off",
		"GOWORK":      "off",
		"GOPROXY":     "off",
		"GOTOOLCHAIN": "local",
	}
	env := make([]string, 0, len(os.Environ())+len(values))
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if _, replaced := values[key]; replaced {
			continue
		}
		env = append(env, item)
	}
	for key, value := range values {
		env = append(env, key+"="+value)
	}
	return env
}

func archiveRoot(version string, target targetSpec) string {
	return fmt.Sprintf("ghostid-%s-%s-%s", version, target.goos, target.arch)
}

func commandOutput(dir, command string, args ...string) (string, error) {
	cmd := exec.Command(command, args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return "", fmt.Errorf("%s: %w\n%s", commandLine(command, args), err, exit.Stderr)
		}
		return "", fmt.Errorf("%s: %w", commandLine(command, args), err)
	}
	return strings.TrimSpace(string(out)), nil
}

func commandLine(command string, args []string) string {
	return strings.Join(append([]string{command}, args...), " ")
}

func writeChecksums(directory string, targets []targetManifest) error {
	names := make([]string, 0, len(targets))
	byName := make(map[string]string, len(targets))
	for _, target := range targets {
		names = append(names, target.Archive.Name)
		byName[target.Archive.Name] = target.Archive.SHA256
	}
	sort.Strings(names)
	var output strings.Builder
	for _, name := range names {
		fmt.Fprintf(&output, "%s  %s\n", byName[name], name)
	}
	return os.WriteFile(filepath.Join(directory, "SHA256SUMS"), []byte(output.String()), 0o644)
}
