package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
)

const (
	smokeRole     = "arn:aws:iam::123456789012:role/demo-role"
	smokeProvider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
)

type smokeStep struct {
	Name string `json:"name"`
	Exit int    `json:"exit"`
}

type smokeResult struct {
	Result string      `json:"result"`
	Reason string      `json:"reason,omitempty"`
	Steps  []smokeStep `json:"steps"`
}

type processResult struct {
	stdout []byte
	stderr []byte
	exit   int
}

type smokeIdentity struct {
	ProviderArn string `json:"providerArn"`
	Aud         string `json:"aud"`
	Sub         string `json:"sub"`
}

type smokeCheck struct {
	Status     string           `json:"status"`
	Counts     smokeCheckCounts `json:"counts"`
	Candidates []smokeCheckRow  `json:"candidates"`
}

type smokeCheckCounts struct {
	Checked        int `json:"checked"`
	ApprovedAccess int `json:"approved_access"`
	Violations     int `json:"violations"`
	NotAdmitted    int `json:"not_admitted"`
	Indeterminate  int `json:"indeterminate"`
}

type smokeCheckRow struct {
	Pointer    string          `json:"pointer"`
	Identity   smokeIdentity   `json:"identity"`
	Status     string          `json:"status"`
	Evaluation smokeEvaluation `json:"evaluation"`
}

type smokeEvaluation struct {
	Resolution string   `json:"resolution"`
	DeniedBy   []string `json:"denied_by"`
}

type smokeDiff struct {
	Status string          `json:"status"`
	Counts smokeDiffCounts `json:"counts"`
}

type smokeDiffCounts struct {
	NewViolations        int `json:"new_violations"`
	PersistentViolations int `json:"persistent_violations"`
}

func smoke(root string) (smokeResult, error) {
	result := smokeResult{Result: "passed", Steps: []smokeStep{}}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	ghost := filepath.Join(root, "ghostid"+suffix)
	aws := filepath.Join(root, "ghostid-aws"+suffix)
	github := filepath.Join(root, "ghostid-github"+suffix)
	invoke := func(name, binary string, expected int, args ...string) (processResult, error) {
		got, err := runProcess(root, binary, args...)
		if err != nil {
			return got, fmt.Errorf("%s could not run: %w\nstdout:\n%s\nstderr:\n%s", name, err, got.stdout, got.stderr)
		}
		result.Steps = append(result.Steps, smokeStep{Name: name, Exit: got.exit})
		if got.exit != expected {
			return got, fmt.Errorf("%s exit = %d, want %d\nstdout:\n%s\nstderr:\n%s", name, got.exit, expected, got.stdout, got.stderr)
		}
		return got, nil
	}
	if _, err := invoke("aws-help", aws, 0, "--help"); err != nil {
		return smokeResult{}, err
	}
	if _, err := invoke("github-help", github, 0, "--help"); err != nil {
		return smokeResult{}, err
	}

	temp, err := os.MkdirTemp("", "ghostid-smoke-")
	if err != nil {
		return smokeResult{}, err
	}
	defer os.RemoveAll(temp)
	identitiesPath := filepath.Join(temp, "identities.json")
	generated, err := invoke("generate", ghost, 0, "generate", "--inventory", filepath.Join("examples", "playground", "inventory.json"))
	if err != nil {
		return smokeResult{}, err
	}
	if err := os.WriteFile(identitiesPath, generated.stdout, 0o600); err != nil {
		return smokeResult{}, err
	}
	var identities []smokeIdentity
	if err := json.Unmarshal(generated.stdout, &identities); err != nil {
		return smokeResult{}, fmt.Errorf("decode generated candidates: %w", err)
	}
	subs := []string{
		"repo:demo-org/deploy-app:ref:refs/heads/main",
		"repo:demo-org/deploy-app:ref:refs/heads/feature/demo",
		"repo:demo-org/research-app:ref:refs/heads/main",
	}
	if len(identities) != len(subs) {
		return smokeResult{}, fmt.Errorf("generated %d identities, want %d", len(identities), len(subs))
	}
	for i, identity := range identities {
		if identity.ProviderArn != smokeProvider || identity.Aud != "sts.amazonaws.com" || identity.Sub != subs[i] {
			return smokeResult{}, fmt.Errorf("generated identity %d = %+v", i, identity)
		}
	}

	playground := filepath.Join("examples", "playground")
	common := []string{
		"--contract", filepath.Join(playground, "contract.json"),
		"--identities", identitiesPath,
		"--role", smokeRole,
	}
	broad, err := invoke("check-broad", ghost, 1, append([]string{
		"check", "--policy", filepath.Join(playground, "policy-broad.json"),
	}, common...)...)
	if err != nil {
		return smokeResult{}, err
	}
	var broadCheck smokeCheck
	if err := json.Unmarshal(broad.stdout, &broadCheck); err != nil {
		return smokeResult{}, fmt.Errorf("decode broad check: %w", err)
	}
	if broadCheck.Status != "violations_found" ||
		broadCheck.Counts != (smokeCheckCounts{Checked: 3, ApprovedAccess: 1, Violations: 1, NotAdmitted: 1}) ||
		len(broadCheck.Candidates) != 3 {
		return smokeResult{}, fmt.Errorf("broad check summary = %+v", broadCheck)
	}
	last := broadCheck.Candidates[2]
	if last.Pointer != "/2" || last.Status != "violation" || last.Identity.Sub != subs[2] {
		return smokeResult{}, fmt.Errorf("broad check research-app row = %+v", last)
	}

	corrected, err := invoke("check-corrected", ghost, 0, append([]string{
		"check", "--policy", filepath.Join(playground, "policy-corrected.json"),
	}, common...)...)
	if err != nil {
		return smokeResult{}, err
	}
	var correctedCheck smokeCheck
	if err := json.Unmarshal(corrected.stdout, &correctedCheck); err != nil {
		return smokeResult{}, fmt.Errorf("decode corrected check: %w", err)
	}
	if correctedCheck.Status != "no_violations_found" ||
		correctedCheck.Counts != (smokeCheckCounts{Checked: 3, ApprovedAccess: 1, NotAdmitted: 2}) ||
		len(correctedCheck.Candidates) != 3 {
		return smokeResult{}, fmt.Errorf("corrected check summary = %+v", correctedCheck)
	}
	last = correctedCheck.Candidates[2]
	if last.Pointer != "/2" || last.Status != "not_admitted" ||
		last.Evaluation.Resolution != "explicit_deny" ||
		!slices.Equal(last.Evaluation.DeniedBy, []string{"/Statement/1"}) {
		return smokeResult{}, fmt.Errorf("corrected check research-app row = %+v", last)
	}

	diffArgs := func(before, after string) []string {
		return append([]string{
			"diff",
			"--before-policy", filepath.Join(playground, before),
			"--after-policy", filepath.Join(playground, after),
		}, common...)
	}
	narrowBroad, err := invoke("diff-narrow-broad", ghost, 1, diffArgs("policy-narrow.json", "policy-broad.json")...)
	if err != nil {
		return smokeResult{}, err
	}
	var transition smokeDiff
	if err := json.Unmarshal(narrowBroad.stdout, &transition); err != nil {
		return smokeResult{}, fmt.Errorf("decode narrow-to-broad diff: %w", err)
	}
	if transition.Status != "new_violations_found" || transition.Counts.NewViolations != 1 {
		return smokeResult{}, fmt.Errorf("narrow-to-broad diff = %+v", transition)
	}

	broadBroad, err := invoke("diff-broad-broad", ghost, 0, diffArgs("policy-broad.json", "policy-broad.json")...)
	if err != nil {
		return smokeResult{}, err
	}
	if err := json.Unmarshal(broadBroad.stdout, &transition); err != nil {
		return smokeResult{}, fmt.Errorf("decode broad-to-broad diff: %w", err)
	}
	if transition.Status != "no_new_violations_found" || transition.Counts.PersistentViolations != 1 {
		return smokeResult{}, fmt.Errorf("broad-to-broad diff = %+v", transition)
	}
	return result, nil
}

func runProcess(directory, executable string, args ...string) (processResult, error) {
	cmd := exec.Command(executable, args...)
	cmd.Dir = directory
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	result := processResult{stdout: stdout.Bytes(), stderr: stderr.Bytes()}
	if err == nil {
		return result, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		result.exit = exit.ExitCode()
		return result, nil
	}
	return result, err
}
