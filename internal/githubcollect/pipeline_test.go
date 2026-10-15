package githubcollect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// Synthetic, account-free collector-to-checker chain. GitHub collection runs the
// injected collector code with the synthetic transport; AWS collection runs the
// compiled ghostid-aws against the synthetic external CLI fixture; analysis runs
// the compiled core ghostid. No fixture here is a real capture.

const pipelineBoundary = "GitHub: injected githubcollect code (runWith) with the synthetic simulation transport, in-process; standalone ghostid-github is not run against any service. AWS: compiled ghostid-aws with the synthetic external CLI (internal/awscollect/testdata/cli.go) via --aws. Analysis: compiled ghostid. All fixtures synthetic."

const pipelineRole = "arn:aws:iam::123456789012:role/production-deploy"

type pipelineTools struct{ core, aws, cli string }

type awsReply struct {
	Operation string `json:"operation"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Exit      int    `json:"exit"`
}

type awsManifest struct {
	Version  int    `json:"version"`
	Status   string `json:"status"`
	Exit     int    `json:"exit_code"`
	Analysis bool   `json:"analysis_performed"`
	Account  struct {
		Declared string  `json:"declared"`
		Before   *string `json:"observed_before"`
		After    *string `json:"observed_after"`
	} `json:"account"`
	Selection struct {
		Mode     string   `json:"mode"`
		RoleARNs []string `json:"role_arns"`
	} `json:"selection"`
	Started  string          `json:"started_at"`
	Finished string          `json:"finished_at"`
	Counts   json.RawMessage `json:"counts"`
	Roles    []struct {
		ARN    string `json:"arn"`
		Status string `json:"status"`
		Policy *struct {
			File     string `json:"file"`
			SHA256   string `json:"sha256"`
			Captured string `json:"captured_at"`
		} `json:"policy"`
	} `json:"roles"`
	Providers []struct {
		ARN    string `json:"arn"`
		Status string `json:"status"`
	} `json:"providers"`
}

type gate struct {
	Bundle    string `json:"bundle"`
	Collector string `json:"collector"`
	Exit      int    `json:"collector_exit"`
	Status    string `json:"status"`
	Readiness string `json:"readiness,omitempty"`
	Accepted  bool   `json:"accepted"`
	Scope     string `json:"scope,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Artifact  string `json:"artifact,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

type analysis struct {
	Command string `json:"command"`
	Label   string `json:"label"`
	Format  string `json:"format"`
	Exit    int    `json:"exit"`
	SHA256  string `json:"stdout_sha256"`
}

type scenario struct {
	Name           string          `json:"name"`
	Gates          []gate          `json:"gates"`
	Qualifications []Qualification `json:"github_qualifications,omitempty"`
	ModeSources    []string        `json:"github_mode_sources,omitempty"`
	Candidates     string          `json:"candidates_sha256,omitempty"`
	Rows           int             `json:"candidate_rows,omitempty"`
	Analyses       []analysis      `json:"analyses"`
	Conclusion     string          `json:"conclusion"`
}

type pipelineEvidence struct {
	dir       string
	Version   int        `json:"version"`
	Harness   string     `json:"harness"`
	Boundary  string     `json:"boundary"`
	GoVersion string     `json:"go_version"`
	GOOS      string     `json:"goos"`
	GOARCH    string     `json:"goarch"`
	Scenarios []scenario `json:"scenarios"`
	Result    string     `json:"result"`
}

func buildPipelineTools(t *testing.T) pipelineTools {
	t.Helper()
	dir := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	tools := pipelineTools{filepath.Join(dir, "ghostid"+suffix), filepath.Join(dir, "ghostid-aws"+suffix), filepath.Join(dir, "aws fixture"+suffix)}
	for _, b := range []struct{ out, target string }{{tools.core, "../../cmd/ghostid"}, {tools.aws, "../../cmd/ghostid-aws"}, {tools.cli, "../awscollect/testdata/cli.go"}} {
		if out, err := exec.Command("go", "build", "-o", b.out, b.target).CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v %s", b.target, err, out)
		}
	}
	return tools
}

func pipelineDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	return dir
}

func subjects(style string) (prod, experimental, pattern string) {
	if style == "immutable" {
		return "repo:ghostid-lab@123456/production-deploy@456789:ref:refs/heads/main", "repo:ghostid-lab@123456/experimental@987654:ref:refs/heads/main", "repo:ghostid-lab@123456/*:ref:refs/heads/main"
	}
	return "repo:ghostid-lab/production-deploy:ref:refs/heads/main", "repo:ghostid-lab/experimental:ref:refs/heads/main", "repo:ghostid-lab/*:ref:refs/heads/main"
}

// trustPolicies are synthetic deployed-policy bodies served by the fake AWS CLI.
func trustPolicies(style string) map[string]string {
	prod, experimental, pattern := subjects(style)
	exact := func(effect, sub string) string {
		return fmt.Sprintf(`{"Effect":%q,"Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":%q}}}`, effect, testProvider, sub)
	}
	broad := fmt.Sprintf(`{"Effect":"Allow","Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":%q}}}`, testProvider, pattern)
	return map[string]string{
		"narrow":      `{"Version":"2012-10-17","Statement":[` + exact("Allow", prod) + `]}`,
		"broad":       `{"Version":"2012-10-17","Statement":[` + broad + `]}`,
		"corrected":   `{"Version":"2012-10-17","Statement":[` + broad + `,` + exact("Deny", experimental) + `]}`,
		"unsupported": `{"Version":"2012-10-17","Statement":[` + strings.Replace(broad, "StringLike", "StringNotLike", 1) + `]}`,
	}
}

func callerReply(account string) awsReply {
	return awsReply{Operation: "sts:get-caller-identity", Stdout: fmt.Sprintf(`{"Account":%q,"Arn":"arn:aws:sts::%s:assumed-role/reader/session","UserId":"AROAREADER123456789:session"}`, account, account)}
}

func awsReplies(policy string) []awsReply {
	return []awsReply{
		{Operation: "--version", Stdout: "aws-cli/2.37.12 synthetic\n"},
		callerReply("123456789012"),
		{Operation: "iam:get-role", Stdout: fmt.Sprintf(`{"Role":{"Arn":%q,"RoleName":"production-deploy","Path":"/","RoleId":"AROASYNTHETIC123456789","AssumeRolePolicyDocument":%s,"MaxSessionDuration":3600,"Tags":[]}}`, pipelineRole, policy)},
		{Operation: "iam:get-open-id-connect-provider", Stdout: `{"Url":"token.actions.githubusercontent.com","ClientIDList":["sts.amazonaws.com"],"ThumbprintList":[]}`},
		callerReply("123456789012"),
	}
}

// collectAWS runs the compiled collector into a fresh bundle directory.
func collectAWS(t *testing.T, tools pipelineTools, dir, name string, replies []awsReply) (string, int, []byte) {
	t.Helper()
	fixture := filepath.Join(dir, name+".replies.json")
	b, _ := json.Marshal(replies)
	if err := os.WriteFile(fixture, b, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, name)
	cmd := exec.Command(tools.aws, "collect", "--aws", tools.cli, "--profile", "read only", "--account-id", "123456789012", "--region", "us-east-1", "--role", pipelineRole, "--out", out)
	cmd.Env = append(os.Environ(), "GHOSTID_AWS_FIXTURE="+fixture)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	var exit *exec.ExitError
	if err := cmd.Run(); errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("collector stdout must be empty: %q", stdout.String())
	}
	return out, code, stderr.Bytes()
}

// acceptAWS applies the documented review before any policy is consumed.
func acceptAWS(out, role string, allowPartial bool) (string, gate, error) {
	g := gate{Bundle: filepath.Base(out), Collector: "ghostid-aws"}
	b, err := os.ReadFile(filepath.Join(out, "collection.json"))
	if err != nil {
		return "", g, err
	}
	var m awsManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return "", g, err
	}
	g.Exit, g.Status = m.Exit, m.Status
	want := map[string]int{"complete": 0, "partial": 2, "error": 3}
	switch {
	case m.Version != 1 || m.Analysis:
		return "", g, errors.New("manifest version/analysis_performed")
	case want[m.Status] != m.Exit || (m.Status != "complete" && m.Exit == 0):
		return "", g, errors.New("status and exit disagree")
	case m.Status == "error" || (m.Status == "partial" && !allowPartial):
		return "", g, fmt.Errorf("collection %s is not acceptable for this use", m.Status)
	case m.Account.Declared != "123456789012" || m.Account.Before == nil || *m.Account.Before != m.Account.Declared:
		return "", g, errors.New("account binding")
	case m.Account.After != nil && *m.Account.After != m.Account.Declared:
		return "", g, errors.New("closing account binding")
	case !reflect.DeepEqual(m.Selection.RoleARNs, []string{role}):
		return "", g, errors.New("role was not the explicit selection")
	}
	var file, sum string
	found := 0
	for _, r := range m.Roles {
		if r.ARN == role {
			found++
			if r.Status != "collected" || r.Policy == nil {
				return "", g, errors.New("selected role not collected")
			}
			file, sum = r.Policy.File, r.Policy.SHA256
		}
	}
	if found != 1 {
		return "", g, errors.New("selected role missing")
	}
	if file != "roles/"+digest([]byte(role))+"/trust-policy.json" {
		return "", g, errors.New("unexpected artifact path")
	}
	data, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(file)))
	if err != nil {
		return "", g, err
	}
	if digest(data) != sum {
		return "", g, errors.New("policy hash mismatch")
	}
	g.Accepted, g.Artifact, g.SHA256 = true, file, sum
	g.Scope = "complete"
	if m.Status == "partial" {
		g.Scope = "partial: knowingly retained policy from an incomplete collection"
	}
	return filepath.Join(out, filepath.FromSlash(file)), g, nil
}

// acceptGitHub applies the documented review before an inventory is consumed.
func acceptGitHub(out string, allowPartial bool) (string, Manifest, gate, error) {
	g := gate{Bundle: filepath.Base(out), Collector: "githubcollect"}
	var m Manifest
	b, err := os.ReadFile(filepath.Join(out, "collection.json"))
	if err != nil {
		return "", m, g, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return "", m, g, err
	}
	g.Exit, g.Status, g.Readiness = m.ExitCode, m.Status, m.Inventory.Readiness
	want := map[string]int{"complete": 0, "partial": 2, "error": 3}
	switch {
	case m.Version != 1 || m.AnalysisPerformed:
		return "", m, g, errors.New("manifest version/analysis_performed")
	case want[m.Status] != m.ExitCode:
		return "", m, g, errors.New("status and exit disagree")
	case m.Inventory.Artifact == nil:
		return "", m, g, errors.New("no usable inventory")
	case m.Status == "complete" && m.Inventory.Readiness == "full" && m.Inventory.Artifact.File == "inventory.json":
		g.Scope = "complete selected scope"
	case allowPartial && m.Inventory.Readiness == "partial" && m.Inventory.Artifact.File == "inventory.partial.json":
		g.Scope = "partial: reduced coverage, never an organization-wide or clean conclusion"
	default:
		return "", m, g, fmt.Errorf("not a full inventory (status %s, readiness %s)", m.Status, m.Inventory.Readiness)
	}
	path := filepath.Join(out, m.Inventory.Artifact.File)
	data, err := os.ReadFile(path)
	if err != nil {
		return "", m, g, err
	}
	if digest(data) != m.Inventory.Artifact.SHA256 {
		return "", m, g, errors.New("inventory hash mismatch")
	}
	g.Accepted, g.Artifact, g.SHA256 = true, m.Inventory.Artifact.File, m.Inventory.Artifact.SHA256
	return path, m, g, nil
}

type chain struct {
	t     *testing.T
	tools pipelineTools
	dir   string
	sc    *scenario
	ev    *pipelineEvidence
}

func (c *chain) core(label, format string, args ...string) ([]byte, int) {
	c.t.Helper()
	if format != "" {
		args = append(args, "--format", format)
	}
	out, code := invoke(c.t, c.tools.core, args...)
	c.sc.Analyses = append(c.sc.Analyses, analysis{args[0], label, map[bool]string{true: format, false: "json"}[format != ""], code, digest(out)})
	c.ev.keep(c.t, c.sc.Name, label+"."+map[bool]string{true: "txt", false: "json"}[format == "text"], out)
	return out, code
}

func (c *chain) generate(inventory string) (string, []identityOutput) {
	c.t.Helper()
	first, code := c.core("generate", "", "generate", "--inventory", inventory)
	again, code2 := invoke(c.t, c.tools.core, "generate", "--inventory", inventory)
	if code != 0 || code2 != 0 || !bytes.Equal(first, again) {
		c.t.Fatalf("generation exit %d/%d or nondeterministic output", code, code2)
	}
	var rows []identityOutput
	decode(c.t, first, &rows)
	path := filepath.Join(c.dir, "candidates.json")
	if err := os.WriteFile(path, first, 0o600); err != nil {
		c.t.Fatal(err)
	}
	c.sc.Candidates, c.sc.Rows = digest(first), len(rows)
	return path, rows
}

func writeContract(t *testing.T, dir, sub string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"version": 1, "roleArn": pipelineRole, "approvedIdentities": []identityOutput{{testProvider, "sts.amazonaws.com", sub}}})
	path := filepath.Join(dir, "contract.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func textStatus(t *testing.T, text []byte, header, status string) {
	t.Helper()
	for _, b := range text {
		if b != '\n' && (b < 0x20 || b > 0x7e) {
			t.Fatalf("text byte %#x", b)
		}
	}
	lines := strings.Split(string(text), "\n")
	if len(lines) < 2 || lines[0] != header || lines[1] != "status: "+status {
		t.Fatalf("text header/status: %q", lines[:min(2, len(lines))])
	}
}

func (c *chain) check(label, policy, contract, candidates string) (checkOutput, int) {
	c.t.Helper()
	args := []string{"check", "--policy", policy, "--contract", contract, "--identities", candidates, "--role", pipelineRole}
	out, code := c.core(label, "", args...)
	explicit, explicitCode := invoke(c.t, c.tools.core, append(args, "--format", "json")...)
	if explicitCode != code || !bytes.Equal(out, explicit) {
		c.t.Fatal("default and explicit JSON differ")
	}
	var r checkOutput
	decode(c.t, out, &r)
	text, textCode := c.core(label, "text", args...)
	if textCode != code {
		c.t.Fatalf("text exit %d, JSON exit %d", textCode, code)
	}
	textStatus(c.t, text, "GhostID check", r.Status)
	return r, code
}

func (c *chain) diff(label, before, after, contract, candidates string) (diffOutput, int) {
	c.t.Helper()
	args := []string{"diff", "--before-policy", before, "--after-policy", after, "--contract", contract, "--identities", candidates, "--role", pipelineRole}
	out, code := c.core(label, "", args...)
	var r diffOutput
	decode(c.t, out, &r)
	text, textCode := c.core(label, "text", args...)
	if textCode != code {
		c.t.Fatalf("text exit %d, JSON exit %d", textCode, code)
	}
	textStatus(c.t, text, "GhostID diff", r.Status)
	return r, code
}

func (c *chain) awsSet(style string) map[string]string {
	c.t.Helper()
	paths := map[string]string{}
	for _, mode := range []string{"narrow", "broad", "corrected"} {
		out, code, stderr := collectAWS(c.t, c.tools, c.dir, "aws-"+mode, awsReplies(trustPolicies(style)[mode]))
		if code != 0 || len(stderr) != 0 {
			c.t.Fatalf("aws %s collection exit %d %s", mode, code, stderr)
		}
		path, g, err := acceptAWS(out, pipelineRole, false)
		c.sc.Gates = append(c.sc.Gates, g)
		if err != nil {
			c.t.Fatalf("aws %s gate: %v", mode, err)
		}
		paths[mode] = path
	}
	return paths
}

func (c *chain) github(s *simulation, request Request, allowPartial bool, wantExit int) (string, Manifest) {
	c.t.Helper()
	o, d := setup(c.t, s)
	b, _ := json.Marshal(request)
	if err := os.WriteFile(o.Request, b, 0o600); err != nil {
		c.t.Fatal(err)
	}
	o.Out = filepath.Join(c.dir, "github collection")
	if code, err := runWith(context.Background(), o, d); code != wantExit {
		c.t.Fatalf("github collection exit %d, want %d: %v", code, wantExit, err)
	}
	readManifest(c.t, o.Out)
	if allowPartial {
		if _, _, g, err := acceptGitHub(o.Out, false); err == nil {
			c.t.Fatal("full-scope gate accepted an incomplete collection")
		} else {
			g.Reason = err.Error()
			c.sc.Gates = append(c.sc.Gates, g)
		}
	}
	path, m, g, err := acceptGitHub(o.Out, allowPartial)
	c.sc.Gates = append(c.sc.Gates, g)
	if err != nil {
		c.t.Fatalf("github gate: %v", err)
	}
	c.sc.Qualifications = m.Qualifications
	for _, r := range m.Repositories {
		c.sc.ModeSources = append(c.sc.ModeSources, r.Requested.Repository+"="+r.SubjectMode.Source)
	}
	c.ev.copyBundle(c.t, c.sc.Name, o.Out)
	return path, m
}

func (c *chain) scanSecrets(extra ...[]byte) {
	c.t.Helper()
	sentinels := [][]byte{[]byte(testToken), []byte("SECRET_SENTINEL"), []byte("read only")}
	for _, b := range extra {
		for _, s := range sentinels {
			if bytes.Contains(b, s) {
				c.t.Fatalf("secret sentinel %q leaked into process output", s)
			}
		}
	}
	err := filepath.WalkDir(c.dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || strings.HasSuffix(path, ".replies.json") || strings.HasSuffix(path, ".replies.json.log") || strings.HasSuffix(path, ".replies.json.state") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, s := range sentinels {
			if bytes.Contains(data, s) {
				return fmt.Errorf("secret sentinel %q leaked into %s", s, path)
			}
		}
		return nil
	})
	if err != nil {
		c.t.Fatal(err)
	}
}

func newChain(t *testing.T, tools pipelineTools, ev *pipelineEvidence, name string) *chain {
	ev.Scenarios = append(ev.Scenarios, scenario{Name: name, Gates: []gate{}, Analyses: []analysis{}})
	return &chain{t, tools, pipelineDir(t), &ev.Scenarios[len(ev.Scenarios)-1], ev}
}

func wantRow(t *testing.T, r candidateOutput, pointer, sub string, approved bool, status string) {
	t.Helper()
	if r.Pointer != pointer || r.Identity != (identityOutput{testProvider, "sts.amazonaws.com", sub}) || r.Approved != approved || r.Status != status {
		t.Fatalf("row %s: %+v", pointer, r)
	}
}

func allowedBy(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var v struct {
		Role     string   `json:"roleArn"`
		Contract string   `json:"contract_pointer"`
		Allowed  []string `json:"allowed_by"`
		Reason   string   `json:"reason"`
	}
	decode(t, raw, &v)
	if v.Role != pipelineRole || v.Contract != "/approvedIdentities" {
		t.Fatalf("violation evidence %+v", v)
	}
	return v.Allowed
}

func TestSyntheticPipeline(t *testing.T) {
	tools := buildPipelineTools(t)
	ev := newPipelineEvidence(t)
	for _, style := range []string{"legacy", "immutable"} {
		t.Run("complete/"+style, func(t *testing.T) { pipelineComplete(t, newChain(t, tools, ev, "complete-"+style), style) })
	}
	t.Run("operator-declared", func(t *testing.T) { pipelineDeclared(t, newChain(t, tools, ev, "operator-declared")) })
	t.Run("custom-subject", func(t *testing.T) { pipelineCustom(t, newChain(t, tools, ev, "custom-subject")) })
	t.Run("binding-drift", func(t *testing.T) { pipelineDrift(t, newChain(t, tools, ev, "binding-drift")) })
	t.Run("aws-negatives", func(t *testing.T) { pipelineAWSNegatives(t, newChain(t, tools, ev, "aws-negatives")) })
	ev.write(t)
}

func pipelineComplete(t *testing.T, c *chain, style string) {
	prod, experimental, _ := subjects(style)
	inventory, _ := c.github(&simulation{format: style}, testRequest("auto"), false, 0)
	candidates, rows := c.generate(inventory)
	if !reflect.DeepEqual(rows, []identityOutput{{testProvider, "sts.amazonaws.com", experimental}, {testProvider, "sts.amazonaws.com", prod}}) {
		t.Fatalf("generated rows %v", rows)
	}
	contract := writeContract(t, c.dir, prod)
	policies := c.awsSet(style)
	for _, tc := range []struct {
		mode   string
		exit   int
		counts checkCounts
		status string
	}{{"narrow", 0, checkCounts{2, 1, 0, 1, 0}, "not_admitted"}, {"broad", 1, checkCounts{2, 1, 1, 0, 0}, "violation"}, {"corrected", 0, checkCounts{2, 1, 0, 1, 0}, "not_admitted"}} {
		r, code := c.check("check-"+tc.mode, policies[tc.mode], contract, candidates)
		if code != tc.exit || r.Counts != tc.counts || r.Role != pipelineRole || r.Scope != "supplied_candidates" || len(r.Candidates) != 2 {
			t.Fatalf("%s: exit %d %+v", tc.mode, code, r.Counts)
		}
		wantRow(t, r.Candidates[0], "/0", experimental, false, tc.status)
		wantRow(t, r.Candidates[1], "/1", prod, true, "approved_access")
		switch tc.mode {
		case "narrow":
			if r.Candidates[0].Evaluation.Resolution != "no_allow_match" {
				t.Fatal("narrow resolution")
			}
		case "broad":
			if !reflect.DeepEqual(allowedBy(t, r.Candidates[0].Violation), []string{"/Statement/0"}) {
				t.Fatal("broad Allow evidence")
			}
		case "corrected":
			if e := r.Candidates[0].Evaluation; e.Resolution != "explicit_deny" || !reflect.DeepEqual(e.DeniedBy, []string{"/Statement/1"}) {
				t.Fatalf("corrected Deny evidence %+v", e)
			}
		}
	}
	for _, tc := range []struct {
		before, after string
		exit          int
		counts        diffCounts
		afterViol     int
	}{
		{"narrow", "broad", 1, diffCounts{Compared: 2, Added: 1, Admitted: 1, New: 1, NoViolation: 1}, 1},
		{"broad", "corrected", 0, diffCounts{Compared: 2, Removed: 1, Admitted: 1, Resolved: 1, NoViolation: 1}, 0},
		{"broad", "broad", 0, diffCounts{Compared: 2, Admitted: 2, Persistent: 1, NoViolation: 1}, 1},
	} {
		r, code := c.diff("diff-"+tc.before+"-"+tc.after, policies[tc.before], policies[tc.after], contract, candidates)
		if code != tc.exit || r.Counts != tc.counts || r.After.Counts.Violations != tc.afterViol || len(r.Changes) != 2 {
			t.Fatalf("%s->%s: exit %d %+v", tc.before, tc.after, code, r.Counts)
		}
	}
	if style == "legacy" {
		again, code, _ := collectAWS(t, c.tools, c.dir, "aws-broad-again", awsReplies(trustPolicies(style)["broad"]))
		if code != 0 {
			t.Fatal("repeat collection")
		}
		if a, b := stableProjection(t, filepath.Dir(filepath.Dir(filepath.Dir(policies["broad"])))), stableProjection(t, again); !reflect.DeepEqual(a, b) {
			t.Fatalf("stable AWS projection differs:\n%v\n%v", a, b)
		}
	}
	c.sc.Conclusion = "complete selected scope; static synthetic expectations matched; collector exit 0 is not a safety verdict"
	c.scanSecrets()
}

// stableProjection compares documented stable AWS facts while retaining capture times.
func stableProjection(t *testing.T, bundle string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(bundle, "collection.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m awsManifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.Started == "" || m.Finished == "" {
		t.Fatal("capture times must be retained")
	}
	p := []string{m.Status, fmt.Sprint(m.Exit), m.Selection.Mode, strings.Join(m.Selection.RoleARNs, ",")}
	for _, r := range m.Roles {
		if r.Policy == nil || r.Policy.Captured == "" {
			t.Fatal("policy capture time must be retained")
		}
		p = append(p, r.ARN, r.Status, r.Policy.File, r.Policy.SHA256)
	}
	for _, pr := range m.Providers {
		p = append(p, pr.ARN, pr.Status)
	}
	return p
}

func pipelineDeclared(t *testing.T, c *chain) {
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if strings.Contains(req.URL.Path, "production-deploy") && strings.HasSuffix(req.URL.Path, "/actions/oidc/customization/sub") {
			return response(200, map[string]any{"use_default": true}), nil, true
		}
		return nil, nil, false
	}}
	request := testRequest("auto")
	request.Repositories[0].SubjectFormat = "legacy"
	inventory, m := c.github(s, request, false, 0)
	sources := map[string]string{}
	for _, r := range m.Repositories {
		sources[r.Requested.Repository] = r.SubjectMode.Source
	}
	if sources["ghostid-lab/production-deploy"] != "operator_declared" || sources["ghostid-lab/experimental"] != "api_verified" {
		t.Fatalf("mode sources %v", sources)
	}
	key := digest([]byte("ghostid-lab/production-deploy"))
	declared := false
	for _, q := range m.Qualifications {
		if q.Code == "operator_declared_subject_mode" && q.Repository != nil && *q.Repository == key {
			declared = true
		}
	}
	if !declared {
		t.Fatalf("qualifications %v", m.Qualifications)
	}
	prod, experimental, _ := subjects("legacy")
	candidates, rows := c.generate(inventory)
	if len(rows) != 2 || rows[0].Subject != experimental || rows[1].Subject != prod {
		t.Fatalf("rows %v", rows)
	}
	contract := writeContract(t, c.dir, prod)
	policies := c.awsSet("legacy")
	if r, code := c.check("check-broad", policies["broad"], contract, candidates); code != 1 || r.Counts != (checkCounts{2, 1, 1, 0, 0}) {
		t.Fatalf("declared-mode broad check exit %d %+v", code, r.Counts)
	}
	c.sc.Conclusion = "complete collection, but production's subject format is an operator declaration (qualification recorded), not API or token verification"
	c.scanSecrets()
}

func pipelineCustom(t *testing.T, c *chain) {
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if strings.Contains(req.URL.Path, "experimental") && strings.HasSuffix(req.URL.Path, "/actions/oidc/customization/sub") {
			return response(200, map[string]any{"use_default": false, "include_claim_keys": []any{"repo", "context"}}), nil, true
		}
		return nil, nil, false
	}}
	inventory, m := c.github(s, testRequest("auto"), true, 2)
	excluded := false
	for _, r := range m.Repositories {
		if r.Requested.Repository == "ghostid-lab/experimental" {
			excluded = r.InventoryPointer == nil && r.SubjectMode.Resolved == nil && r.SubjectMode.Code != nil && *r.SubjectMode.Code == "custom_subject_unsupported"
		}
	}
	if !excluded || m.Inventory.Readiness != "partial" {
		t.Fatalf("custom subject must exclude experimental: %+v", m.Inventory)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(inventory), "inventory.json")); !os.IsNotExist(err) {
		t.Fatal("partial collection must not publish inventory.json")
	}
	prod, _, _ := subjects("legacy")
	candidates, rows := c.generate(inventory)
	if len(rows) != 1 || rows[0].Subject != prod {
		t.Fatalf("rows %v", rows)
	}
	contract := writeContract(t, c.dir, prod)
	policies := c.awsSet("legacy")
	r, code := c.check("check-broad", policies["broad"], contract, candidates)
	if code != 0 || r.Counts != (checkCounts{1, 1, 0, 0, 0}) {
		t.Fatalf("partial-scope broad check exit %d %+v", code, r.Counts)
	}
	c.sc.Conclusion = "partial scope: experimental was excluded (custom subject unsupported), so the broad policy's exit 0 is NOT a clean conclusion; the complete scenario shows the hidden violation"
	c.scanSecrets()
}

func pipelineDrift(t *testing.T, c *chain) {
	s := &simulation{override: func(req *http.Request, n int) (*http.Response, error, bool) {
		if req.URL.Path == "/repos/ghostid-lab/production-deploy" && n == 2 {
			m := metadata("production-deploy")
			m["owner"].(map[string]any)["id"] = json.Number("999999")
			return response(200, m), nil, true
		}
		return nil, nil, false
	}}
	inventory, m := c.github(s, testRequest("auto"), true, 3)
	if m.Status != "error" || len(m.Inventory.IncludedRepositories) != 1 {
		t.Fatalf("drift: %s %+v", m.Status, m.Inventory)
	}
	prod, experimental, _ := subjects("legacy")
	candidates, rows := c.generate(inventory)
	if len(rows) != 1 || rows[0].Subject != experimental {
		t.Fatalf("rows %v", rows)
	}
	contract := writeContract(t, c.dir, prod)
	policies := c.awsSet("legacy")
	r, code := c.check("check-broad", policies["broad"], contract, candidates)
	if code != 1 || r.Counts != (checkCounts{1, 0, 1, 0, 0}) {
		t.Fatalf("drift broad check exit %d %+v", code, r.Counts)
	}
	c.sc.Conclusion = "error bundle with production excluded after identity drift; the definite experimental violation remains visible, labeled partial scope"
	c.scanSecrets()
}

func pipelineAWSNegatives(t *testing.T, c *chain) {
	prod, _, _ := subjects("legacy")
	inventory, _ := c.github(&simulation{}, testRequest("auto"), false, 0)
	candidates, _ := c.generate(inventory)
	contract := writeContract(t, c.dir, prod)
	policies := c.awsSet("legacy")
	reject := func(name, role string, allowPartial bool, out string) {
		t.Helper()
		_, g, err := acceptAWS(out, role, allowPartial)
		if err == nil {
			t.Fatalf("%s: gate accepted", name)
		}
		g.Reason = err.Error()
		c.sc.Gates = append(c.sc.Gates, g)
	}

	replies := awsReplies(trustPolicies("legacy")["broad"])
	replies[3] = awsReply{Operation: "iam:get-open-id-connect-provider", Exit: 254, Stderr: `{"Code":"AccessDenied","Message":"SECRET_SENTINEL"}`}
	partial, code, stderr := collectAWS(t, c.tools, c.dir, "aws-provider-denied", replies)
	if code != 2 {
		t.Fatalf("provider denied exit %d", code)
	}
	reject("provider-denied", pipelineRole, false, partial)
	retained, g, err := acceptAWS(partial, pipelineRole, true)
	c.sc.Gates = append(c.sc.Gates, g)
	if err != nil {
		t.Fatal(err)
	}
	if _, cg, _ := acceptAWS(filepath.Dir(filepath.Dir(filepath.Dir(policies["broad"]))), pipelineRole, false); cg.SHA256 != g.SHA256 {
		t.Fatal("partial collection changed the preserved policy bytes")
	}
	a, codeA := c.core("check-broad-complete", "", "check", "--policy", policies["broad"], "--contract", contract, "--identities", candidates, "--role", pipelineRole)
	b, codeB := c.core("check-broad-partial-retained", "", "check", "--policy", retained, "--contract", contract, "--identities", candidates, "--role", pipelineRole)
	if codeA != 1 || codeB != 1 || !bytes.Equal(a, b) {
		t.Fatal("retained partial policy must yield the identical definite finding")
	}

	replies = awsReplies(trustPolicies("legacy")["narrow"])
	replies[1] = callerReply("999999999999")
	wrong, code, wrongErr := collectAWS(t, c.tools, c.dir, "aws-wrong-account", replies)
	if code != 3 {
		t.Fatalf("wrong account exit %d", code)
	}
	reject("wrong-account", pipelineRole, true, wrong)

	corrupt, code, _ := collectAWS(t, c.tools, c.dir, "aws-corrupted", awsReplies(trustPolicies("legacy")["narrow"]))
	if code != 0 {
		t.Fatal("corrupt base collection")
	}
	target := filepath.Join(corrupt, "roles", digest([]byte(pipelineRole)), "trust-policy.json")
	if err := os.WriteFile(target, []byte(trustPolicies("legacy")["broad"]), 0o600); err != nil {
		t.Fatal(err)
	}
	reject("corrupted-artifact", pipelineRole, true, corrupt)
	reject("wrong-role-requested", "arn:aws:iam::123456789012:role/other", true, filepath.Dir(filepath.Dir(filepath.Dir(policies["narrow"]))))

	unsupported, code, _ := collectAWS(t, c.tools, c.dir, "aws-unsupported", awsReplies(trustPolicies("legacy")["unsupported"]))
	if code != 0 {
		t.Fatalf("unsupported policy collection exit %d", code)
	}
	path, g, err := acceptAWS(unsupported, pipelineRole, false)
	c.sc.Gates = append(c.sc.Gates, g)
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); !bytes.Contains(data, []byte("StringNotLike")) {
		t.Fatal("collector filtered unsupported policy content")
	}
	r, code := c.check("check-unsupported", path, contract, candidates)
	if code != 2 || r.Counts != (checkCounts{2, 0, 0, 0, 2}) {
		t.Fatalf("unsupported check exit %d %+v", code, r.Counts)
	}
	c.sc.Conclusion = "incomplete, wrong-account, corrupted and wrong-role bundles were refused before analysis; a complete collection of unsupported policy content stays indeterminate"
	c.scanSecrets(stderr, wrongErr)
}

func newPipelineEvidence(t *testing.T) *pipelineEvidence {
	ev := &pipelineEvidence{Version: 1, Harness: "internal/githubcollect TestSyntheticPipeline", Boundary: pipelineBoundary, GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
	parent := os.Getenv("GHOSTID_EVALUATION_OUT")
	if parent == "" {
		return ev
	}
	if fi, err := os.Stat(parent); err != nil || !fi.IsDir() || !filepath.IsAbs(parent) {
		t.Fatal("GHOSTID_EVALUATION_OUT must be an existing absolute directory")
	}
	ev.dir = filepath.Join(parent, "pipeline")
	if err := os.Mkdir(ev.dir, 0o700); err != nil {
		t.Fatalf("pipeline evidence must be fresh: %v", err)
	}
	return ev
}

func (ev *pipelineEvidence) keep(t *testing.T, scenario, name string, data []byte) {
	if ev.dir == "" {
		return
	}
	dir := filepath.Join(ev.dir, scenario, "reports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (ev *pipelineEvidence) copyBundle(t *testing.T, scenario, bundle string) {
	if ev.dir == "" {
		return
	}
	err := filepath.WalkDir(bundle, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(bundle, path)
		target := filepath.Join(ev.dir, scenario, "github-bundle", rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (ev *pipelineEvidence) write(t *testing.T) {
	if ev.dir == "" {
		return
	}
	ev.Result = "pass"
	if t.Failed() {
		ev.Result = "fail"
	}
	b, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ev.dir, "summary.json"), append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}
