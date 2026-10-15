package evaluation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// The oracle in testdata/cases.json is written by hand from the input files and
// the protocol documents. There is deliberately no mode that rewrites it.

type oracle struct {
	Version  int        `json:"version"`
	Defaults defaults   `json:"defaults"`
	Cases    []caseSpec `json:"cases"`
	NotRun   []notRun   `json:"not_run"`
}

type defaults struct {
	Role        string `json:"role"`
	ProviderArn string `json:"providerArn"`
	Aud         string `json:"aud"`
}

type notRun struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type caseSpec struct {
	ID           string  `json:"id"`
	Category     string  `json:"category"`
	Provenance   string  `json:"provenance"`
	Command      string  `json:"command"`
	Inventory    string  `json:"inventory"`
	Policy       string  `json:"policy"`
	Identity     string  `json:"identity"`
	BeforePolicy string  `json:"before_policy"`
	AfterPolicy  string  `json:"after_policy"`
	Plan         string  `json:"plan"`
	Resource     string  `json:"resource"`
	Contract     string  `json:"contract"`
	Role         string  `json:"role"`
	Identities   *source `json:"identities"`
	Expect       expect  `json:"expect"`
}

type source struct {
	File      string `json:"file"`
	Generated string `json:"generated"`
}

type expect struct {
	Exit            *int               `json:"exit"`
	BlockedBy       string             `json:"blocked_by"`
	StderrPointer   string             `json:"stderr_pointer"`
	Status          string             `json:"status"`
	Counts          map[string]int     `json:"counts"`
	Rows            []rowExpect        `json:"rows"`
	Decision        string             `json:"decision"`
	Resolution      string             `json:"resolution"`
	DeniedBy        []string           `json:"denied_by"`
	Unsupported     []string           `json:"unsupported"`
	Changes         []changeExpect     `json:"changes"`
	BeforeStatus    string             `json:"before_status"`
	AfterStatus     string             `json:"after_status"`
	AfterViolations *int               `json:"after_violations"`
	Source          map[string]*string `json:"source"`
	Issues          []issueExpect      `json:"issues"`
	Check           *checkExpect       `json:"check"`
	CheckNull       bool               `json:"check_null"`
}

type rowExpect struct {
	ProviderArn string   `json:"providerArn"`
	Aud         string   `json:"aud"`
	Sub         string   `json:"sub"`
	Approved    *bool    `json:"approved"`
	Status      string   `json:"status"`
	Resolution  string   `json:"resolution"`
	AllowedBy   []string `json:"allowed_by"`
	DeniedBy    []string `json:"denied_by"`
	Unsupported []string `json:"unsupported"`
}

type changeExpect struct {
	Access    string `json:"access"`
	Violation string `json:"violation"`
}

type issueExpect struct {
	Code    string `json:"code"`
	Pointer string `json:"pointer"`
}

type checkExpect struct {
	Status string         `json:"status"`
	Counts map[string]int `json:"counts"`
	Rows   []rowExpect    `json:"rows"`
}

// Observed projections of the documented output schemas.

type identity struct {
	ProviderArn string `json:"providerArn"`
	Aud         string `json:"aud"`
	Sub         string `json:"sub"`
}

type pointerItem struct {
	Pointer string `json:"pointer"`
}

type evaluation struct {
	Decision    string        `json:"decision"`
	Scope       string        `json:"scope"`
	Resolution  string        `json:"resolution"`
	DeniedBy    []string      `json:"denied_by"`
	Unsupported []pointerItem `json:"unsupported"`
}

type violation struct {
	RoleArn         string   `json:"roleArn"`
	ContractPointer string   `json:"contract_pointer"`
	AllowedBy       []string `json:"allowed_by"`
}

type candidateRow struct {
	Pointer    string     `json:"pointer"`
	Identity   identity   `json:"identity"`
	Approved   bool       `json:"approved"`
	Status     string     `json:"status"`
	Evaluation evaluation `json:"evaluation"`
	Violation  *violation `json:"violation"`
}

type checkResult struct {
	Status     string         `json:"status"`
	Scope      string         `json:"scope"`
	RoleArn    string         `json:"roleArn"`
	Counts     map[string]int `json:"counts"`
	Candidates []candidateRow `json:"candidates"`
}

type changeRow struct {
	Pointer   string   `json:"pointer"`
	Identity  identity `json:"identity"`
	Approved  bool     `json:"approved"`
	Access    string   `json:"access_change"`
	Violation string   `json:"violation_change"`
}

type diffResult struct {
	Version int            `json:"version"`
	Status  string         `json:"status"`
	Scope   string         `json:"scope"`
	RoleArn string         `json:"roleArn"`
	Counts  map[string]int `json:"counts"`
	Before  checkResult    `json:"before"`
	After   checkResult    `json:"after"`
	Changes []changeRow    `json:"changes"`
}

type planResult struct {
	Version int               `json:"version"`
	Status  string            `json:"status"`
	Scope   string            `json:"scope"`
	RoleArn string            `json:"roleArn"`
	Source  map[string]string `json:"source"`
	Issues  []issueExpect     `json:"issues"`
	Check   *checkResult      `json:"check"`
}

type caseResult struct {
	ID         string         `json:"id"`
	Category   string         `json:"category"`
	Command    string         `json:"command"`
	Args       []string       `json:"argv"`
	Expected   outcomeSummary `json:"expected"`
	Actual     outcomeSummary `json:"actual"`
	Result     string         `json:"result"`
	Mismatches []string       `json:"mismatches"`
}

type outcomeSummary struct {
	Exit         *int           `json:"exit"`
	Status       string         `json:"status,omitempty"`
	Counts       map[string]int `json:"counts,omitempty"`
	BlockedBy    string         `json:"blocked_by,omitempty"`
	StdoutSHA256 string         `json:"stdout_sha256,omitempty"`
	TextSHA256   string         `json:"text_sha256,omitempty"`
	StderrBytes  *int           `json:"stderr_bytes,omitempty"`
}

type inputRecord struct {
	Path   string `json:"path"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type corpusSummary struct {
	Version   int           `json:"version"`
	Result    string        `json:"result"`
	Harness   string        `json:"harness"`
	GoVersion string        `json:"go_version"`
	GOOS      string        `json:"goos"`
	GOARCH    string        `json:"goarch"`
	NumCPU    int           `json:"num_cpu"`
	Binary    binaryInfo    `json:"binary"`
	Oracle    inputRecord   `json:"oracle"`
	Inputs    []inputRecord `json:"inputs"`
	Totals    totals        `json:"totals"`
	Cases     []caseResult  `json:"cases"`
	NotRun    []notRun      `json:"not_run"`
	Notes     []string      `json:"notes"`
}

type totals struct {
	Cases           int            `json:"cases"`
	Matched         int            `json:"matched"`
	Mismatched      int            `json:"mismatched"`
	Blocked         int            `json:"blocked"`
	ByExpectedExit  map[string]int `json:"by_expected_exit"`
	ExpectedBlocked int            `json:"expected_blocked"`
	Invocations     int            `json:"invocations"`
}

type mismatches []string

func (m *mismatches) add(format string, a ...any) { *m = append(*m, fmt.Sprintf(format, a...)) }

func (m *mismatches) eq(field string, want, got any) {
	if !reflect.DeepEqual(want, got) {
		m.add("%s: want %v, got %v", field, want, got)
	}
}

func strict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func decodeJSON(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func loadOracle(t *testing.T) (oracle, []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var o oracle
	if err := strict(data, &o); err != nil {
		t.Fatalf("oracle: %v", err)
	}
	if err := validateOracle(o); err != nil {
		t.Fatalf("oracle: %v", err)
	}
	return o, data
}

func (c caseSpec) paths() []string {
	var out []string
	for _, p := range []string{c.Inventory, c.Policy, c.Identity, c.BeforePolicy, c.AfterPolicy, c.Plan, c.Contract} {
		if p != "" {
			out = append(out, p)
		}
	}
	if c.Identities != nil && c.Identities.File != "" {
		out = append(out, c.Identities.File)
	}
	return out
}

var checkKeys = []string{"checked", "approved_access", "violations", "not_admitted", "indeterminate"}
var diffKeys = []string{"compared", "access_added", "access_removed", "unchanged_admitted", "unchanged_not_admitted", "indeterminate", "new_violations", "resolved_violations", "persistent_violations", "no_violation"}
var checkStatus = map[int]string{0: "no_violations_found", 1: "violations_found", 2: "indeterminate"}
var diffStatus = map[int]string{0: "no_new_violations_found", 1: "new_violations_found", 2: "indeterminate"}

// validateOracle checks the hand-written expectations for internal consistency
// before any GhostID output is observed.
func validateOracle(o oracle) error {
	if o.Version != 1 || o.Defaults.Role == "" || o.Defaults.ProviderArn == "" || o.Defaults.Aud == "" {
		return fmt.Errorf("version/defaults")
	}
	seen := map[string]string{}
	for _, c := range o.Cases {
		if c.ID == "" || c.Category == "" || c.Provenance == "" {
			return fmt.Errorf("%q: id/category/provenance required", c.ID)
		}
		if _, dup := seen[c.ID]; dup {
			return fmt.Errorf("%s: duplicate id", c.ID)
		}
		required := map[string][]string{
			"generate":   {c.Inventory},
			"eval":       {c.Policy, c.Identity},
			"check":      {c.Policy, c.Contract},
			"diff":       {c.BeforePolicy, c.AfterPolicy, c.Contract},
			"check-plan": {c.Plan, c.Resource, c.Contract},
		}[c.Command]
		if required == nil {
			return fmt.Errorf("%s: unknown command %q", c.ID, c.Command)
		}
		for _, r := range required {
			if r == "" {
				return fmt.Errorf("%s: missing required input", c.ID)
			}
		}
		needsIdentities := c.Command == "check" || c.Command == "diff" || c.Command == "check-plan"
		if needsIdentities != (c.Identities != nil) {
			return fmt.Errorf("%s: identities presence", c.ID)
		}
		if c.Identities != nil {
			if (c.Identities.File == "") == (c.Identities.Generated == "") {
				return fmt.Errorf("%s: exactly one identity source", c.ID)
			}
			if g := c.Identities.Generated; g != "" && seen[g] != "generate" {
				return fmt.Errorf("%s: generated source %q must be an earlier generate case", c.ID, g)
			}
		}
		for _, p := range c.paths() {
			if filepath.IsAbs(p) || strings.Contains(p, "\\") || strings.Contains(p, "..") {
				return fmt.Errorf("%s: path %q must be repo-relative", c.ID, p)
			}
			if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(p))); err != nil {
				return fmt.Errorf("%s: %v", c.ID, err)
			}
		}
		e := c.Expect
		if e.BlockedBy != "" {
			if c.Identities == nil || c.Identities.Generated != e.BlockedBy || e.Exit != nil {
				return fmt.Errorf("%s: blocked_by must name the generated source and omit exit", c.ID)
			}
		} else if e.Exit == nil {
			return fmt.Errorf("%s: exit required", c.ID)
		}
		if err := consistent(c); err != nil {
			return fmt.Errorf("%s: %v", c.ID, err)
		}
		seen[c.ID] = c.Command
	}
	return nil
}

func consistent(c caseSpec) error {
	e := c.Expect
	if e.Exit == nil {
		return nil
	}
	exit := *e.Exit
	if exit == 3 {
		if e.Status != "" || e.Counts != nil || e.Rows != nil || e.Check != nil {
			return fmt.Errorf("error expectations carry no report")
		}
		return nil
	}
	switch c.Command {
	case "generate":
		if exit != 0 || len(e.Rows) == 0 {
			return fmt.Errorf("generate success needs rows")
		}
	case "check":
		if e.Status != checkStatus[exit] {
			return fmt.Errorf("status/exit")
		}
		return checkConsistent(e.Counts, e.Rows)
	case "check-plan":
		if e.Status != checkStatus[exit] || e.Source == nil || e.Issues == nil || (e.Check == nil) != e.CheckNull {
			return fmt.Errorf("plan status/source/issues/check")
		}
		if e.Check != nil {
			if e.Check.Status != checkStatus[0] && e.Check.Status != checkStatus[1] && e.Check.Status != checkStatus[2] {
				return fmt.Errorf("nested status")
			}
			if err := checkConsistent(e.Check.Counts, e.Check.Rows); err != nil {
				return err
			}
			if exit != 2 && e.Check.Status != e.Status {
				return fmt.Errorf("complete plan status must equal nested status")
			}
		}
	case "diff":
		if e.Status != diffStatus[exit] || len(e.Counts) != len(diffKeys) {
			return fmt.Errorf("diff status/counts")
		}
		n := e.Counts
		access := n["access_added"] + n["access_removed"] + n["unchanged_admitted"] + n["unchanged_not_admitted"] + n["indeterminate"]
		viol := n["new_violations"] + n["resolved_violations"] + n["persistent_violations"] + n["no_violation"] + n["indeterminate"]
		if access != n["compared"] || viol != n["compared"] || len(e.Changes) != n["compared"] {
			return fmt.Errorf("diff partitions")
		}
		tally := map[string]int{}
		for _, ch := range e.Changes {
			tally[ch.Access]++
			if ch.Violation != "indeterminate" {
				tally[ch.Violation]++
			}
			if (ch.Access == "indeterminate") != (ch.Violation == "indeterminate") {
				return fmt.Errorf("indeterminate transitions must pair")
			}
		}
		for _, k := range []string{"access_added", "access_removed", "unchanged_admitted", "unchanged_not_admitted", "indeterminate", "no_violation"} {
			if tally[k] != n[k] {
				return fmt.Errorf("diff tally %s", k)
			}
		}
		for k, v := range map[string]string{"new_violation": "new_violations", "resolved_violation": "resolved_violations", "persistent_violation": "persistent_violations"} {
			if tally[k] != n[v] {
				return fmt.Errorf("diff tally %s", k)
			}
		}
		if e.BeforeStatus == "" || e.AfterStatus == "" || e.AfterViolations == nil {
			return fmt.Errorf("diff side expectations required")
		}
	case "eval":
		if (exit == 2) != (e.Decision == "indeterminate") || e.Decision == "" {
			return fmt.Errorf("eval decision/exit")
		}
	}
	return nil
}

func checkConsistent(counts map[string]int, rows []rowExpect) error {
	if len(counts) != len(checkKeys) {
		return fmt.Errorf("check counts need all five keys")
	}
	if counts["checked"] != counts["approved_access"]+counts["violations"]+counts["not_admitted"]+counts["indeterminate"] || len(rows) != counts["checked"] {
		return fmt.Errorf("check partitions")
	}
	tally := map[string]int{}
	for _, r := range rows {
		if r.Approved == nil || r.Sub == "" {
			return fmt.Errorf("rows need sub and approved")
		}
		tally[r.Status]++
		switch r.Status {
		case "approved_access":
			if !*r.Approved || r.Resolution != "allow_match" {
				return fmt.Errorf("approved_access row")
			}
		case "violation":
			if *r.Approved || r.Resolution != "allow_match" || len(r.AllowedBy) == 0 {
				return fmt.Errorf("violation row")
			}
		case "not_admitted":
			if (r.Resolution == "explicit_deny") != (len(r.DeniedBy) > 0) || (r.Resolution != "explicit_deny" && r.Resolution != "no_allow_match") {
				return fmt.Errorf("not_admitted row")
			}
		case "indeterminate":
			if r.Resolution != "" || len(r.Unsupported) == 0 {
				return fmt.Errorf("indeterminate row")
			}
		default:
			return fmt.Errorf("row status %q", r.Status)
		}
	}
	if tally["approved_access"] != counts["approved_access"] || tally["violation"] != counts["violations"] || tally["not_admitted"] != counts["not_admitted"] || tally["indeterminate"] != counts["indeterminate"] {
		return fmt.Errorf("row tally")
	}
	return nil
}

type runner struct {
	t           *testing.T
	o           oracle
	ws          string
	generated   map[string][]byte
	failed      map[string]bool
	inputs      map[string]inputRecord
	invocations int
	evidence    string
}

func TestCorpus(t *testing.T) {
	o, oracleBytes := loadOracle(t)
	r := &runner{t: t, o: o, ws: t.TempDir(), generated: map[string][]byte{}, failed: map[string]bool{}, inputs: map[string]inputRecord{}}
	out := evidenceDir(t, "corpus")
	if out != "" {
		r.evidence = filepath.Join(out, "evidence")
	}
	var results []caseResult
	for _, c := range o.Cases {
		var res caseResult
		t.Run(c.ID, func(t *testing.T) {
			res = r.execute(c)
			if res.Result != "matched" {
				t.Errorf("%s: %s %v", c.ID, res.Result, res.Mismatches)
			}
		})
		results = append(results, res)
	}
	if out != "" {
		writeCorpusSummary(t, out, r, results, oracleBytes)
	}
}

func (r *runner) stage(rel string) string {
	if _, done := r.inputs[rel]; !done {
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if err != nil {
			r.t.Fatal(err)
		}
		target := filepath.Join(r.ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			r.t.Fatal(err)
		}
		r.inputs[rel] = inputRecord{rel, len(data), digest(data)}
	}
	return rel
}

func (r *runner) args(c caseSpec) ([]string, []byte) {
	role := c.Role
	if role == "" {
		role = r.o.Defaults.Role
	}
	var ids string
	var idBytes []byte
	if c.Identities != nil {
		if c.Identities.File != "" {
			ids = r.stage(c.Identities.File)
			idBytes, _ = os.ReadFile(filepath.Join(r.ws, filepath.FromSlash(ids)))
		} else {
			ids = "generated/" + c.Identities.Generated + ".json"
			idBytes = r.generated[c.Identities.Generated]
		}
	}
	switch c.Command {
	case "generate":
		return []string{"generate", "--inventory", r.stage(c.Inventory)}, nil
	case "eval":
		return []string{"eval", "--policy", r.stage(c.Policy), "--identity", r.stage(c.Identity)}, nil
	case "check":
		return []string{"check", "--policy", r.stage(c.Policy), "--contract", r.stage(c.Contract), "--identities", ids, "--role", role}, idBytes
	case "diff":
		return []string{"diff", "--before-policy", r.stage(c.BeforePolicy), "--after-policy", r.stage(c.AfterPolicy), "--contract", r.stage(c.Contract), "--identities", ids, "--role", role}, idBytes
	default:
		return []string{"check-plan", "--plan", r.stage(c.Plan), "--resource", c.Resource, "--contract", r.stage(c.Contract), "--identities", ids, "--role", role}, idBytes
	}
}

func (r *runner) invoke(args ...string) result {
	r.invocations++
	res, err := run(r.ws, ghost, args...)
	if err != nil {
		r.t.Fatalf("harness error running %v: %v", args, err)
	}
	return res
}

func (r *runner) execute(c caseSpec) caseResult {
	res := caseResult{ID: c.ID, Category: c.Category, Command: c.Command, Mismatches: []string{}}
	res.Expected = outcomeSummary{Exit: c.Expect.Exit, Status: c.Expect.Status, Counts: c.Expect.Counts, BlockedBy: c.Expect.BlockedBy}
	if c.Identities != nil && c.Identities.Generated != "" && r.failed[c.Identities.Generated] {
		if c.Expect.BlockedBy == c.Identities.Generated {
			res.Result = "matched"
		} else {
			res.Result = "blocked"
		}
		res.Actual.BlockedBy = c.Identities.Generated
		r.failed[c.ID] = true
		return res
	}
	var m mismatches
	if c.Expect.BlockedBy != "" {
		m.add("expected dependency %s to fail, but it succeeded", c.Expect.BlockedBy)
	}
	args, idBytes := r.args(c)
	res.Args = args
	main := r.invoke(args...)
	exit, stderrBytes := main.exit, len(main.stderr)
	res.Actual = outcomeSummary{Exit: &exit, StdoutSHA256: digest(main.stdout), StderrBytes: &stderrBytes}
	r.keep(c.ID, "stdout.json", main.stdout)
	r.keep(c.ID, "stderr.txt", main.stderr)
	if c.Expect.Exit != nil {
		m.eq("exit", *c.Expect.Exit, main.exit)
	}
	if main.exit == 3 || (c.Expect.Exit != nil && *c.Expect.Exit == 3) {
		if len(main.stdout) != 0 || len(main.stderr) == 0 {
			m.add("error: want empty stdout and a diagnostic, got stdout=%d stderr=%d bytes", len(main.stdout), len(main.stderr))
		}
		if p := c.Expect.StderrPointer; p != "" && !bytes.Contains(main.stderr, []byte(p)) {
			m.add("stderr lacks pointer %s", p)
		}
		if c.Command == "check" || c.Command == "diff" || c.Command == "check-plan" {
			for _, f := range []string{"json", "text"} {
				alt := r.invoke(append(args, "--format", f)...)
				if alt.exit != main.exit || len(alt.stdout) != 0 {
					m.add("--format %s error behavior differs: exit %d stdout %d bytes", f, alt.exit, len(alt.stdout))
				}
			}
		}
		if c.Command == "generate" {
			r.failed[c.ID] = true
		}
		return finish(res, m)
	}
	if len(main.stderr) != 0 {
		m.add("stderr must be empty on analysis exit %d", main.exit)
	}
	switch c.Command {
	case "generate":
		r.generate(c, main, &m)
		if len(m) > 0 {
			r.failed[c.ID] = true
		}
	case "eval":
		compareEval(c.Expect, main.stdout, &m)
	default:
		r.formats(args, main, &m)
		status, counts := r.compareReport(c, main.stdout, idBytes, &m)
		res.Actual.Status, res.Actual.Counts = status, counts
		text := r.invoke(append(args, "--format", "text")...)
		res.Actual.TextSHA256 = digest(text.stdout)
		r.keep(c.ID, "stdout.txt", text.stdout)
		if text.exit != main.exit || len(text.stderr) != 0 {
			m.add("text: exit %d stderr %d bytes, want exit %d and empty stderr", text.exit, len(text.stderr), main.exit)
		}
		validateText(c.Command, text.stdout, main.stdout, &m)
	}
	return finish(res, m)
}

func finish(res caseResult, m mismatches) caseResult {
	res.Mismatches = append(res.Mismatches, m...)
	res.Result = "matched"
	if len(res.Mismatches) > 0 {
		res.Result = "mismatched"
	}
	return res
}

func (r *runner) keep(id, name string, data []byte) {
	if r.evidence == "" || len(data) == 0 {
		return
	}
	dir := filepath.Join(r.evidence, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *runner) generate(c caseSpec, first result, m *mismatches) {
	var rows []identity
	if err := strict(first.stdout, &rows); err != nil || len(rows) == 0 {
		m.add("generated output is not a nonempty identity array: %v", err)
		return
	}
	want := make([]identity, len(c.Expect.Rows))
	for i, row := range c.Expect.Rows {
		want[i] = r.tuple(row)
	}
	m.eq("rows", want, rows)
	again := r.invoke("generate", "--inventory", c.Inventory)
	if again.exit != 0 || !bytes.Equal(again.stdout, first.stdout) {
		m.add("repeated generation differs")
	}
	if len(*m) > 0 {
		return
	}
	target := filepath.Join(r.ws, "generated", c.ID+".json")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(target, first.stdout, 0o600); err != nil {
		r.t.Fatal(err)
	}
	r.generated[c.ID] = first.stdout
}

func (r *runner) tuple(row rowExpect) identity {
	id := identity{r.o.Defaults.ProviderArn, r.o.Defaults.Aud, row.Sub}
	if row.ProviderArn != "" {
		id.ProviderArn = row.ProviderArn
	}
	if row.Aud != "" {
		id.Aud = row.Aud
	}
	return id
}

func (r *runner) formats(args []string, main result, m *mismatches) {
	explicit := r.invoke(append(args, "--format", "json")...)
	if explicit.exit != main.exit || !bytes.Equal(explicit.stdout, main.stdout) || len(explicit.stderr) != 0 {
		m.add("default and --format json output differ")
	}
}

func (r *runner) compareReport(c caseSpec, stdout, idBytes []byte, m *mismatches) (string, map[string]int) {
	var supplied []identity
	if err := strict(idBytes, &supplied); err != nil {
		r.t.Fatalf("%s: supplied identities: %v", c.ID, err)
	}
	role := c.Role
	if role == "" {
		role = r.o.Defaults.Role
	}
	e := c.Expect
	switch c.Command {
	case "check":
		var got checkResult
		if err := decodeJSON(stdout, &got); err != nil {
			m.add("check JSON: %v", err)
			return "", nil
		}
		r.compareCheck("", checkExpect{e.Status, e.Counts, e.Rows}, got, supplied, role, m)
		return got.Status, got.Counts
	case "diff":
		var got diffResult
		if err := decodeJSON(stdout, &got); err != nil {
			m.add("diff JSON: %v", err)
			return "", nil
		}
		m.eq("version", 1, got.Version)
		m.eq("status", e.Status, got.Status)
		m.eq("scope", "supplied_candidates", got.Scope)
		m.eq("roleArn", role, got.RoleArn)
		m.eq("counts", e.Counts, got.Counts)
		m.eq("before.status", e.BeforeStatus, got.Before.Status)
		m.eq("after.status", e.AfterStatus, got.After.Status)
		m.eq("after.violations", *e.AfterViolations, got.After.Counts["violations"])
		if len(got.Changes) != len(e.Changes) || len(got.Before.Candidates) != len(supplied) || len(got.After.Candidates) != len(supplied) {
			m.add("row count: changes %d, before %d, after %d, want %d", len(got.Changes), len(got.Before.Candidates), len(got.After.Candidates), len(e.Changes))
			return got.Status, got.Counts
		}
		for i, ch := range got.Changes {
			at := fmt.Sprintf("changes[%d]", i)
			m.eq(at+".pointer", fmt.Sprintf("/%d", i), ch.Pointer)
			m.eq(at+".identity", supplied[i], ch.Identity)
			m.eq(at+".approved", got.Before.Candidates[i].Approved, ch.Approved)
			m.eq(at+".access_change", e.Changes[i].Access, ch.Access)
			m.eq(at+".violation_change", e.Changes[i].Violation, ch.Violation)
		}
		return got.Status, got.Counts
	default:
		var got planResult
		if err := decodeJSON(stdout, &got); err != nil {
			m.add("check-plan JSON: %v", err)
			return "", nil
		}
		m.eq("version", 1, got.Version)
		m.eq("status", e.Status, got.Status)
		m.eq("scope", "selected_resource", got.Scope)
		m.eq("roleArn", role, got.RoleArn)
		m.eq("source.kind", "terraform_plan", got.Source["kind"])
		m.eq("source.plan_path", c.Plan, got.Source["plan_path"])
		m.eq("source.resource_address", c.Resource, got.Source["resource_address"])
		for k, want := range e.Source {
			v, present := got.Source[k]
			switch {
			case want == nil && present:
				m.add("source.%s: want absent, got %q", k, v)
			case want != nil && (!present || v != *want):
				m.add("source.%s: want %q, got %q (present=%t)", k, *want, v, present)
			}
		}
		issues := make([]issueExpect, len(got.Issues))
		for i, is := range got.Issues {
			issues[i] = issueExpect{is.Code, is.Pointer}
		}
		m.eq("issues", e.Issues, issues)
		switch {
		case e.CheckNull && got.Check != nil:
			m.add("check: want null")
		case !e.CheckNull && got.Check == nil:
			m.add("check: want a nested result, got null")
		case got.Check != nil:
			r.compareCheck("check.", *e.Check, *got.Check, supplied, role, m)
			return got.Status, got.Check.Counts
		}
		return got.Status, nil
	}
}

func (r *runner) compareCheck(prefix string, want checkExpect, got checkResult, supplied []identity, role string, m *mismatches) {
	m.eq(prefix+"status", want.Status, got.Status)
	m.eq(prefix+"scope", "supplied_candidates", got.Scope)
	m.eq(prefix+"roleArn", role, got.RoleArn)
	m.eq(prefix+"counts", want.Counts, got.Counts)
	if len(got.Candidates) != len(want.Rows) || len(supplied) != len(want.Rows) {
		m.add("%srows: want %d, got %d (supplied %d)", prefix, len(want.Rows), len(got.Candidates), len(supplied))
		return
	}
	decision := map[string]string{"approved_access": "matches_trust", "violation": "matches_trust", "not_admitted": "does_not_match_trust", "indeterminate": "indeterminate"}
	for i, row := range got.Candidates {
		w := want.Rows[i]
		at := fmt.Sprintf("%srows[%d]", prefix, i)
		m.eq(at+".pointer", fmt.Sprintf("/%d", i), row.Pointer)
		m.eq(at+".identity", r.tuple(w), row.Identity)
		m.eq(at+".identity(supplied)", supplied[i], row.Identity)
		m.eq(at+".approved", *w.Approved, row.Approved)
		m.eq(at+".status", w.Status, row.Status)
		m.eq(at+".decision", decision[w.Status], row.Evaluation.Decision)
		m.eq(at+".scope", "supplied_identity", row.Evaluation.Scope)
		m.eq(at+".resolution", w.Resolution, row.Evaluation.Resolution)
		m.eq(at+".denied_by", nonNil(w.DeniedBy), nonNil(row.Evaluation.DeniedBy))
		var unsupported []string
		for _, u := range row.Evaluation.Unsupported {
			unsupported = append(unsupported, u.Pointer)
		}
		m.eq(at+".unsupported", nonNil(w.Unsupported), nonNil(unsupported))
		switch {
		case w.Status == "violation" && row.Violation == nil:
			m.add("%s.violation: missing evidence", at)
		case w.Status == "violation":
			m.eq(at+".violation.roleArn", role, row.Violation.RoleArn)
			m.eq(at+".violation.contract_pointer", "/approvedIdentities", row.Violation.ContractPointer)
			m.eq(at+".violation.allowed_by", w.AllowedBy, row.Violation.AllowedBy)
		case row.Violation != nil:
			m.add("%s.violation: unexpected evidence", at)
		}
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func compareEval(e expect, stdout []byte, m *mismatches) {
	var got evaluation
	if err := decodeJSON(stdout, &got); err != nil {
		m.add("eval JSON: %v", err)
		return
	}
	m.eq("decision", e.Decision, got.Decision)
	m.eq("scope", "supplied_identity", got.Scope)
	m.eq("resolution", e.Resolution, got.Resolution)
	m.eq("denied_by", nonNil(e.DeniedBy), nonNil(got.DeniedBy))
	var unsupported []string
	for _, u := range got.Unsupported {
		unsupported = append(unsupported, u.Pointer)
	}
	m.eq("unsupported", nonNil(e.Unsupported), nonNil(unsupported))
}

// validateText checks only documented structural report fields against the JSON
// result; English summaries and reasons are never asserted.
func validateText(command string, text, jsonOut []byte, m *mismatches) {
	for _, b := range text {
		if b != '\n' && (b < 0x20 || b > 0x7e) {
			m.add("text: byte %#x is not printable ASCII or LF", b)
			return
		}
	}
	if !bytes.HasSuffix(text, []byte("\n")) {
		m.add("text: missing final LF")
		return
	}
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	has := func(want string) {
		for _, l := range lines {
			if l == want {
				return
			}
		}
		m.add("text: missing line %q", want)
	}
	hasPrefix := func(want string) {
		for _, l := range lines {
			if strings.HasPrefix(l, want) {
				return
			}
		}
		m.add("text: missing line prefix %q", want)
	}
	header := map[string]string{"check": "GhostID check", "diff": "GhostID diff", "check-plan": "GhostID check-plan"}[command]
	if len(lines) < 2 || lines[0] != header {
		m.add("text: header want %q", header)
		return
	}
	checkLines := func(c checkResult, indent string) {
		n := c.Counts
		has(fmt.Sprintf("%scounts: checked=%d approved_access=%d violations=%d not_admitted=%d indeterminate=%d", indent, n["checked"], n["approved_access"], n["violations"], n["not_admitted"], n["indeterminate"]))
		for _, row := range c.Candidates {
			hasPrefix(fmt.Sprintf("%scandidate %q: status=%s approved=%t decision=%s", indent, row.Pointer, row.Status, row.Approved, row.Evaluation.Decision))
		}
	}
	switch command {
	case "check":
		var c checkResult
		if decodeJSON(jsonOut, &c) != nil {
			return
		}
		m.eq("text.status", "status: "+c.Status, lines[1])
		checkLines(c, "")
	case "diff":
		var d diffResult
		if decodeJSON(jsonOut, &d) != nil {
			return
		}
		n := d.Counts
		m.eq("text.status", "status: "+d.Status, lines[1])
		has(fmt.Sprintf("access counts: compared=%d access_added=%d access_removed=%d unchanged_admitted=%d unchanged_not_admitted=%d indeterminate=%d", n["compared"], n["access_added"], n["access_removed"], n["unchanged_admitted"], n["unchanged_not_admitted"], n["indeterminate"]))
		has(fmt.Sprintf("violation counts: new_violations=%d resolved_violations=%d persistent_violations=%d no_violation=%d indeterminate=%d", n["new_violations"], n["resolved_violations"], n["persistent_violations"], n["no_violation"], n["indeterminate"]))
		for _, ch := range d.Changes {
			has(fmt.Sprintf("candidate %q: approved=%t access_change=%s violation_change=%s", ch.Pointer, ch.Approved, ch.Access, ch.Violation))
		}
		m.eq("text.final", "overall diff status: "+d.Status, lines[len(lines)-1])
	case "check-plan":
		var p planResult
		if decodeJSON(jsonOut, &p) != nil {
			return
		}
		m.eq("text.status", "status: "+p.Status, lines[1])
		m.eq("text.final", "overall check-plan status: "+p.Status, lines[len(lines)-1])
		if p.Check != nil {
			has("  GhostID check")
			has("  status: " + p.Check.Status)
			checkLines(*p.Check, "  ")
		} else if bytes.Contains(text, []byte("\n  GhostID check\n")) {
			m.add("text: nested check report present although check is null")
		}
	}
}

func writeCorpusSummary(t *testing.T, out string, r *runner, results []caseResult, oracleBytes []byte) {
	s := corpusSummary{
		Version: 1, Result: "pass", Harness: "internal/evaluation TestCorpus",
		GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, NumCPU: runtime.NumCPU(),
		Binary: ghostInfo, Oracle: inputRecord{"internal/evaluation/testdata/cases.json", len(oracleBytes), digest(oracleBytes)},
		Cases: results, NotRun: r.o.NotRun,
		Totals: totals{ByExpectedExit: map[string]int{}, Invocations: r.invocations},
		Notes: []string{
			"Expected values are hand-derived from the inputs and protocol documents; they are not generated from GhostID output.",
			"An expected exit 1, 2 or 3 that is observed is a successful classification; an expected indeterminate is not a safety result.",
			"Input hashes describe bytes consumed from this checkout; Windows autocrlf can change bytes of reused non-Go fixtures. Use the commit and clean state as the reproduction key.",
			"Results apply only to this labeled synthetic corpus and the supported subset.",
		},
	}
	for _, rec := range r.inputs {
		s.Inputs = append(s.Inputs, rec)
	}
	sort.Slice(s.Inputs, func(i, j int) bool { return s.Inputs[i].Path < s.Inputs[j].Path })
	for _, c := range r.o.Cases {
		if c.Expect.Exit != nil {
			s.Totals.ByExpectedExit[fmt.Sprint(*c.Expect.Exit)]++
		} else {
			s.Totals.ExpectedBlocked++
		}
	}
	for _, res := range results {
		s.Totals.Cases++
		switch res.Result {
		case "matched":
			s.Totals.Matched++
		case "mismatched":
			s.Totals.Mismatched++
		default:
			s.Totals.Blocked++
		}
	}
	if s.Totals.Matched != s.Totals.Cases || t.Failed() {
		s.Result = "fail"
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "summary.json"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# GhostID corpus evaluation\n\nResult: **%s**. Cases %d: matched %d, mismatched %d, blocked %d. Invocations %d.\n\n", s.Result, s.Totals.Cases, s.Totals.Matched, s.Totals.Mismatched, s.Totals.Blocked, s.Totals.Invocations)
	fmt.Fprintf(&b, "Go %s %s/%s, %d CPUs. Binary sha256 `%s`, vcs.revision `%s`, vcs.modified `%s`. Oracle sha256 `%s`.\n\n", s.GoVersion, s.GOOS, s.GOARCH, s.NumCPU, ghostInfo.SHA256, deref(ghostInfo.Revision), derefBool(ghostInfo.Modified), s.Oracle.SHA256)
	b.WriteString("| Case | Category | Command | Expected exit | Actual exit | Expected status | Actual status | Result |\n|---|---|---|---|---|---|---|---|\n")
	for _, res := range results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", res.ID, res.Category, res.Command, exitText(res.Expected.Exit, res.Expected.BlockedBy), exitText(res.Actual.Exit, res.Actual.BlockedBy), res.Expected.Status, res.Actual.Status, res.Result)
	}
	b.WriteString("\nNot run:\n\n")
	for _, n := range s.NotRun {
		fmt.Fprintf(&b, "- %s: %s\n", n.ID, n.Reason)
	}
	b.WriteString("\nNotes:\n\n")
	for _, n := range s.Notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}
	if err := os.WriteFile(filepath.Join(out, "results.md"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exitText(exit *int, blocked string) string {
	if exit == nil {
		if blocked != "" {
			return "blocked"
		}
		return "-"
	}
	return fmt.Sprint(*exit)
}

func deref(s *string) string {
	if s == nil {
		return "null"
	}
	return *s
}

func derefBool(b *bool) string {
	if b == nil {
		return "null"
	}
	return fmt.Sprint(*b)
}
