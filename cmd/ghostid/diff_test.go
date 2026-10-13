package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/diff"
	"github.com/changkevin51/ghostid/internal/policy"
)

type diffSourcesOutput struct {
	BeforePolicy string `json:"before_policy"`
	AfterPolicy  string `json:"after_policy"`
	Contract     string `json:"contract"`
	Identities   string `json:"identities"`
}
type diffCountsOutput struct {
	Compared             int `json:"compared"`
	AccessAdded          int `json:"access_added"`
	AccessRemoved        int `json:"access_removed"`
	UnchangedAdmitted    int `json:"unchanged_admitted"`
	UnchangedNotAdmitted int `json:"unchanged_not_admitted"`
	Indeterminate        int `json:"indeterminate"`
	NewViolations        int `json:"new_violations"`
	ResolvedViolations   int `json:"resolved_violations"`
	PersistentViolations int `json:"persistent_violations"`
	NoViolation          int `json:"no_violation"`
}
type diffChangeOutput struct {
	Pointer         string         `json:"pointer"`
	Identity        identityOutput `json:"identity"`
	Approved        bool           `json:"approved"`
	AccessChange    string         `json:"access_change"`
	ViolationChange string         `json:"violation_change"`
}
type diffOutput struct {
	Version int                `json:"version"`
	Status  string             `json:"status"`
	Scope   string             `json:"scope"`
	RoleArn string             `json:"roleArn"`
	Sources diffSourcesOutput  `json:"sources"`
	Counts  diffCountsOutput   `json:"counts"`
	Before  checkOutputReport  `json:"before"`
	After   checkOutputReport  `json:"after"`
	Changes []diffChangeOutput `json:"changes"`
}

func requireJSONKeys(t *testing.T, data json.RawMessage, keys []string) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		t.Fatal("expected output object")
	}
	var actual []string
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		actual = append(actual, key.(string))
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(actual, keys) {
		t.Fatalf("output keys/order = %v, want %v", actual, keys)
	}
}

func parseDiffOutput(t *testing.T, stdout string) diffOutput {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()
	var r diffOutput
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("undocumented diff output: %v\n%s", err, stdout)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatal("data after comparison document")
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &wire); err != nil {
		t.Fatal(err)
	}
	requireJSONKeys(t, []byte(stdout), []string{"version", "status", "scope", "roleArn", "sources", "counts", "before", "after", "changes"})
	requireJSONKeys(t, wire["sources"], []string{"before_policy", "after_policy", "contract", "identities"})
	requireJSONKeys(t, wire["counts"], []string{"compared", "access_added", "access_removed", "unchanged_admitted", "unchanged_not_admitted", "indeterminate", "new_violations", "resolved_violations", "persistent_violations", "no_violation"})
	parseCheckOutput(t, string(wire["before"]))
	parseCheckOutput(t, string(wire["after"]))
	if r.Version != 1 || r.Scope != "supplied_candidates" || r.RoleArn != targetRole || len(r.Changes) == 0 || len(r.Changes) != r.Counts.Compared || len(r.Before.Candidates) != len(r.Changes) || len(r.After.Candidates) != len(r.Changes) {
		t.Fatal("invalid comparison metadata or row counts")
	}
	var changes []json.RawMessage
	json.Unmarshal(wire["changes"], &changes)
	for _, change := range changes {
		requireJSONKeys(t, change, []string{"pointer", "identity", "approved", "access_change", "violation_change"})
		var row map[string]json.RawMessage
		json.Unmarshal(change, &row)
		requireJSONKeys(t, row["identity"], []string{"providerArn", "aud", "sub"})
	}
	c := r.Counts
	if c.AccessAdded+c.AccessRemoved+c.UnchangedAdmitted+c.UnchangedNotAdmitted+c.Indeterminate != c.Compared ||
		c.NewViolations+c.ResolvedViolations+c.PersistentViolations+c.NoViolation+c.Indeterminate != c.Compared {
		t.Fatal("comparison counts do not partition rows")
	}
	return r
}

func diffArgs(before, after, contract, candidates string) []string {
	return []string{"diff", "--before-policy", fixture("policies", before+".json"), "--after-policy", fixture("policies", after+".json"),
		"--contract", fixture("contracts", contract+".json"), "--identities", candidates, "--role", targetRole}
}

func TestDiffEvaluations(t *testing.T) {
	path, _, _ := generatedFile(t, "six-contexts.json")
	for _, tc := range []struct {
		before, after, contract, status string
		exit                            int
		counts                          diffCountsOutput
		access, violation               string
	}{
		{"prod-main", "org-wildcard-stringlike", "prod-main", "new_violations_found", 1, diffCountsOutput{Compared: 6, AccessAdded: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, NewViolations: 1, NoViolation: 5}, "access_added", "new_violation"},
		{"org-wildcard-stringlike", "org-main-except-experimental", "prod-main", "no_new_violations_found", 0, diffCountsOutput{Compared: 6, AccessRemoved: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, ResolvedViolations: 1, NoViolation: 5}, "access_removed", "resolved_violation"},
		{"org-wildcard-stringlike", "org-wildcard-stringlike", "prod-main", "no_new_violations_found", 0, diffCountsOutput{Compared: 6, UnchangedAdmitted: 2, UnchangedNotAdmitted: 4, PersistentViolations: 1, NoViolation: 5}, "unchanged_admitted", "persistent_violation"},
		{"prod-main", "prod-main", "prod-main", "no_new_violations_found", 0, diffCountsOutput{Compared: 6, UnchangedAdmitted: 1, UnchangedNotAdmitted: 5, NoViolation: 6}, "unchanged_not_admitted", "no_violation"},
		{"prod-main", "org-wildcard-stringlike", "prod-and-experimental", "no_new_violations_found", 0, diffCountsOutput{Compared: 6, AccessAdded: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, NoViolation: 6}, "access_added", "no_violation"},
		{"org-wildcard-stringlike", "prod-main", "prod-and-experimental", "no_new_violations_found", 0, diffCountsOutput{Compared: 6, AccessRemoved: 1, UnchangedAdmitted: 1, UnchangedNotAdmitted: 4, NoViolation: 6}, "access_removed", "no_violation"},
	} {
		t.Run(tc.before+"/"+tc.after+"/"+tc.contract, func(t *testing.T) {
			args := diffArgs(tc.before, tc.after, tc.contract, path)
			stdout, stderr, exit := ghostid(t, args...)
			if exit != tc.exit || stderr != "" {
				t.Fatalf("diff exit %d want %d stderr %q", exit, tc.exit, stderr)
			}
			r := parseDiffOutput(t, stdout)
			if r.Status != tc.status || r.Counts != tc.counts {
				t.Fatalf("comparison = %s %+v, want %s %+v", r.Status, r.Counts, tc.status, tc.counts)
			}
			if r.Sources != (diffSourcesOutput{BeforePolicy: args[2], AfterPolicy: args[4], Contract: args[6], Identities: path}) {
				t.Fatal("source labels changed")
			}
			ids := []identityOutput{
				{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/production-deploy:ref:refs/heads/main"},
				{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/production-deploy:ref:refs/heads/feature/demo"},
				{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/production-deploy:ref:refs/tags/v1"},
				{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/production-deploy:environment:production"},
				{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/production-deploy:pull_request"},
				{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/experimental:ref:refs/heads/main"},
			}
			pointers := []string{"/0", "/1", "/2", "/3", "/4", "/5"}
			for i, change := range r.Changes {
				approved := i == 0 || (i == 5 && tc.contract == "prod-and-experimental")
				access, violation := "unchanged_not_admitted", "no_violation"
				if i == 0 {
					access = "unchanged_admitted"
				}
				if i == 5 {
					access, violation = tc.access, tc.violation
				}
				if change != (diffChangeOutput{pointers[i], ids[i], approved, access, violation}) {
					t.Fatalf("transition %d = %+v", i, change)
				}
			}
			explicit, explicitErr, explicitExit := ghostid(t, append(slices.Clone(args), "--format", "json")...)
			if explicit != stdout || explicitErr != stderr || explicitExit != exit {
				t.Fatal("default and explicit JSON differ")
			}
			text, textErr, textExit := ghostid(t, append(slices.Clone(args), "--format", "text")...)
			if textExit != tc.exit || textErr != "" {
				t.Fatalf("text exit %d want %d stderr %q", textExit, tc.exit, textErr)
			}
			requireTextReport(t, text, "GhostID diff\nstatus: "+tc.status,
				`candidate "/5": approved=`+strconv.FormatBool(tc.contract == "prod-and-experimental")+" access_change="+tc.access+" violation_change="+tc.violation,
				"overall diff status: "+tc.status)
			if tc.after == "org-main-except-experimental" {
				if !slices.Equal(r.After.Candidates[5].Evaluation.DeniedBy, []string{"/Statement/1"}) {
					t.Fatal("responsible correction Deny lost")
				}
				requireTextReport(t, text, `denied_by: policy "/Statement/1"`, `overridden_allows: policy "/Statement/0"`)
			}
		})
	}
}

func TestDiffPersistentViolations(t *testing.T) {
	args := diffArgs("org-wildcard-stringlike", "org-wildcard-stringlike", "prod-main", fixture("candidates", "prod-and-experimental.json"))
	for _, format := range []string{"json", "text"} {
		stdout, stderr, exit := ghostid(t, append(slices.Clone(args), "--format", format)...)
		if exit != 0 || stderr != "" {
			t.Fatalf("persistent comparison exit %d want 0 stderr %q", exit, stderr)
		}
		if format == "json" {
			r := parseDiffOutput(t, stdout)
			if r.Counts != (diffCountsOutput{Compared: 2, UnchangedAdmitted: 2, PersistentViolations: 1, NoViolation: 1}) || r.After.Counts.Violations != 1 || r.After.Status != "violations_found" || r.Changes[1].ViolationChange != "persistent_violation" {
				t.Fatal("persistent violation was treated as new or suppressed")
			}
		} else {
			requireTextReport(t, stdout, "summary: No new violations found among supplied candidates.", "remaining violations: after=1 persistent=1", "after check: status=violations_found definite_violations=1")
			if strings.Count(stdout, "finding: Concrete static counterexample") != 2 {
				t.Fatal("persistent before/after evidence lost")
			}
		}
	}
}

func TestDiffMixed(t *testing.T) {
	path, _, _ := generatedFile(t, "unicode-boundary.json")
	args := diffArgs("prod-main", "org-wildcard-stringlike", "prod-main", path)
	stdout, stderr, exit := ghostid(t, args...)
	if exit != 2 || stderr != "" {
		t.Fatalf("mixed comparison exit %d want 2 stderr %q", exit, stderr)
	}
	r := parseDiffOutput(t, stdout)
	if r.Counts != (diffCountsOutput{Compared: 3, AccessAdded: 1, UnchangedAdmitted: 1, Indeterminate: 1, NewViolations: 1, NoViolation: 1}) ||
		r.Status != "indeterminate" || r.Changes[1].AccessChange != "indeterminate" || r.Changes[1].ViolationChange != "indeterminate" ||
		r.Changes[2].Pointer != "/2" || r.Changes[2].ViolationChange != "new_violation" || r.After.Candidates[2].Violation == nil {
		t.Fatal("mixed transition or known new violation lost")
	}
	if r.Before.Counts != (countsOutput{Checked: 3, ApprovedAccess: 1, NotAdmitted: 2}) || r.After.Counts != (countsOutput{Checked: 3, ApprovedAccess: 1, Violations: 1, Indeterminate: 1}) {
		t.Fatal("mixed nested counts changed")
	}
	explicit, _, explicitExit := ghostid(t, append(slices.Clone(args), "--format", "json")...)
	if explicit != stdout || explicitExit != 2 {
		t.Fatal("mixed default JSON differs")
	}
	text, textErr, textExit := ghostid(t, append(slices.Clone(args), "--format", "text")...)
	if textExit != 2 || textErr != "" {
		t.Fatalf("mixed text exit %d want 2 stderr %q", textExit, textErr)
	}
	requireTextReport(t, text, `candidate "/1": approved=false access_change=indeterminate violation_change=indeterminate`,
		`candidate "/2": approved=false access_change=access_added violation_change=new_violation`,
		`sub: "repo:ghostid-lab/experimental:ref:refs/heads/main"`,
		"new_violations=1", "indeterminate=1", "after: status=indeterminate decision=indeterminate\n",
		"unsupported: policy", "finding: Concrete static counterexample", "overall diff status: indeterminate")
}

func TestDiffDuplicateOccurrences(t *testing.T) {
	args := diffArgs("prod-main", "org-wildcard-stringlike", "prod-main", fixture("candidates", "duplicates.json"))
	stdout, stderr, exit := ghostid(t, args...)
	if exit != 1 || stderr != "" {
		t.Fatalf("duplicate comparison exit %d want 1 stderr %q", exit, stderr)
	}
	r := parseDiffOutput(t, stdout)
	if r.Counts != (diffCountsOutput{Compared: 3, AccessAdded: 2, UnchangedAdmitted: 1, NewViolations: 2, NoViolation: 1}) ||
		len(r.Changes) != 3 || r.Changes[1].Pointer != "/1" || r.Changes[2].Pointer != "/2" || r.Changes[1].Identity != r.Changes[2].Identity ||
		r.Changes[1].ViolationChange != "new_violation" || r.Changes[2].ViolationChange != "new_violation" {
		t.Fatal("duplicate occurrences or their counts lost")
	}
	text, _, textExit := ghostid(t, append(args, "--format", "text")...)
	if textExit != 1 {
		t.Fatal("duplicate text verdict changed")
	}
	requireTextReport(t, text, "compared=3", "new_violations=2", `candidate "/2": approved=false access_change=access_added violation_change=new_violation`)
}

func TestDiffUnknownSides(t *testing.T) {
	for _, pair := range [][2]string{{"stringnotlike", "stringnotlike"}, {"stringnotlike", "org-wildcard-stringlike"}, {"org-wildcard-stringlike", "stringnotlike"}} {
		args := diffArgs(pair[0], pair[1], "prod-main", fixture("candidates", "prod-and-experimental.json"))
		stdout, stderr, exit := ghostid(t, args...)
		if exit != 2 || stderr != "" {
			t.Fatalf("unknown comparison exit %d want 2 stderr %q", exit, stderr)
		}
		r := parseDiffOutput(t, stdout)
		if r.Status != "indeterminate" || r.Counts != (diffCountsOutput{Compared: 2, Indeterminate: 2}) {
			t.Fatal("unknown side produced a definitive transition")
		}
		for _, change := range r.Changes {
			if change.AccessChange != "indeterminate" || change.ViolationChange != "indeterminate" {
				t.Fatal("invented new/persistent/resolved label")
			}
		}
		if pair[0] == "org-wildcard-stringlike" && r.Before.Candidates[1].Violation == nil {
			t.Fatal("known before violation lost")
		}
		if pair[1] == "org-wildcard-stringlike" && r.After.Candidates[1].Violation == nil {
			t.Fatal("known after violation lost")
		}
		explicit, _, explicitExit := ghostid(t, append(slices.Clone(args), "--format", "json")...)
		if explicit != stdout || explicitExit != 2 {
			t.Fatal("unknown explicit/default JSON differ")
		}
		text, textErr, textExit := ghostid(t, append(slices.Clone(args), "--format", "text")...)
		if textExit != 2 || textErr != "" {
			t.Fatal("unknown text verdict differs")
		}
		requireTextReport(t, text, "new_violations=0", "persistent_violations=0", "resolved_violations=0", "indeterminate=2", "unsupported: policy")
		if pair[0] == "org-wildcard-stringlike" || pair[1] == "org-wildcard-stringlike" {
			requireTextReport(t, text, "finding: Concrete static counterexample")
		}
	}
}

func TestDiffEvidenceAndNumericOrder(t *testing.T) {
	path, _, _ := generatedFile(t, "six-contexts.json")
	args := diffArgs("prod-main", "org-wildcard-stringlike", "prod-main", path)
	stdout, _, _ := ghostid(t, args...)
	r := parseDiffOutput(t, stdout)
	for _, side := range []struct {
		policy string
		r      checkOutputReport
	}{{"prod-main", r.Before}, {"org-wildcard-stringlike", r.After}} {
		original, stderr, exit := ghostid(t, "check", "--policy", fixture("policies", side.policy+".json"), "--contract", args[6], "--identities", path, "--role", targetRole)
		if stderr != "" || exit > 1 || !reflect.DeepEqual(side.r, parseCheckOutput(t, original)) {
			t.Fatal("complete nested checker evidence changed")
		}
	}
	ids := []identityOutput{
		{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/production-deploy:ref:refs/heads/main"},
		{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/production-deploy:ref:refs/heads/main"},
		{generatedProvider, "sts.amazonaws.com", "repo:ghostid-lab/experimental:ref:refs/heads/main"},
	}
	for len(ids) < 10 {
		ids = append(ids, ids[0])
	}
	ids = append(ids, ids[2], ids[0])
	raw, _ := json.Marshal(ids)
	candidatePath := filepath.Join(t.TempDir(), "twelve.json")
	if err := os.WriteFile(candidatePath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args[8] = candidatePath
	stdout, stderr, exit := ghostid(t, args...)
	if exit != 1 || stderr != "" {
		t.Fatal("numeric comparison failed")
	}
	twelve := parseDiffOutput(t, stdout)
	pointers := []string{"/0", "/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8", "/9", "/10", "/11"}
	if twelve.Counts != (diffCountsOutput{Compared: 12, AccessAdded: 2, UnchangedAdmitted: 10, NewViolations: 2, NoViolation: 10}) {
		t.Fatal("numeric counts changed")
	}
	for i, at := range pointers {
		if twelve.Changes[i].Pointer != at || twelve.Changes[i].Identity != ids[i] {
			t.Fatal("numeric source order changed")
		}
		want := "no_violation"
		if i == 2 || i == 10 {
			want = "new_violation"
		}
		if twelve.Changes[i].ViolationChange != want {
			t.Fatal("numeric transition changed")
		}
	}
}

func TestDiffInputErrorsAndUsage(t *testing.T) {
	base := diffArgs("prod-main", "org-wildcard-stringlike", "prod-main", fixture("candidates", "prod-and-experimental.json"))
	for _, tc := range []struct {
		index            int
		path, diagnostic string
	}{
		{2, fixture("policies", "matching-plus-invalid-statement.json"), "before policy"},
		{4, fixture("policies", "matching-plus-invalid-statement.json"), "after policy"},
		{4, fixture("policies", "matching-plus-invalid-value.json"), "after policy"},
		{6, fixture("contracts", "invalid-later-entry.json"), "/approvedIdentities/1"},
		{8, fixture("candidates", "invalid-later-entry.json"), "/1"},
		{10, "arn:aws:iam::123456789012:role/other", "--role"},
		{10, "bad", "--role"},
	} {
		for _, format := range []string{"json", "text"} {
			args := slices.Clone(base)
			args[2] = fixture("policies", "stringnotlike.json")
			args[tc.index] = tc.path
			stdout, stderr, exit := ghostid(t, append(args, "--format", format)...)
			if exit != 3 || stdout != "" || !strings.Contains(stderr, tc.diagnostic) {
				t.Fatalf("invalid later input hidden: exit %d stdout %q stderr %q", exit, stdout, stderr)
			}
		}
	}
	for _, index := range []int{2, 4, 6, 8, 10} {
		for _, kind := range []string{"empty", "missing", "unreadable"} {
			if kind == "unreadable" && index == 10 {
				continue
			}
			args := slices.Clone(base)
			switch kind {
			case "empty":
				args[index] = ""
			case "missing":
				args = append(args[:index-1], args[index+1:]...)
			case "unreadable":
				args[index] = filepath.Join(t.TempDir(), "absent.json")
			}
			for _, format := range []string{"json", "text"} {
				stdout, stderr, exit := ghostid(t, append(slices.Clone(args), "--format", format)...)
				if exit != 3 || stdout != "" || stderr == "" {
					t.Fatal("missing, empty or unreadable input produced analysis")
				}
			}
		}
	}
	for _, extra := range [][]string{{"--format="}, {"--format", "JSON"}, {"--format", "Text"}, {"--format", "markdown"}, {"--format"}, {"--policy", "x"}, {"--plan", "x"}, {"--inventory", "x"}, {"extra"}} {
		stdout, stderr, exit := ghostid(t, append(slices.Clone(base), extra...)...)
		if exit != 3 || stdout != "" || stderr == "" {
			t.Fatal("invalid diff argument accepted")
		}
	}
	args := slices.Clone(base)
	args[2] = "absent.json"
	stdout, stderr, exit := ghostid(t, append(args, "--format", "bad")...)
	if exit != 3 || stdout != "" || !strings.Contains(stderr, "unknown diff format") {
		t.Fatal("format validation did not precede input loading")
	}
	emptyPath := filepath.Join(t.TempDir(), "empty.json")
	os.WriteFile(emptyPath, []byte("[]"), 0600)
	for _, format := range []string{"json", "text"} {
		args := slices.Clone(base)
		args[8] = emptyPath
		stdout, stderr, exit := ghostid(t, append(args, "--format", format)...)
		if exit != 3 || stdout != "" || stderr == "" {
			t.Fatal("empty candidate input accepted")
		}
	}
	stdout, stderr, exit = ghostid(t, "diff", "-h")
	if exit != 0 || stdout != "" || !strings.Contains(stderr, "usage: ghostid diff") || !strings.Contains(stderr, "json (default)") || !strings.Contains(stderr, "Persistent violations") {
		t.Fatal("diff help conventions changed")
	}
	for _, old := range [][]string{{"eval", "--before-policy", "x"}, {"check", "--before-policy", "x"}, {"generate", "--after-policy", "x"}, {"check-plan", "--before-policy", "x"}} {
		stdout, stderr, exit := ghostid(t, old...)
		if exit != 3 || stdout != "" || stderr == "" {
			t.Fatal("new flags expanded an existing command")
		}
	}
}

func TestDiffStrictInputsAndBOM(t *testing.T) {
	base := diffArgs("prod-main", "org-wildcard-stringlike", "prod-main", fixture("candidates", "prod-and-experimental.json"))
	for _, bad := range []struct {
		data       []byte
		diagnostic string
	}{
		{[]byte(`{"x":1,"\u0078":2}`), "duplicate key"},
		{[]byte("{} {}"), "unexpected data"},
		{[]byte(`"\ud800"`), "U+FFFD"},
		{[]byte("\"\ufffd\""), "U+FFFD"},
		{[]byte{'"', 0xff, '"'}, "U+FFFD"},
		{[]byte(strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65)), "nesting"},
	} {
		path := filepath.Join(t.TempDir(), "strict.json")
		if err := os.WriteFile(path, bad.data, 0600); err != nil {
			t.Fatal(err)
		}
		for _, index := range []int{2, 4, 6, 8} {
			for _, format := range []string{"json", "text"} {
				args := slices.Clone(base)
				args[index] = path
				stdout, stderr, exit := ghostid(t, append(args, "--format", format)...)
				if exit != 3 || stdout != "" || !strings.Contains(stderr, bad.diagnostic) {
					t.Fatalf("strict input accepted: exit %d stderr %q", exit, stderr)
				}
			}
		}
	}
	args := slices.Clone(base)
	for _, index := range []int{2, 4, 6, 8} {
		data, err := os.ReadFile(base[index])
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "bom.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		args[index] = path
	}
	first, stderr, exit := ghostid(t, args...)
	if exit != 1 || stderr != "" {
		t.Fatal("baseline strict comparison failed")
	}
	for _, index := range []int{2, 4, 6, 8} {
		data, _ := os.ReadFile(args[index])
		var object any
		if err := json.Unmarshal(data, &object); err != nil {
			t.Fatal(err)
		}
		reordered, _ := json.Marshal(object)
		if err := os.WriteFile(args[index], append([]byte{0xef, 0xbb, 0xbf}, reordered...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	second, stderr, exit := ghostid(t, args...)
	if exit != 1 || stderr != "" || first != second {
		t.Fatal("BOM or object-key ordering changed comparison bytes")
	}
}

func TestDiffOutputFailures(t *testing.T) {
	args := diffArgs("prod-main", "org-wildcard-stringlike", "prod-main", fixture("candidates", "prod-and-experimental.json"))
	for _, format := range []string{"json", "text"} {
		for _, writer := range []io.Writer{failedWriter{}, shortTextWriter{}} {
			var stderr bytes.Buffer
			if exit := run(append(slices.Clone(args), "--format", format), writer, &stderr); exit != 3 || !strings.Contains(stderr.String(), "write result") {
				t.Fatalf("output failure exit %d stderr %q", exit, stderr.String())
			}
		}
	}
	b, _ := load(args[2], policy.ParsePolicy)
	a, _ := load(args[4], policy.ParsePolicy)
	c, _ := load(args[6], check.ParseContract)
	candidates, _ := load(args[8], check.ParseCandidates)
	r, err := diff.Evaluate(b, a, c, candidates, diff.Sources{BeforePolicy: args[2], AfterPolicy: args[4], Contract: args[6], Identities: args[8]})
	if err != nil {
		t.Fatal(err)
	}
	r.Counts.Compared = 0
	for _, format := range []string{"json", "text"} {
		var stdout, stderr bytes.Buffer
		if writeDiff(b, a, r, format, &stdout, &stderr) || stdout.Len() != 0 || !strings.Contains(stderr.String(), "ghostid: report:") {
			t.Fatal("inconsistent result emitted partial output")
		}
	}
	r, err = diff.Evaluate(b, a, c, candidates, diff.Sources{BeforePolicy: args[2], AfterPolicy: args[4], Contract: args[6], Identities: args[8]})
	if err != nil {
		t.Fatal(err)
	}
	r.After.Candidates[1].Evaluation.Checks[2].Pointer = "/missing"
	var stdout, diagnostic bytes.Buffer
	if writeDiff(b, a, r, "text", &stdout, &diagnostic) || stdout.Len() != 0 || !strings.Contains(diagnostic.String(), "after evidence") {
		t.Fatal("unresolved text evidence emitted partial output")
	}
}
