package evaluation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/diff"
	"github.com/changkevin51/ghostid/internal/generate"
	"github.com/changkevin51/ghostid/internal/policy"
	"github.com/changkevin51/ghostid/internal/report"
)

const benchProvider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
const benchRole = "arn:aws:iam::123456789012:role/bench-deploy"

// workload dimensions: audiences x repositories x contexts per repository,
// plus extra contexts on the last repository for the over-cap case.
type workload struct {
	Name      string `json:"name"`
	Audiences int    `json:"audiences"`
	Repos     int    `json:"repositories"`
	Contexts  int    `json:"contexts_per_repository"`
	Extra     int    `json:"extra_contexts_last_repository"`
}

func (w workload) rows() int { return w.Audiences * (w.Repos*w.Contexts + w.Extra) }

var workloads = []workload{
	{"small", 1, 2, 5, 0},
	{"medium", 1, 20, 50, 0},
	{"large", 2, 50, 100, 0},
}

var overCap = workload{"over-cap", 2, 50, 100, 1}

type benchInventory struct {
	Version      int         `json:"version"`
	ProviderArn  string      `json:"providerArn"`
	Audiences    []string    `json:"audiences"`
	Repositories []benchRepo `json:"repositories"`
}

type benchRepo struct {
	Owner         string         `json:"owner"`
	Name          string         `json:"name"`
	SubjectFormat string         `json:"subjectFormat"`
	OwnerID       string         `json:"ownerId,omitempty"`
	RepositoryID  string         `json:"repositoryId,omitempty"`
	Contexts      []benchContext `json:"contexts"`
}

type benchContext struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
}

// Even repositories use legacy subjects, odd ones immutable. Every repository has
// exactly one main branch and one pull_request context; all tuples are distinct.
func (w workload) inventory() []byte {
	inv := benchInventory{Version: 1, ProviderArn: benchProvider, Audiences: []string{"sts.amazonaws.com", "bench-audience"}[:w.Audiences]}
	for r := 0; r < w.Repos; r++ {
		repo := benchRepo{Owner: "bench-org", Name: fmt.Sprintf("repo-%03d", r), SubjectFormat: "legacy"}
		if r%2 == 1 {
			repo.SubjectFormat, repo.OwnerID, repo.RepositoryID = "immutable", "100", fmt.Sprint(1000+r)
		}
		n := w.Contexts
		if r == w.Repos-1 {
			n += w.Extra
		}
		for c := 0; c < n; c++ {
			switch {
			case c == 0:
				repo.Contexts = append(repo.Contexts, benchContext{"branch", "main"})
			case c == 1:
				repo.Contexts = append(repo.Contexts, benchContext{Kind: "pull_request"})
			case c%3 == 0:
				repo.Contexts = append(repo.Contexts, benchContext{"branch", fmt.Sprintf("feature-%d", c)})
			case c%3 == 1:
				repo.Contexts = append(repo.Contexts, benchContext{"tag", fmt.Sprintf("v-%d", c)})
			default:
				repo.Contexts = append(repo.Contexts, benchContext{"environment", fmt.Sprintf("env-%d", c)})
			}
		}
		inv.Repositories = append(inv.Repositories, repo)
	}
	b, err := json.Marshal(inv)
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

func benchStatement(effect, operator, sub string) string {
	if operator == "StringEquals" {
		return fmt.Sprintf(`{"Effect":%q,"Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":%q}}}`, effect, benchProvider, sub)
	}
	return fmt.Sprintf(`{"Effect":%q,"Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":%q}}}`, effect, benchProvider, sub)
}

// The broad pattern spans legacy and immutable main-branch subjects; only the
// sts.amazonaws.com audience is admitted.
var benchPolicies = map[string]string{
	"narrow":    `{"Version":"2012-10-17","Statement":[` + benchStatement("Allow", "StringEquals", "repo:bench-org/repo-000:ref:refs/heads/main") + `]}`,
	"broad":     `{"Version":"2012-10-17","Statement":[` + benchStatement("Allow", "StringLike", "repo:bench-org*:ref:refs/heads/main") + `]}`,
	"corrected": `{"Version":"2012-10-17","Statement":[` + benchStatement("Allow", "StringLike", "repo:bench-org*:ref:refs/heads/main") + `,` + benchStatement("Deny", "StringEquals", "repo:bench-org@100/repo-001@1001:ref:refs/heads/main") + `]}`,
}

var benchContract = fmt.Sprintf(`{"version":1,"roleArn":%q,"approvedIdentities":[{"providerArn":%q,"aud":"sts.amazonaws.com","sub":"repo:bench-org/repo-000:ref:refs/heads/main"}]}`, benchRole, benchProvider)

// expectedCheck derives counts from the dimensions alone: one admitted main row
// per repository for the admitted audience, exactly one of them approved.
func (w workload) expectedCheck(mode string) map[string]int {
	n, r := w.rows(), w.Repos
	switch mode {
	case "narrow":
		return map[string]int{"checked": n, "approved_access": 1, "violations": 0, "not_admitted": n - 1, "indeterminate": 0}
	case "broad":
		return map[string]int{"checked": n, "approved_access": 1, "violations": r - 1, "not_admitted": n - r, "indeterminate": 0}
	default:
		return map[string]int{"checked": n, "approved_access": 1, "violations": r - 2, "not_admitted": n - r + 1, "indeterminate": 0}
	}
}

func (w workload) expectedDiff() map[string]int {
	n, r := w.rows(), w.Repos
	return map[string]int{"compared": n, "access_added": 0, "access_removed": 1, "unchanged_admitted": r - 1, "unchanged_not_admitted": n - r, "indeterminate": 0, "new_violations": 0, "resolved_violations": 1, "persistent_violations": r - 2, "no_violation": n - r + 1}
}

type prepared struct {
	w          workload
	inventory  []byte
	candidates []byte
	policies   map[string]policy.Policy
	contract   check.Contract
	ids        []check.Candidate
	dir        string
}

var preparedCache = map[string]*prepared{}

func encodeLikeCLI(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func prepare(tb testing.TB, w workload) *prepared {
	tb.Helper()
	if p := preparedCache[w.Name]; p != nil {
		return p
	}
	p := &prepared{w: w, inventory: w.inventory(), policies: map[string]policy.Policy{}}
	inv, err := generate.ParseInventory(p.inventory)
	if err != nil {
		tb.Fatal(err)
	}
	rows, err := generate.Generate(inv)
	if err != nil || len(rows) != w.rows() {
		tb.Fatalf("%s: generated %d rows, want %d: %v", w.Name, len(rows), w.rows(), err)
	}
	p.candidates = encodeLikeCLI(rows)
	if p.ids, err = check.ParseCandidates(p.candidates); err != nil {
		tb.Fatal(err)
	}
	if p.contract, err = check.ParseContract([]byte(benchContract)); err != nil {
		tb.Fatal(err)
	}
	for name, text := range benchPolicies {
		if p.policies[name], err = policy.ParsePolicy([]byte(text)); err != nil {
			tb.Fatal(err)
		}
	}
	p.dir = filepath.Join(filepath.Dir(ghost), "workload-"+w.Name)
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		tb.Fatal(err)
	}
	files := map[string][]byte{"inventory.json": p.inventory, "candidates.json": p.candidates, "contract.json": []byte(benchContract)}
	for name, text := range benchPolicies {
		files["policy-"+name+".json"] = []byte(text)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(p.dir, name), data, 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	preparedCache[w.Name] = p
	return p
}

func countsMap(c check.Counts) map[string]int {
	return map[string]int{"checked": c.Checked, "approved_access": c.ApprovedAccess, "violations": c.Violations, "not_admitted": c.NotAdmitted, "indeterminate": c.Indeterminate}
}

func diffMap(c diff.Counts) map[string]int {
	return map[string]int{"compared": c.Compared, "access_added": c.AccessAdded, "access_removed": c.AccessRemoved, "unchanged_admitted": c.UnchangedAdmitted, "unchanged_not_admitted": c.UnchangedNotAdmitted, "indeterminate": c.Indeterminate, "new_violations": c.NewViolations, "resolved_violations": c.ResolvedViolations, "persistent_violations": c.PersistentViolations, "no_violation": c.NoViolation}
}

type workloadRecord struct {
	workload
	RowsBeforeDedup int               `json:"rows_before_dedup"`
	Hashes          map[string]string `json:"sha256"`
	Check           map[string]any    `json:"expected_check,omitempty"`
}

// TestWorkloads verifies the benchmark workloads against dimension-derived
// expectations, so timed benchmarks measure semantically correct runs.
func TestWorkloads(t *testing.T) {
	var records []workloadRecord
	for _, w := range workloads {
		p := prepare(t, w)
		for _, mode := range []string{"narrow", "broad", "corrected"} {
			r := check.Evaluate(p.policies[mode], p.contract, p.ids)
			if got := countsMap(r.Counts); fmt.Sprint(got) != fmt.Sprint(w.expectedCheck(mode)) {
				t.Fatalf("%s %s: counts %v, want %v", w.Name, mode, got, w.expectedCheck(mode))
			}
		}
		d, err := diff.Evaluate(p.policies["broad"], p.policies["corrected"], p.contract, p.ids, diff.Sources{})
		if err != nil || fmt.Sprint(diffMap(d.Counts)) != fmt.Sprint(w.expectedDiff()) {
			t.Fatalf("%s diff: %v %v, want %v", w.Name, err, diffMap(d.Counts), w.expectedDiff())
		}
		cli, err := run(p.dir, ghost, "generate", "--inventory", "inventory.json")
		if err != nil || cli.exit != 0 || !bytes.Equal(cli.stdout, p.candidates) {
			t.Fatalf("%s: CLI generation differs from in-process encoding (exit %d)", w.Name, cli.exit)
		}
		rec := workloadRecord{workload: w, RowsBeforeDedup: w.rows(), Hashes: map[string]string{"inventory": digest(p.inventory), "candidates": digest(p.candidates), "contract": digest([]byte(benchContract))}}
		for name, text := range benchPolicies {
			rec.Hashes["policy-"+name] = digest([]byte(text))
		}
		records = append(records, rec)
	}
	data := overCap.inventory()
	if _, err := generate.ParseInventory(data); err == nil || !strings.Contains(err.Error(), "/repositories/49/contexts") {
		t.Fatalf("over-cap inventory (%d rows) must be rejected at the last repository: %v", overCap.rows(), err)
	}
	records = append(records, workloadRecord{workload: overCap, RowsBeforeDedup: overCap.rows(), Hashes: map[string]string{"inventory": digest(data)}})
	if out := evidenceDir(t, "workloads"); out != "" {
		b, _ := json.MarshalIndent(map[string]any{"version": 1, "go_version": runtime.Version(), "goos": runtime.GOOS, "goarch": runtime.GOARCH, "workloads": records}, "", "  ")
		if err := os.WriteFile(filepath.Join(out, "workloads.json"), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func BenchmarkGenerate(b *testing.B) {
	for _, w := range workloads {
		data := w.inventory()
		b.Run(w.Name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				inv, err := generate.ParseInventory(data)
				if err != nil {
					b.Fatal(err)
				}
				rows, err := generate.Generate(inv)
				if err != nil || len(rows) != w.rows() {
					b.Fatal(len(rows), err)
				}
			}
		})
	}
}

func BenchmarkGenerateOverCap(b *testing.B) {
	data := overCap.inventory()
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		if _, err := generate.ParseInventory(data); err == nil {
			b.Fatal("over-cap inventory accepted")
		}
	}
}

func BenchmarkCheck(b *testing.B) {
	for _, w := range workloads {
		b.Run(w.Name, func(b *testing.B) {
			p := prepare(b, w)
			want := fmt.Sprint(w.expectedCheck("broad"))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r := check.Evaluate(p.policies["broad"], p.contract, p.ids)
				if r.Counts.Checked != w.rows() {
					b.Fatal(fmt.Sprint(countsMap(r.Counts)), want)
				}
			}
		})
	}
}

func BenchmarkDiff(b *testing.B) {
	for _, w := range workloads {
		b.Run(w.Name, func(b *testing.B) {
			p := prepare(b, w)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				d, err := diff.Evaluate(p.policies["broad"], p.policies["corrected"], p.contract, p.ids, diff.Sources{})
				if err != nil || d.Counts.ResolvedViolations != 1 {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCheckJSON(b *testing.B) {
	for _, w := range workloads {
		b.Run(w.Name, func(b *testing.B) {
			p := prepare(b, w)
			r := check.Evaluate(p.policies["broad"], p.contract, p.ids)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if len(encodeLikeCLI(r)) == 0 {
					b.Fatal("empty encoding")
				}
			}
		})
	}
}

func BenchmarkCheckText(b *testing.B) {
	for _, w := range workloads {
		b.Run(w.Name, func(b *testing.B) {
			p := prepare(b, w)
			r := check.Evaluate(p.policies["broad"], p.contract, p.ids)
			sources := report.Sources{Policy: "policy-broad.json", Contract: "contract.json", Identities: "candidates.json"}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := report.CheckText(p.policies["broad"], r, sources); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkCLI includes process startup, file I/O, parsing, evaluation, rendering
// and the stdout pipe of the compiled binary.
func BenchmarkCLI(b *testing.B) {
	commands := []struct {
		name string
		exit int
		args []string
	}{
		{"generate", 0, []string{"generate", "--inventory", "inventory.json"}},
		{"check-json", 1, []string{"check", "--policy", "policy-broad.json", "--contract", "contract.json", "--identities", "candidates.json", "--role", benchRole}},
		{"check-text", 1, []string{"check", "--policy", "policy-broad.json", "--contract", "contract.json", "--identities", "candidates.json", "--role", benchRole, "--format", "text"}},
		{"diff-json", 0, []string{"diff", "--before-policy", "policy-broad.json", "--after-policy", "policy-corrected.json", "--contract", "contract.json", "--identities", "candidates.json", "--role", benchRole}},
	}
	for _, c := range commands {
		for _, w := range workloads {
			b.Run(c.name+"/"+w.Name, func(b *testing.B) {
				p := prepare(b, w)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					r, err := run(p.dir, ghost, c.args...)
					if err != nil || r.exit != c.exit || len(r.stderr) != 0 {
						b.Fatalf("exit %d err %v", r.exit, err)
					}
				}
			})
		}
	}
}
