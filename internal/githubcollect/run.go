package githubcollect

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type deps struct {
	do      func(*http.Request) (*http.Response, error)
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	getenv  func(string) string
	limits  Limits
	publish func(workspace, Manifest, map[string][]byte) error
}

type engine struct {
	d                                                                    deps
	m                                                                    Manifest
	token                                                                string
	files                                                                map[string][]byte
	lastStart                                                            time.Time
	stopped                                                              bool
	responseBytes, contexts, workflowFiles, workflowBytes, artifactBytes int
}

func Run(ctx context.Context, o Options) (int, error) {
	client := newClient()
	defer client.CloseIdleConnections()
	return runWith(ctx, o, deps{client.Do, time.Now, wait, os.Getenv, defaultLimits(), func(w workspace, m Manifest, f map[string][]byte) error { return w.publish(m, f) }})
}

func collectorInfo() Collector {
	c := Collector{Name: "ghostid-github", Version: "(devel)", GoVersion: runtime.Version()}
	if b, ok := debug.ReadBuildInfo(); ok {
		if b.Main.Version != "" {
			c.Version = b.Main.Version
		}
		for _, setting := range b.Settings {
			if setting.Key == "vcs.revision" && shaPattern.MatchString(setting.Value) {
				c.Revision = &setting.Value
			}
			if setting.Key == "vcs.modified" && (setting.Value == "true" || setting.Value == "false") {
				c.Modified = ptr(setting.Value == "true")
			}
		}
	}
	return c
}

func runWith(ctx context.Context, o Options, d deps) (int, error) {
	if o.TokenEnv == "" {
		o.TokenEnv = "GH_TOKEN"
	}
	if o.Request == "" || o.Out == "" || !envPattern.MatchString(o.TokenEnv) {
		return 3, fail("invalid_arguments", 3)
	}
	requestInfo, err := os.Stat(o.Request)
	if err != nil || !requestInfo.Mode().IsRegular() || requestInfo.Size() > int64(d.limits.RequestBytes) {
		return 3, fail("request_read", 3)
	}
	f, err := os.Open(o.Request)
	if err != nil {
		return 3, fail("request_read", 3)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(d.limits.RequestBytes) {
		f.Close()
		return 3, fail("request_read", 3)
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(d.limits.RequestBytes)+1))
	closeErr := f.Close()
	if err != nil || closeErr != nil || len(b) > d.limits.RequestBytes {
		return 3, fail("request_read", 3)
	}
	r, err := ParseRequest(b)
	if err != nil {
		return 3, err
	}
	out, err := outputPath(o.Out)
	if err != nil {
		return 3, err
	}
	token := d.getenv(o.TokenEnv)
	if token == "" || len(token) > 4096 || strings.ContainsFunc(token, func(c rune) bool { return unicode.IsSpace(c) || unicode.IsControl(c) }) {
		return 3, fail("authentication_required", 3)
	}
	if containsCredential(b, token) {
		return 3, fail("credential_reflection", 3)
	}
	w, err := prepare(out)
	if err != nil {
		return 3, err
	}
	defer w.close()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(d.limits.OverallSeconds)*time.Second)
	defer cancel()
	w.ctx = ctx
	e := engine{d: d, token: token, files: map[string][]byte{}}
	e.m = Manifest{Version: 1, Status: "complete", Scope: "selected_repositories_default_branch_workflows", Request: RequestInfo{digest(b), r}, Authentication: "environment_bearer", API: API{apiOrigin, apiVersion}, Collector: collectorInfo(), StartedAt: d.now().UTC(), Limits: d.limits, Repositories: []Repository{}, Inventory: Inventory{Readiness: "unavailable", IncludedRepositories: []string{}, ExcludedRepositories: []string{}, Provenance: []Provenance{}}, Operations: []Operation{}, Issues: []Issue{}, Qualifications: []Qualification{}}
	for _, code := range []string{"declared_provider_audiences", "default_branch_sources_only", "non_atomic_observations"} {
		e.m.Qualifications = append(e.m.Qualifications, Qualification{code, nil})
	}
	for i, s := range r.Repositories {
		key := digest([]byte(strings.ToLower(s.Repository)))
		e.m.Repositories = append(e.m.Repositories, Repository{Key: key, SelectionPointer: "/repositories/" + strconv.Itoa(i), Requested: s, Status: "not_attempted", SubjectMode: Mode{Requested: s.SubjectFormat, Source: "unresolved"}, Coverage: []Coverage{}, Snapshot: Snapshot{Status: "not_attempted", Workflows: []Workflow{}, Uncaptured: []WorkflowFailure{}}, Branches: []Ref{}, Tags: []Ref{}, Environments: []Environment{}, Catalog: []CatalogEntry{}, ExcludedContexts: []string{}})
	}
	sort.Slice(e.m.Repositories, func(i, j int) bool {
		return strings.ToLower(e.m.Repositories[i].Requested.Repository) < strings.ToLower(e.m.Repositories[j].Requested.Repository)
	})
	for i := range e.m.Repositories {
		if e.stopped || ctx.Err() != nil {
			break
		}
		e.readRepository(ctx, i)
	}
	if ctx.Err() != nil {
		e.add(-1, "closing", "collection", nil, fault{"collection_interrupted", 3, true})
	}
	for i := range e.m.Repositories {
		r := &e.m.Repositories[i]
		if r.Status == "not_attempted" {
			e.add(i, "metadata", "repository_before", nil, fail("not_attempted", 2))
		}
		if r.Status != "not_attempted" {
			projection := *r
			projection.Metadata, projection.InventoryPointer = nil, nil
			data, err := jsonBytes(projection)
			if err != nil {
				return 3, err
			}
			name := "repositories/" + r.Key + "/metadata.json"
			if e.store(i, name, data) {
				r.Metadata = &Artifact{name, digest(data)}
			}
		}
	}
	e.exportInventory()
	if ctx.Err() != nil && e.m.ExitCode != 3 {
		e.add(-1, "publication", "collection", nil, fault{"collection_interrupted", 3, true})
		e.downgradeInventory()
	}
	e.finish()
	manifest, err := jsonBytes(e.m)
	if err != nil {
		return 3, err
	}
	if containsCredential(manifest, token) {
		return 3, fail("credential_reflection", 3)
	}
	if err := d.publish(w, e.m, e.files); err != nil {
		return 3, err
	}
	if e.m.ExitCode != 0 {
		return e.m.ExitCode, fail("collection_"+e.m.Status, e.m.ExitCode)
	}
	return 0, nil
}

func faultOf(err error) fault {
	var f fault
	if errors.As(err, &f) {
		return f
	}
	return fail("collection_failed", 3)
}

func (e *engine) add(i int, stage, endpoint string, page *int, err error) {
	f := faultOf(err)
	issue := Issue{Stage: stage, Endpoint: endpoint, Page: page, Code: f.code, Severity: "incomplete"}
	if f.exit == 3 {
		issue.Severity = "error"
	}
	if i >= 0 {
		r := &e.m.Repositories[i]
		issue.Repository, issue.SelectionPointer = &r.Key, &r.SelectionPointer
		if f.code == "repository_binding" {
			issue.Severity = "binding"
			r.BindingVerified, r.Stable = false, false
			r.ExclusionCode = ptr(f.code)
		}
		if r.Status != "not_attempted" {
			if f.exit == 3 {
				r.Status = "error"
			} else if r.Status != "error" {
				r.Status = "partial"
			}
		}
		if n := len(e.m.Operations); n > 0 {
			op := e.m.Operations[n-1]
			if op.Repository == r.Key && op.Endpoint == endpoint {
				issue.Attempt, issue.HTTPStatus, issue.RequestID = ptr(op.Attempt), op.HTTPStatus, op.RequestID
			}
		}
	}
	e.m.Issues = append(e.m.Issues, issue)
	e.m.ExitCode = max(e.m.ExitCode, f.exit)
	e.stopped = e.stopped || f.stop
}

func (e *engine) store(i int, name string, b []byte) bool {
	if containsCredential(b, e.token) {
		e.add(i, "publication", "artifact", nil, fail("credential_reflection", 3))
		return false
	}
	if len(b) > e.d.limits.ArtifactBytes-e.artifactBytes {
		e.add(i, "publication", "artifact", nil, fail("artifact_limit", 3))
		return false
	}
	if _, ok := e.files[name]; ok {
		e.add(i, "publication", "artifact", nil, fail("artifact_duplicate", 3))
		return false
	}
	e.files[name] = b
	e.artifactBytes += len(b)
	return true
}

func (e *engine) finish() {
	e.m.Status = map[int]string{0: "complete", 2: "partial", 3: "error"}[e.m.ExitCode]
	e.m.FinishedAt = e.d.now().UTC()
	e.m.Counts = count(e.m)
	e.m.Counts.ResponseBytes, e.m.Counts.WorkflowBytes = e.responseBytes, e.workflowBytes
	sort.SliceStable(e.m.Issues, func(i, j int) bool {
		a, b := e.m.Issues[i], e.m.Issues[j]
		if stageRank(a.Stage) != stageRank(b.Stage) {
			return stageRank(a.Stage) < stageRank(b.Stage)
		}
		if value(a.Repository) != value(b.Repository) {
			return value(a.Repository) < value(b.Repository)
		}
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		if number(a.Page) != number(b.Page) {
			return number(a.Page) < number(b.Page)
		}
		if number(a.Attempt) != number(b.Attempt) {
			return number(a.Attempt) < number(b.Attempt)
		}
		return a.Code < b.Code
	})
}

func stageRank(s string) int {
	for i, v := range []string{"metadata", "contexts", "oidc", "workflows", "closing", "inventory", "publication"} {
		if s == v {
			return i
		}
	}
	return -1
}
func value(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
func number(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}
