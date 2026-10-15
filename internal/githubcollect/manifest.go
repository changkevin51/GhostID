package githubcollect

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/changkevin51/ghostid/internal/generate"
)

var artifactPattern = regexp.MustCompile(`^(inventory(\.partial)?\.json|repositories/[0-9a-f]{64}/(metadata\.json|workflows/[0-9a-f]{64}\.bin))$`)

func count(m Manifest) Counts {
	c := Counts{RepositoriesSelected: len(m.Repositories), RepositoriesIncluded: len(m.Inventory.IncludedRepositories), RepositoriesExcluded: len(m.Inventory.ExcludedRepositories), HTTPAttempts: len(m.Operations)}
	for _, r := range m.Repositories {
		switch r.Status {
		case "complete":
			c.RepositoriesComplete++
		case "partial":
			c.RepositoriesPartial++
		case "error":
			c.RepositoriesError++
		case "not_attempted":
			c.RepositoriesNotAttempted++
		}
		c.ObservedContexts += len(r.Branches) + len(r.Tags) + len(r.Environments)
		if r.Requested.IncludePullRequestProbe {
			c.PRProbes++
		}
		c.WorkflowFiles += len(r.Snapshot.Workflows)
		for _, coverage := range r.Coverage {
			c.PagesAttempted += coverage.PagesAttempted
			c.PagesCompleted += coverage.PagesCompleted
		}
	}
	c.KnownContexts = c.ObservedContexts + c.PRProbes
	for _, p := range m.Inventory.Provenance {
		if p.Kind != "repository" {
			c.ContextsIncluded++
		}
	}
	c.ContextsExcluded = c.KnownContexts - c.ContextsIncluded
	return c
}

func validateManifest(m Manifest, files map[string][]byte) error {
	bad := func() error { return fail("manifest_inconsistent", 3) }
	if m.Version != 1 || m.AnalysisPerformed || m.Scope != "selected_repositories_default_branch_workflows" || m.Authentication != "environment_bearer" || m.API != (API{apiOrigin, apiVersion}) || !hashPattern.MatchString(m.Request.SHA256) || m.Request.Version != 1 || len(m.Repositories) != len(m.Request.Repositories) || m.Repositories == nil || m.Operations == nil || m.Issues == nil || m.Qualifications == nil || m.StartedAt.IsZero() || m.FinishedAt.Before(m.StartedAt) {
		return bad()
	}
	if m.Status != map[int]string{0: "complete", 2: "partial", 3: "error"}[m.ExitCode] {
		return bad()
	}
	exit := 0
	for _, issue := range m.Issues {
		if stageRank(issue.Stage) < 0 || issue.Code == "" {
			return bad()
		}
		switch issue.Severity {
		case "incomplete":
			exit = max(exit, 2)
		case "error", "binding":
			exit = 3
		default:
			return bad()
		}
	}
	if exit != m.ExitCode {
		return bad()
	}
	want := count(m)
	want.ResponseBytes, want.WorkflowBytes = m.Counts.ResponseBytes, m.Counts.WorkflowBytes
	if want != m.Counts || want.ContextsExcluded < 0 || want.RepositoriesSelected != want.RepositoriesComplete+want.RepositoriesPartial+want.RepositoriesError+want.RepositoriesNotAttempted || want.RepositoriesSelected != want.RepositoriesIncluded+want.RepositoriesExcluded || want.ResponseBytes < 0 || want.ResponseBytes > m.Limits.AllResponseBytes || want.WorkflowBytes < 0 || want.WorkflowBytes > m.Limits.WorkflowBytes {
		return bad()
	}
	referenced := map[string]bool{}
	checkArtifact := func(a *Artifact, name string) bool {
		if a == nil || a.File != name || !artifactPattern.MatchString(a.File) || !hashPattern.MatchString(a.SHA256) || referenced[name] {
			return false
		}
		b, ok := files[name]
		if !ok || digest(b) != a.SHA256 {
			return false
		}
		referenced[name] = true
		return true
	}
	keys := map[string]bool{}
	selections := map[int]bool{}
	last := ""
	workflowBytes := 0
	for _, r := range m.Repositories {
		selection, parseErr := strconv.Atoi(strings.TrimPrefix(r.SelectionPointer, "/repositories/"))
		if parseErr != nil || r.SelectionPointer != "/repositories/"+strconv.Itoa(selection) || selection < 0 || selection >= len(m.Request.Repositories) || selections[selection] || !reflect.DeepEqual(r.Requested, m.Request.Repositories[selection]) {
			return bad()
		}
		selections[selection] = true
		if r.Key != digest([]byte(strings.ToLower(r.Requested.Repository))) || keys[r.Key] || strings.ToLower(r.Requested.Repository) <= last || r.Branches == nil || r.Tags == nil || r.Environments == nil || r.Catalog == nil || r.Coverage == nil || r.ExcludedContexts == nil || r.Snapshot.Workflows == nil || r.Snapshot.Uncaptured == nil {
			return bad()
		}
		keys[r.Key], last = true, strings.ToLower(r.Requested.Repository)
		if r.Status == "complete" && (!r.BindingVerified || !r.Stable || r.SubjectMode.Resolved == nil || r.Metadata == nil) {
			return bad()
		}
		if r.SubjectMode.Requested != r.Requested.SubjectFormat || r.SubjectMode.Resolved == nil && r.SubjectMode.Source != "unresolved" {
			return bad()
		}
		if r.Status == "complete" {
			if len(r.Coverage) != 4 || r.Snapshot.Status != "complete" && r.Snapshot.Status != "directory_absent" && r.Snapshot.Status != "empty_repository" {
				return bad()
			}
			for _, c := range r.Coverage {
				if c.Status != "complete" {
					return bad()
				}
			}
		}
		if r.BindingVerified && (!identityEqual(r.Before, r.After) || !bound(r.Requested, r.Before) || !bound(r.Requested, r.After)) {
			return bad()
		}
		if r.Stable && (!r.BindingVerified || r.OIDCBefore == nil || !reflect.DeepEqual(r.OIDCBefore, r.OIDCAfter)) {
			return bad()
		}
		if r.SubjectMode.Resolved != nil && (r.Before == nil || !reflect.DeepEqual(r.SubjectMode, resolveMode(r.Requested.SubjectFormat, r.OIDCBefore, *r.Before))) {
			return bad()
		}
		if r.Metadata != nil && !checkArtifact(r.Metadata, "repositories/"+r.Key+"/metadata.json") {
			return bad()
		}
		for _, w := range r.Snapshot.Workflows {
			if !shaPattern.MatchString(w.Commit) || !shaPattern.MatchString(w.Tree) || !shaPattern.MatchString(w.Blob) || w.Mode != "100644" && w.Mode != "100755" || w.Size < 0 || w.Size > m.Limits.BlobBytes || !checkArtifact(&w.Artifact, "repositories/"+r.Key+"/workflows/"+digest([]byte(w.Path))+".bin") {
				return bad()
			}
			if len(files[w.Artifact.File]) != w.Size || w.CapturedAt.IsZero() || w.Operation < 1 || w.Operation > len(m.Operations) {
				return bad()
			}
			if r.Snapshot.Commit == nil || r.Snapshot.Tree == nil || w.Commit != *r.Snapshot.Commit || w.Tree != *r.Snapshot.Tree {
				return bad()
			}
			op := m.Operations[w.Operation-1]
			if op.Repository != r.Key || op.Endpoint != "blob" || op.Outcome != "success" || op.HTTPStatus == nil || *op.HTTPStatus != 200 {
				return bad()
			}
			workflowBytes += w.Size
		}
		for _, c := range r.Coverage {
			if c.Known < 0 || c.PagesCompleted < 0 || c.PagesCompleted > c.PagesAttempted || c.PagesAttempted > m.Limits.Pages || c.AdvertisedTotals == nil {
				return bad()
			}
			if c.Status == "complete" {
				if c.MayHaveUnseen || c.Total == nil || *c.Total != c.Known || c.StopCode != nil {
					return bad()
				}
			} else if c.Status != "incomplete" && c.Status != "error" {
				return bad()
			} else if !c.MayHaveUnseen || c.Total != nil || c.StopCode == nil {
				return bad()
			}
		}
	}
	if workflowBytes != m.Counts.WorkflowBytes {
		return bad()
	}
	if m.Inventory.IncludedRepositories == nil || m.Inventory.ExcludedRepositories == nil || m.Inventory.Provenance == nil {
		return bad()
	}
	included, excluded := map[string]bool{}, map[string]bool{}
	for _, k := range m.Inventory.IncludedRepositories {
		if !keys[k] || included[k] {
			return bad()
		}
		included[k] = true
	}
	for _, k := range m.Inventory.ExcludedRepositories {
		if !keys[k] || excluded[k] || included[k] {
			return bad()
		}
		excluded[k] = true
	}
	for _, r := range m.Repositories {
		if included[r.Key] != (r.InventoryPointer != nil) {
			return bad()
		}
	}
	if m.Inventory.Readiness == "unavailable" {
		if m.Inventory.Artifact != nil || m.Inventory.ExpandedRows != nil || len(m.Inventory.Provenance) != 0 || len(included) != 0 || m.ExitCode == 0 {
			return bad()
		}
	} else {
		name := "inventory.partial.json"
		if m.Inventory.Readiness == "full" {
			name = "inventory.json"
			if m.ExitCode != 0 || len(included) != len(m.Repositories) {
				return bad()
			}
		} else if m.Inventory.Readiness != "partial" || m.ExitCode == 0 {
			return bad()
		}
		if !checkArtifact(m.Inventory.Artifact, name) || m.Inventory.ExpandedRows == nil {
			return bad()
		}
		inv, err := generate.ParseInventory(files[name])
		if err != nil || len(inv.Repositories) != len(included) {
			return bad()
		}
		if !validateInventoryProof(m, inv) {
			return bad()
		}
		n := 0
		for _, r := range inv.Repositories {
			n += len(r.Contexts)
		}
		if n != m.Counts.ContextsIncluded || n*len(inv.Audiences) != *m.Inventory.ExpandedRows {
			return bad()
		}
		pointers := map[string]bool{}
		for _, p := range m.Inventory.Provenance {
			if pointers[p.Pointer] || p.Pointer == "" || p.SelectionPointer == "" || p.ModeSource != "api_verified" && p.ModeSource != "operator_declared" {
				return bad()
			}
			pointers[p.Pointer] = true
			if p.Operation != nil && (*p.Operation < 1 || *p.Operation > len(m.Operations)) {
				return bad()
			}
		}
		for _, r := range m.Repositories {
			if included[r.Key] != (r.InventoryPointer != nil) {
				return bad()
			}
			if r.InventoryPointer != nil && (!r.BindingVerified || !r.Stable || r.SubjectMode.Resolved == nil || r.Metadata == nil || !pointers[*r.InventoryPointer]) {
				return bad()
			}
		}
	}
	if len(referenced) != len(files) {
		return bad()
	}
	for i, op := range m.Operations {
		if op.ID != i+1 || !keys[op.Repository] || op.Attempt < 1 || op.Attempt > m.Limits.Attempts || op.StartedAt.IsZero() || op.FinishedAt.Before(op.StartedAt) || op.Outcome != "success" && op.Outcome != "error" && op.Outcome != "retry" {
			return bad()
		}
	}
	return nil
}

func (w workspace) publish(m Manifest, files map[string][]byte) error {
	if w.ctx != nil && w.ctx.Err() != nil && m.ExitCode != 3 {
		return fail("collection_interrupted", 3)
	}
	if os.RemoveAll(w.scratch) != nil {
		return fail("private_cleanup", 3)
	}
	if err := validateManifest(m, files); err != nil {
		return err
	}
	manifest, err := jsonBytes(m)
	if err != nil {
		return err
	}
	names, total := []string{}, len(manifest)
	for name, b := range files {
		if !artifactPattern.MatchString(name) {
			return fail("artifact_path", 3)
		}
		names = append(names, name)
		total += len(b)
	}
	if total > m.Limits.ArtifactBytes {
		return fail("output_limit", 3)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writeAtomic(w.stage, name, files[name]); err != nil {
			return err
		}
		b, err := os.ReadFile(filepath.Join(w.stage, filepath.FromSlash(name)))
		if err != nil || digest(b) != digest(files[name]) {
			return fail("output_hash", 3)
		}
	}
	if err := writeAtomic(w.stage, "collection.json", manifest); err != nil {
		return err
	}
	if _, err := outputPath(w.out); err != nil {
		return err
	}
	if w.ctx != nil && w.ctx.Err() != nil && m.ExitCode != 3 {
		return fail("collection_interrupted", 3)
	}
	if os.Rename(w.stage, w.out) != nil {
		return fail("output_publish", 3)
	}
	return nil
}
