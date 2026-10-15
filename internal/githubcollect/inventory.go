package githubcollect

import (
	"slices"
	"sort"
	"strconv"

	"github.com/changkevin51/ghostid/internal/generate"
)

type inventoryData struct {
	Version      int                   `json:"version"`
	ProviderArn  string                `json:"providerArn"`
	Audiences    []string              `json:"audiences"`
	Repositories []inventoryRepository `json:"repositories"`
}
type inventoryRepository struct {
	Owner         string             `json:"owner"`
	Name          string             `json:"name"`
	SubjectFormat string             `json:"subjectFormat"`
	OwnerID       string             `json:"ownerId,omitempty"`
	RepositoryID  string             `json:"repositoryId,omitempty"`
	Contexts      []inventoryContext `json:"contexts"`
}
type inventoryContext struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
}

func (e *engine) exportInventory() {
	data := inventoryData{1, e.m.Request.ProviderArn, e.m.Request.Audiences, []inventoryRepository{}}
	order := make([]int, 0, len(e.m.Repositories))
	for i := range e.m.Repositories {
		order = append(order, i)
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := e.m.Repositories[order[a]], e.m.Repositories[order[b]]
		xn, yn := x.Requested.Repository, y.Requested.Repository
		if x.Before != nil {
			xn = x.Before.FullName
		}
		if y.Before != nil {
			yn = y.Before.FullName
		}
		return xn < yn
	})
	provenance := []Provenance{}
	for _, i := range order {
		r := &e.m.Repositories[i]
		if !r.BindingVerified || !r.Stable || r.SubjectMode.Resolved == nil || r.Before == nil || r.Metadata == nil {
			r.ExclusionCode = ptr("repository_unusable")
			continue
		}
		out := inventoryRepository{Owner: r.Before.Owner, Name: r.Before.Name, SubjectFormat: *r.SubjectMode.Resolved, Contexts: []inventoryContext{}}
		if out.SubjectFormat == "immutable" {
			out.OwnerID, out.RepositoryID = r.Before.OwnerID, r.Before.ID
		}
		repoPointer := "/repositories/" + strconv.Itoa(len(data.Repositories))
		p := []Provenance{{Pointer: repoPointer, SelectionPointer: r.SelectionPointer, Kind: "repository", MetadataPointer: ptr("/identity_before"), ObservedID: &r.Before.ID, ModeSource: r.SubjectMode.Source}}
		add := func(kind, name string, op, page int, meta string, sha, id *string) {
			list := map[string]string{"branch": "branches", "tag": "tags", "environment": "environments"}[kind]
			if slices.Contains(r.ExcludedContexts, list+":"+name) {
				return
			}
			at := repoPointer + "/contexts/" + strconv.Itoa(len(out.Contexts))
			out.Contexts = append(out.Contexts, inventoryContext{kind, name})
			v := Provenance{Pointer: at, SelectionPointer: r.SelectionPointer, Kind: kind, ObservedSHA: sha, ObservedID: id, ModeSource: r.SubjectMode.Source}
			if op != 0 {
				v.Operation, v.Page, v.MetadataPointer = ptr(op), ptr(page), ptr(meta)
			}
			if kind == "pull_request" {
				v.Kind = "declared_potential_context_probe"
				v.MetadataPointer = ptr("/requested/includePullRequestProbe")
			}
			p = append(p, v)
		}
		for j, ref := range r.Branches {
			add("branch", ref.Name, ref.Operation, ref.Page, "/branches/"+strconv.Itoa(j), &ref.SHA, nil)
		}
		for j, ref := range r.Tags {
			add("tag", ref.Name, ref.Operation, ref.Page, "/tags/"+strconv.Itoa(j), &ref.SHA, nil)
		}
		for j, env := range r.Environments {
			add("environment", env.Name, env.Operation, env.Page, "/environments/"+strconv.Itoa(j), nil, &env.ID)
		}
		if r.Requested.IncludePullRequestProbe {
			add("pull_request", "", 0, 0, "", nil, nil)
		}
		if len(out.Contexts) == 0 {
			r.ExclusionCode = ptr("no_usable_contexts")
			e.add(i, "inventory", "export", nil, fail("no_usable_contexts", 2))
			continue
		}
		r.InventoryPointer = &repoPointer
		data.Repositories = append(data.Repositories, out)
		provenance = append(provenance, p...)
	}
	if len(data.Repositories) == 0 {
		e.add(-1, "inventory", "export", nil, fail("inventory_unavailable", 2))
		e.markExcluded()
		return
	}
	b, err := jsonBytes(data)
	if err != nil {
		e.add(-1, "inventory", "export", nil, err)
		e.clearInventory()
		return
	}
	if _, err := generate.ParseInventory(b); err != nil {
		e.add(-1, "inventory", "export", nil, fail("inventory_invalid_or_expansion_limit", 2))
		e.clearInventory()
		return
	}
	name, readiness := "inventory.json", "full"
	if e.m.ExitCode != 0 {
		name, readiness = "inventory.partial.json", "partial"
	}
	if !e.store(-1, name, b) {
		e.clearInventory()
		return
	}
	expanded := 0
	for _, r := range data.Repositories {
		expanded += len(r.Contexts) * len(data.Audiences)
	}
	e.m.Inventory.Readiness, e.m.Inventory.Artifact, e.m.Inventory.ExpandedRows, e.m.Inventory.Provenance = readiness, &Artifact{name, digest(b)}, &expanded, provenance
	e.markExcluded()
}

func (e *engine) markExcluded() {
	e.m.Inventory.IncludedRepositories, e.m.Inventory.ExcludedRepositories = []string{}, []string{}
	for _, r := range e.m.Repositories {
		if r.InventoryPointer != nil {
			e.m.Inventory.IncludedRepositories = append(e.m.Inventory.IncludedRepositories, r.Key)
		} else {
			e.m.Inventory.ExcludedRepositories = append(e.m.Inventory.ExcludedRepositories, r.Key)
		}
	}
}

func (e *engine) clearInventory() {
	for i := range e.m.Repositories {
		e.m.Repositories[i].InventoryPointer = nil
	}
	e.m.Inventory = Inventory{Readiness: "unavailable", IncludedRepositories: []string{}, ExcludedRepositories: []string{}, Provenance: []Provenance{}}
	e.markExcluded()
}

func (e *engine) downgradeInventory() {
	if e.m.Inventory.Readiness == "full" {
		b := e.files["inventory.json"]
		delete(e.files, "inventory.json")
		e.files["inventory.partial.json"] = b
		e.m.Inventory.Readiness = "partial"
		e.m.Inventory.Artifact.File = "inventory.partial.json"
	}
}
