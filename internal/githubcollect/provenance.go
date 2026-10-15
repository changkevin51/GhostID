package githubcollect

import (
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/changkevin51/ghostid/internal/generate"
)

func index(at, prefix string, length int) (int, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(at, prefix))
	return n, err == nil && n >= 0 && n < length && at == prefix+strconv.Itoa(n)
}

func validateInventoryProof(m Manifest, inv generate.Inventory) bool {
	if inv.ProviderArn != m.Request.ProviderArn || !reflect.DeepEqual(inv.Audiences, m.Request.Audiences) {
		return false
	}
	byPointer := map[string]Provenance{}
	for _, p := range m.Inventory.Provenance {
		if _, exists := byPointer[p.Pointer]; exists {
			return false
		}
		byPointer[p.Pointer] = p
	}
	expected := 0
	seen := map[int]bool{}
	for _, r := range m.Repositories {
		if r.InventoryPointer == nil {
			continue
		}
		i, ok := index(*r.InventoryPointer, "/repositories/", len(inv.Repositories))
		if !ok || seen[i] || r.Before == nil || r.SubjectMode.Resolved == nil {
			return false
		}
		seen[i] = true
		out := inv.Repositories[i]
		if out.Owner != r.Before.Owner || out.Name != r.Before.Name || out.SubjectFormat != *r.SubjectMode.Resolved || out.SubjectFormat == "immutable" && (out.OwnerID != r.Before.OwnerID || out.RepositoryID != r.Before.ID) {
			return false
		}
		p, ok := byPointer[*r.InventoryPointer]
		if !ok || p.Kind != "repository" || p.SelectionPointer != r.SelectionPointer || p.ModeSource != r.SubjectMode.Source || value(p.MetadataPointer) != "/identity_before" || value(p.ObservedID) != r.Before.ID || p.ObservedSHA != nil || p.Operation != nil || p.Page != nil {
			return false
		}
		expected++
		for j, c := range out.Contexts {
			p, ok := byPointer[*r.InventoryPointer+"/contexts/"+strconv.Itoa(j)]
			if !ok || p.SelectionPointer != r.SelectionPointer || p.ModeSource != r.SubjectMode.Source {
				return false
			}
			expected++
			if c.Kind == "pull_request" {
				if !r.Requested.IncludePullRequestProbe || p.Kind != "declared_potential_context_probe" || value(p.MetadataPointer) != "/requested/includePullRequestProbe" || p.Operation != nil || p.Page != nil || p.ObservedSHA != nil || p.ObservedID != nil {
					return false
				}
				continue
			}
			if p.Kind != c.Kind || p.Operation == nil || p.Page == nil || p.MetadataPointer == nil || *p.Operation < 1 || *p.Operation > len(m.Operations) {
				return false
			}
			op := m.Operations[*p.Operation-1]
			if op.Repository != r.Key || op.Outcome != "success" || op.HTTPStatus == nil || *op.HTTPStatus != 200 || op.Page == nil || *op.Page != *p.Page {
				return false
			}
			list := map[string]string{"branch": "branches", "tag": "tags", "environment": "environments"}[c.Kind]
			if op.Endpoint != list || slices.Contains(r.ExcludedContexts, list+":"+c.Name) {
				return false
			}
			if c.Kind == "environment" {
				n, ok := index(*p.MetadataPointer, "/environments/", len(r.Environments))
				if !ok {
					return false
				}
				env := r.Environments[n]
				if env.Name != c.Name || env.Operation != *p.Operation || env.Page != *p.Page || value(p.ObservedID) != env.ID || p.ObservedSHA != nil {
					return false
				}
			} else {
				refs := r.Branches
				if c.Kind == "tag" {
					refs = r.Tags
				}
				n, ok := index(*p.MetadataPointer, "/"+list+"/", len(refs))
				if !ok {
					return false
				}
				ref := refs[n]
				if ref.Name != c.Name || ref.Operation != *p.Operation || ref.Page != *p.Page || value(p.ObservedSHA) != ref.SHA || p.ObservedID != nil {
					return false
				}
			}
		}
	}
	return len(seen) == len(inv.Repositories) && expected == len(byPointer)
}
