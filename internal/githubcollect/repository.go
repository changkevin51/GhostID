package githubcollect

import (
	"context"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
)

func parseIdentity(v any) (*Identity, error) {
	m, err := object(v)
	if err != nil {
		return nil, err
	}
	owner, err := object(m["owner"])
	if err != nil {
		return nil, err
	}
	id := &Identity{}
	var ok bool
	if id.ID, ok = integer(m["id"]); !ok {
		return nil, fail("identity_schema", 3)
	}
	if id.OwnerID, ok = integer(owner["id"]); !ok {
		return nil, fail("identity_schema", 3)
	}
	for _, field := range []struct {
		v   any
		dst *string
		max int
	}{{m["full_name"], &id.FullName, 140}, {m["name"], &id.Name, 100}, {owner["login"], &id.Owner, 39}, {owner["type"], &id.OwnerType, 256}} {
		if *field.dst, ok = text(field.v, field.max); !ok {
			return nil, fail("identity_schema", 3)
		}
	}
	if id.DefaultBranch, ok = m["default_branch"].(string); !ok || len(id.DefaultBranch) > 65536 {
		return nil, fail("identity_schema", 3)
	}
	if id.Archived, ok = m["archived"].(bool); !ok {
		return nil, fail("identity_schema", 3)
	}
	if id.Disabled, ok = m["disabled"].(bool); !ok {
		return nil, fail("identity_schema", 3)
	}
	if !validRepository(id.FullName) || id.FullName != id.Owner+"/"+id.Name {
		return id, fail("repository_binding", 3)
	}
	return id, nil
}

func bound(s Selection, id *Identity) bool {
	return id != nil && strings.EqualFold(s.Repository, id.FullName) && (s.ExpectedOwnerID == nil || *s.ExpectedOwnerID == id.OwnerID) && (s.ExpectedRepositoryID == nil || *s.ExpectedRepositoryID == id.ID)
}

func identityEqual(a, b *Identity) bool {
	return a != nil && b != nil && a.ID == b.ID && a.OwnerID == b.OwnerID && a.FullName == b.FullName && a.Owner == b.Owner && a.Name == b.Name && a.OwnerType == b.OwnerType
}

func coverage(r *Repository, endpoint string) *Coverage {
	for i := range r.Coverage {
		if r.Coverage[i].Endpoint == endpoint {
			return &r.Coverage[i]
		}
	}
	return nil
}

func (e *engine) readRepository(ctx context.Context, i int) {
	r := &e.m.Repositories[i]
	r.Status = "complete"
	res, err := e.get(ctx, i, "repository_before", e.base(i), nil)
	if err == nil {
		r.Before, err = parseIdentity(res.value)
	}
	if err != nil {
		e.add(i, "metadata", "repository_before", nil, err)
		return
	}
	if !bound(r.Requested, r.Before) {
		e.add(i, "metadata", "repository_before", nil, fail("repository_binding", 3))
		return
	}
	for j := range e.m.Repositories {
		other := &e.m.Repositories[j]
		if j == i || other.Before == nil {
			continue
		}
		if other.Before.ID == r.Before.ID || strings.EqualFold(other.Before.Owner, r.Before.Owner) && other.Before.OwnerID != r.Before.OwnerID {
			e.add(i, "metadata", "repository_before", nil, fail("repository_binding", 3))
			e.add(j, "metadata", "repository_before", nil, fail("repository_binding", 3))
			other.BindingVerified, other.Stable = false, false
			return
		}
	}
	for _, kind := range []string{"branches", "tags", "environments", "actions/workflows"} {
		if e.stopped || ctx.Err() != nil {
			break
		}
		if kind == "actions/workflows" {
			e.readOIDC(ctx, i, false)
			if e.stopped || ctx.Err() != nil {
				break
			}
		}
		rows, c := e.list(ctx, i, kind)
		r.Coverage = append(r.Coverage, c)
		for _, item := range rows {
			switch kind {
			case "branches":
				r.Branches = append(r.Branches, Ref{item.name, item.sha, item.op, item.page})
			case "tags":
				r.Tags = append(r.Tags, Ref{item.name, item.sha, item.op, item.page})
			case "environments":
				r.Environments = append(r.Environments, Environment{item.name, item.id, item.op, item.page})
			case "actions/workflows":
				r.Catalog = append(r.Catalog, CatalogEntry{item.id, item.name, item.path, item.state, "catalog_only", item.op, item.page})
			}
		}
	}
	if !e.stopped && ctx.Err() == nil {
		e.snapshot(ctx, i)
	}
	if !e.stopped && ctx.Err() == nil {
		e.closeRepository(ctx, i)
	}
	if !r.BindingVerified || !r.Stable {
		r.ExclusionCode = ptr("repository_unverified")
	}
	if r.OIDCBefore != nil {
		r.SubjectMode = resolveMode(r.Requested.SubjectFormat, r.OIDCBefore, *r.Before)
		if r.SubjectMode.Code != nil {
			e.add(i, "oidc", "subject_mode", nil, fail(*r.SubjectMode.Code, 2))
		}
		if r.SubjectMode.Source == "operator_declared" {
			e.m.Qualifications = append(e.m.Qualifications, Qualification{"operator_declared_subject_mode", &r.Key})
		}
	}
	if r.Requested.IncludePullRequestProbe {
		e.m.Qualifications = append(e.m.Qualifications, Qualification{"declared_pull_request_probe", &r.Key})
	}
	sort.SliceStable(r.Branches, func(a, b int) bool { return r.Branches[a].Name < r.Branches[b].Name })
	sort.SliceStable(r.Tags, func(a, b int) bool { return r.Tags[a].Name < r.Tags[b].Name })
	sort.SliceStable(r.Environments, func(a, b int) bool { return r.Environments[a].Name < r.Environments[b].Name })
	sort.SliceStable(r.Catalog, func(a, b int) bool {
		if r.Catalog[a].Path != r.Catalog[b].Path {
			return r.Catalog[a].Path < r.Catalog[b].Path
		}
		return r.Catalog[a].ID < r.Catalog[b].ID
	})
	slices.Sort(r.ExcludedContexts)
}

func (e *engine) readOIDC(ctx context.Context, i int, closing bool) bool {
	endpoint := "oidc_before"
	if closing {
		endpoint = "oidc_after"
	}
	res, err := e.get(ctx, i, endpoint, e.base(i)+"/actions/oidc/customization/sub", nil)
	var settings *OIDC
	if err == nil {
		settings, err = parseOIDC(res.value)
	}
	if err != nil {
		e.add(i, "oidc", endpoint, nil, err)
		return false
	}
	if closing {
		e.m.Repositories[i].OIDCAfter = settings
	} else {
		e.m.Repositories[i].OIDCBefore = settings
	}
	return true
}

func (e *engine) branch(ctx context.Context, i int, closing bool) (*Ref, error) {
	r := &e.m.Repositories[i]
	endpoint := "default_branch_before"
	if closing {
		endpoint = "default_branch_after"
	}
	name := r.Before.DefaultBranch
	if name == "" || name == "." || name == ".." {
		return nil, fail("default_branch_unavailable", 2)
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return nil, fail("default_branch_unavailable", 2)
		}
	}
	res, err := e.get(ctx, i, endpoint, e.base(i)+"/branches/"+url.PathEscape(name), nil)
	if err != nil {
		return nil, err
	}
	item, err := parseRow(res.value, "branches")
	if err != nil {
		return nil, err
	}
	if item.name != name {
		return nil, fail("default_branch_drift", 2)
	}
	return &Ref{item.name, item.sha, res.op, 0}, nil
}

func (e *engine) closeRepository(ctx context.Context, i int) {
	r := &e.m.Repositories[i]
	res, err := e.get(ctx, i, "repository_after", e.base(i), nil)
	if err == nil {
		r.After, err = parseIdentity(res.value)
	}
	if err != nil {
		e.add(i, "closing", "repository_after", nil, err)
		return
	}
	if !bound(r.Requested, r.After) || !identityEqual(r.Before, r.After) {
		e.add(i, "closing", "repository_after", nil, fail("repository_binding", 3))
		return
	}
	r.BindingVerified = true
	stable := r.Before.DefaultBranch == r.After.DefaultBranch
	if !stable {
		e.add(i, "closing", "repository_after", nil, fail("default_branch_drift", 2))
	}
	if e.stopped || ctx.Err() != nil {
		return
	}
	if r.Snapshot.Status == "empty_repository" {
		res, err := e.get(ctx, i, "default_branch_after", e.base(i)+"/branches?per_page=100&page=1", nil)
		if err == nil {
			items, ok := res.value.([]any)
			if !ok {
				err = fail("list_schema", 3)
			} else if len(items) != 0 || res.header.Get("Link") != "" {
				err = fail("default_branch_drift", 2)
			}
		}
		if err != nil {
			stable = false
			e.add(i, "closing", "default_branch_after", nil, err)
		}
	} else {
		r.DefaultRefAfter, err = e.branch(ctx, i, true)
		if err != nil {
			stable = false
			e.add(i, "closing", "default_branch_after", nil, err)
		} else if r.DefaultRefBefore == nil || r.DefaultRefAfter.Name != r.DefaultRefBefore.Name || r.DefaultRefAfter.SHA != r.DefaultRefBefore.SHA {
			stable = false
			e.add(i, "closing", "default_branch_after", nil, fail("default_branch_drift", 2))
		}
	}
	if e.stopped || ctx.Err() != nil {
		return
	}
	if !e.readOIDC(ctx, i, true) {
		stable = false
	} else if !reflect.DeepEqual(r.OIDCBefore, r.OIDCAfter) {
		stable = false
		e.add(i, "closing", "oidc_after", nil, fail("oidc_drift", 2))
	}
	r.Stable = stable
}
