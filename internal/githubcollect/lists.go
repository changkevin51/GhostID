package githubcollect

import (
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"unicode"
)

type row struct {
	name, id, sha, path, state string
	op, page                   int
}

func countValue(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok || n.String() == "" {
		return 0, false
	}
	for _, c := range n.String() {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	i, err := strconv.Atoi(n.String())
	return i, err == nil && i >= 0
}

func contextName(v any, kind string) (string, bool) {
	s, ok := text(v, 65536)
	return s, ok && !strings.ContainsFunc(s, unicode.IsControl) && (kind == "environment" || !strings.HasPrefix(s, "refs/"))
}

func parseRow(v any, kind string) (row, error) {
	m, err := object(v)
	if err != nil {
		return row{}, err
	}
	var r row
	var ok bool
	if kind == "actions/workflows" {
		r.id, ok = integer(m["id"])
		if !ok {
			return r, fail("workflow_schema", 3)
		}
		r.name, ok = text(m["name"], 65536)
		if !ok {
			return r, fail("workflow_schema", 3)
		}
		r.path, ok = text(m["path"], 65536)
		if !ok {
			return r, fail("workflow_schema", 3)
		}
		r.state, ok = text(m["state"], 256)
		if !ok {
			return r, fail("workflow_schema", 3)
		}
		return r, nil
	}
	k := map[string]string{"branches": "branch", "tags": "tag", "environments": "environment"}[kind]
	r.name, ok = contextName(m["name"], k)
	if !ok {
		return r, fail("context_schema", 3)
	}
	if kind == "environments" {
		r.id, ok = integer(m["id"])
		if !ok {
			return r, fail("environment_schema", 3)
		}
	} else {
		commit, err := object(m["commit"])
		if err != nil {
			return r, err
		}
		r.sha, ok = commit["sha"].(string)
		if !ok || !shaPattern.MatchString(r.sha) {
			return r, fail("ref_schema", 3)
		}
	}
	return r, nil
}

func sameRow(a, b row) bool {
	a.op, a.page, b.op, b.page = 0, 0, 0, 0
	return reflect.DeepEqual(a, b)
}

func (e *engine) list(ctx context.Context, i int, kind string) ([]row, Coverage) {
	c := Coverage{Endpoint: kind, Status: "incomplete", MayHaveUnseen: true, AdvertisedTotals: []int{}}
	rows := []row{}
	seen, ids := map[string]row{}, map[string]string{}
	path := e.base(i) + "/" + kind + "?per_page=100&page=1"
	var advertised *int
	stop := func(err error, page int) ([]row, Coverage) {
		e.add(i, "contexts", kind, ptr(page), err)
		c.StopCode = ptr(Code(err))
		if faultOf(err).exit == 3 {
			c.Status = "error"
		}
		c.Known = len(rows)
		return rows, c
	}
	for page := 1; page <= e.d.limits.Pages; page++ {
		if e.stopped || ctx.Err() != nil {
			return stop(fault{"collection_interrupted", 3, true}, page)
		}
		c.PagesAttempted++
		r, err := e.get(ctx, i, kind, path, ptr(page))
		if err != nil {
			return stop(err, page)
		}
		var items []any
		totalChanged := false
		if kind == "environments" || kind == "actions/workflows" {
			m, err := object(r.value)
			if err != nil {
				return stop(err, page)
			}
			n, ok := countValue(m["total_count"])
			if !ok {
				return stop(fail("list_total_schema", 3), page)
			}
			c.AdvertisedTotals = append(c.AdvertisedTotals, n)
			key := "environments"
			if kind == "actions/workflows" {
				key = "workflows"
			}
			items, ok = m[key].([]any)
			if !ok {
				return stop(fail("list_schema", 3), page)
			}
			if advertised != nil && *advertised != n {
				totalChanged = true
			}
			advertised = ptr(n)
		} else {
			var ok bool
			items, ok = r.value.([]any)
			if !ok {
				return stop(fail("list_schema", 3), page)
			}
		}
		if len(items) > e.d.limits.PageSize {
			return stop(fail("list_page_limit", 2), page)
		}
		parsed := make([]row, 0, len(items))
		for _, v := range items {
			item, err := parseRow(v, kind)
			if err != nil {
				return stop(err, page)
			}
			item.op, item.page = r.op, page
			parsed = append(parsed, item)
		}
		if totalChanged {
			return stop(fail("list_total_drift", 2), page)
		}
		limit := e.d.limits.ListRows
		if kind == "actions/workflows" {
			limit = e.d.limits.CatalogRows
		}
		if len(rows)+len(parsed) > limit || kind != "actions/workflows" && e.contexts+len(parsed) > e.d.limits.Contexts {
			return stop(fail("context_limit", 2), page)
		}
		var duplicate error
		for _, item := range parsed {
			key := item.name
			if kind == "actions/workflows" {
				key = item.id
			}
			if old, exists := seen[key]; exists {
				if sameRow(old, item) {
					if duplicate == nil {
						duplicate = fail("duplicate_row", 2)
					}
					continue
				}
				duplicate = fail("conflicting_row", 3)
				e.m.Repositories[i].ExcludedContexts = append(e.m.Repositories[i].ExcludedContexts, kind+":"+item.name)
			} else if item.id != "" && ids[item.id] != "" && ids[item.id] != key {
				duplicate = fail("conflicting_row", 3)
				e.m.Repositories[i].ExcludedContexts = append(e.m.Repositories[i].ExcludedContexts, kind+":"+item.name, kind+":"+ids[item.id])
			}
			seen[key], ids[item.id] = item, key
			rows = append(rows, item)
			if kind != "actions/workflows" {
				e.contexts++
			}
		}
		c.PagesCompleted++
		if duplicate != nil {
			return stop(duplicate, page)
		}
		next, err := nextPage(r.header, e.base(i), e.m.Repositories[i].Before.ID, kind, page)
		if err != nil {
			return stop(err, page)
		}
		if next == "" {
			if advertised != nil && *advertised != len(rows) {
				return stop(fail("list_total_drift", 2), page)
			}
			c.Status, c.Total, c.MayHaveUnseen, c.Known = "complete", ptr(len(rows)), false, len(rows)
			return rows, c
		}
		path = next
	}
	return stop(fail("page_limit", 2), e.d.limits.Pages)
}
