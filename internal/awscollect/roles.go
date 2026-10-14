package awscollect

import (
	"context"
	"strconv"
	"strings"
)

func (e *engine) enumerate(ctx context.Context) {
	token := ""
	tokens, arns, names, ids := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	stop := func(err error, window int) {
		e.m.Enumeration.StopCode = ptr(Code(err))
		e.add("enumeration", "list-roles", nil, ptr(window), err)
	}
	for window := 1; window <= e.m.Limits.Windows; window++ {
		e.m.Enumeration.WindowsAttempted++
		extra := []string{"--path-prefix", e.o.PathPrefix, "--max-items", strconv.Itoa(e.m.Limits.PageSize), "--page-size", strconv.Itoa(e.m.Limits.PageSize)}
		if token != "" {
			extra = append(extra, "--starting-token="+token)
		}
		m, err := e.call(ctx, "enumeration", "iam", "list-roles", nil, ptr(window), extra...)
		if err != nil {
			stop(err, window)
			return
		}
		if _, exists := m["Marker"]; exists {
			stop(fail("pagination_layer", 3), window)
			return
		}
		if _, exists := m["IsTruncated"]; exists {
			stop(fail("pagination_layer", 3), window)
			return
		}
		next := ""
		if value, exists := m["NextToken"]; exists {
			var ok bool
			next, ok = value.(string)
			if !ok || next == "" || len(next) > 8192 || !printable(next, 33, 126) || tokens[next] {
				stop(fail("pagination_token", 3), window)
				return
			}
		}
		rows, ok := m["Roles"].([]any)
		if !ok || len(rows) > e.m.Limits.PageSize {
			stop(fail("listing_schema", 3), window)
			return
		}
		accepted := []Identity{}
		localARNs, localNames, localIDs := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, row := range rows {
			id, err := identity(row, e.o.AccountID)
			if err != nil {
				stop(err, window)
				return
			}
			if !strings.HasPrefix(id.Path, e.o.PathPrefix) {
				stop(bindingFault("role_prefix_binding"), window)
				return
			}
			name := strings.ToLower(id.Name)
			if arns[id.ARN] || names[name] || ids[id.RoleID] || localARNs[id.ARN] || localNames[name] || localIDs[id.RoleID] {
				stop(fail("duplicate_listing", 3), window)
				return
			}
			localARNs[id.ARN], localNames[name], localIDs[id.RoleID] = true, true, true
			accepted = append(accepted, *id)
		}
		if len(e.m.Roles)+len(accepted) > e.m.Limits.Roles {
			stop(fail("role_limit", 2), window)
			return
		}
		for _, id := range accepted {
			arns[id.ARN], names[strings.ToLower(id.Name)], ids[id.RoleID] = true, true, true
			e.m.Roles = append(e.m.Roles, Role{ARN: id.ARN, Listed: ptr(id), Status: "not_attempted", ProviderScan: emptyScan()})
		}
		e.m.Enumeration.WindowsCompleted++
		if next == "" {
			e.m.Enumeration.Complete, e.m.Enumeration.MayHaveUnseen = ptr(true), false
			e.m.Enumeration.ScopeTotal = ptr(len(e.m.Roles))
			return
		}
		tokens[next], token = true, next
		if len(e.m.Roles) == e.m.Limits.Roles {
			stop(fail("role_limit", 2), window)
			return
		}
	}
	stop(fail("window_limit", 2), e.m.Limits.Windows)
}

func (e *engine) readRole(ctx context.Context, index int) {
	r := &e.m.Roles[index]
	id, _ := roleARN(r.ARN, e.o.AccountID)
	r.Status = "failed"
	m, err := e.call(ctx, "roles", "iam", "get-role", ptr(r.ARN), nil, "--role-name="+id.Name)
	if err != nil {
		e.add("roles", "get-role", ptr(r.ARN), nil, err)
		return
	}
	observed, err := identity(m["Role"], e.o.AccountID)
	if err != nil {
		e.add("roles", "get-role", ptr(r.ARN), nil, err)
		return
	}
	if observed.ARN != r.ARN {
		e.add("roles", "get-role", ptr(r.ARN), nil, bindingFault("role_requested_binding"))
		return
	}
	r.Observed = observed
	if r.Listed != nil && observed.RoleID != r.Listed.RoleID {
		e.add("roles", "get-role", ptr(r.ARN), nil, fail("role_recreated", 2))
		return
	}
	role := m["Role"].(map[string]any)
	value, present := role["AssumeRolePolicyDocument"]
	if !present {
		e.add("roles", "get-role", ptr(r.ARN), nil, fail("policy_unavailable", 2))
		return
	}
	b, representation, policy, err := policyBytes(value, e.m.Limits.PolicyBytes)
	if err != nil {
		e.add("roles", "get-role", ptr(r.ARN), nil, err)
		return
	}
	file := "roles/" + safeID(r.ARN) + "/trust-policy.json"
	if !e.store(file, b) {
		e.add("roles", "get-role", ptr(r.ARN), nil, fail("artifact_limit", 2))
		e.stopped = true
		return
	}
	r.Policy = &Artifact{file, digest(b), representation, e.d.now().UTC()}
	r.Status = "collected"
	provider := githubProvider(e.o.AccountID)
	scan, references := scanPolicy(policy, provider)
	r.ProviderScan = scan
	if scan.Status == "limited" {
		e.add("roles", "get-role", ptr(r.ARN), nil, fail("provider_scan_limited", 2))
	}
	if len(references) != 0 {
		if len(e.m.Providers) == 0 {
			e.m.Providers = append(e.m.Providers, Provider{ARN: provider, ReferencedBy: []Reference{}, Status: "not_attempted"})
		}
		for _, pointer := range references {
			e.m.Providers[0].ReferencedBy = append(e.m.Providers[0].ReferencedBy, Reference{r.ARN, pointer})
		}
	}
}
