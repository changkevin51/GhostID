package awscollect

import (
	"reflect"
	"strings"
)

func count(m Manifest) (Counts, error) {
	c := Counts{RolesKnown: len(m.Roles), ProvidersKnown: len(m.Providers), CLIAttempts: len(m.Operations)}
	for _, r := range m.Roles {
		switch r.Status {
		case "collected":
			c.RolesCollected++
		case "failed":
			c.RolesFailed++
		case "not_attempted":
			c.RolesNotAttempted++
		default:
			return c, fail("manifest_status", 3)
		}
	}
	c.RoleReadsAttempted = c.RolesCollected + c.RolesFailed
	for _, p := range m.Providers {
		switch p.Status {
		case "complete":
			c.ProvidersComplete++
		case "partial":
			c.ProvidersPartial++
		case "failed":
			c.ProvidersFailed++
		case "not_attempted":
			c.ProvidersNotAttempted++
		default:
			return c, fail("manifest_status", 3)
		}
	}
	c.ProviderReadsAttempted = c.ProvidersComplete + c.ProvidersPartial + c.ProvidersFailed
	for _, op := range m.Operations {
		if op.Started {
			c.CLIStarts++
		}
	}
	return c, nil
}

func validateManifest(m Manifest, files map[string][]byte) error {
	bad := func() error { return fail("manifest_inconsistent", 3) }
	if m.Version != 1 || m.AnalysisPerformed || !accountPattern.MatchString(m.Account.Declared) || m.ProviderScope != "exact_referenced_same_account_canonical_github" || m.Authentication.Source != "named_profile" || m.Roles == nil || m.Providers == nil || m.Operations == nil || m.Issues == nil || m.Selection.RoleARNs == nil || m.StartedAt.IsZero() || m.FinishedAt.Before(m.StartedAt) || m.Enumeration.KnownRoles != len(m.Roles) {
		return bad()
	}
	if m.Status != map[int]string{0: "complete", 2: "partial", 3: "error"}[m.ExitCode] {
		return bad()
	}
	if m.Status == "complete" && (!m.Authentication.FinalVerified || len(m.Issues) != 0 || m.Counts == nil) {
		return bad()
	}
	if m.Status != "complete" && len(m.Issues) == 0 {
		return bad()
	}
	if m.Authentication.Before != nil && (m.Account.Before == nil || *m.Account.Before != m.Authentication.Before.Account) {
		return bad()
	}
	if m.Authentication.After != nil && (m.Account.After == nil || *m.Account.After != m.Authentication.After.Account) {
		return bad()
	}
	if m.Authentication.FinalVerified && (m.Authentication.Before == nil || m.Authentication.After == nil || m.Authentication.Before.Account != m.Account.Declared || m.Authentication.After.Account != m.Account.Declared) {
		return bad()
	}
	if m.Selection.Mode == "roles" {
		if m.Enumeration.Required || m.Enumeration.Complete != nil || m.Selection.PathPrefix != nil || m.Enumeration.ScopeTotal == nil || *m.Enumeration.ScopeTotal != len(m.Selection.RoleARNs) {
			return bad()
		}
	} else if m.Selection.Mode == "path_prefix" {
		if !m.Enumeration.Required || m.Enumeration.Complete == nil || m.Selection.PathPrefix == nil || len(m.Selection.RoleARNs) != 0 {
			return bad()
		}
		if *m.Enumeration.Complete {
			if m.Enumeration.MayHaveUnseen || m.Enumeration.ScopeTotal == nil || *m.Enumeration.ScopeTotal != len(m.Roles) {
				return bad()
			}
		} else if !m.Enumeration.MayHaveUnseen || m.Enumeration.ScopeTotal != nil {
			return bad()
		}
	} else {
		return bad()
	}
	if m.Counts == nil {
		if m.Status != "error" || len(files) != 0 || len(m.Roles) != 0 || len(m.Providers) != 0 {
			return bad()
		}
	} else {
		if m.Authentication.Before == nil || m.Authentication.Before.Account != m.Account.Declared || (m.Authentication.After != nil && m.Authentication.After.Account != m.Account.Declared) {
			return bad()
		}
		c, err := count(m)
		if err != nil {
			return err
		}
		c.ResponseBytes = m.Counts.ResponseBytes
		if !reflect.DeepEqual(c, *m.Counts) || c.ResponseBytes < 0 || c.ResponseBytes > m.Limits.ResponseBytes {
			return bad()
		}
		if m.Status == "complete" && (c.RolesFailed+c.RolesNotAttempted+c.ProvidersPartial+c.ProvidersFailed+c.ProvidersNotAttempted != 0 || (m.Enumeration.Required && !*m.Enumeration.Complete)) {
			return bad()
		}
	}
	referenced := map[string]bool{}
	checkArtifact := func(a *Artifact, name string) bool {
		if a == nil || a.File != name || !hashPattern.MatchString(a.SHA256) || a.CapturedAt.IsZero() || referenced[name] {
			return false
		}
		b, exists := files[name]
		if !exists || digest(b) != a.SHA256 {
			return false
		}
		referenced[name] = true
		return true
	}
	last := ""
	roles := map[string]Role{}
	for _, r := range m.Roles {
		if r.ARN <= last {
			return bad()
		}
		last = r.ARN
		if _, err := roleARN(r.ARN, m.Account.Declared); err != nil {
			return bad()
		}
		if r.RequestedARN != nil && *r.RequestedARN != r.ARN || r.Listed != nil && r.Listed.ARN != r.ARN || r.Observed != nil && r.Observed.ARN != r.ARN {
			return bad()
		}
		if r.Status == "collected" {
			if r.Observed == nil || !checkArtifact(r.Policy, "roles/"+safeID(r.ARN)+"/trust-policy.json") {
				return bad()
			}
			if r.Policy.Representation != "decoded_object" && r.Policy.Representation != "plain_json_string" && r.Policy.Representation != "rfc3986_json_string" {
				return bad()
			}
		} else if r.Policy != nil {
			return bad()
		}
		if r.ProviderScan.Status != "complete" && r.ProviderScan.Status != "limited" && r.ProviderScan.Status != "not_performed" {
			return bad()
		}
		roles[r.ARN] = r
	}
	last = ""
	for _, p := range m.Providers {
		if p.ARN <= last || p.ARN != githubProvider(m.Account.Declared) || len(p.ReferencedBy) == 0 {
			return bad()
		}
		last = p.ARN
		if p.Status == "complete" || p.Status == "partial" {
			if !checkArtifact(p.Artifact, "providers/"+safeID(p.ARN)+".json") || p.Artifact.Representation != "metadata_projection" {
				return bad()
			}
		} else if p.Artifact != nil {
			return bad()
		}
		for _, ref := range p.ReferencedBy {
			if r, ok := roles[ref.RoleARN]; !ok || r.Status != "collected" || !strings.HasPrefix(ref.PolicyPointer, "/Statement") {
				return bad()
			}
		}
	}
	if len(referenced) != len(files) {
		return bad()
	}
	for _, issue := range m.Issues {
		if stageRank(issue.Stage) < 0 || issue.Code == "" || (issue.Severity != "incomplete" && issue.Severity != "error" && issue.Severity != "binding") {
			return bad()
		}
	}
	maxExit := 0
	for _, issue := range m.Issues {
		exit := 2
		if issue.Severity != "incomplete" {
			exit = 3
		}
		maxExit = max(maxExit, exit)
	}
	if maxExit != m.ExitCode {
		return bad()
	}
	for _, op := range m.Operations {
		if stageRank(op.Stage) < 0 || op.Attempt < 1 || op.Attempt > m.Limits.Attempts || op.FinishedAt.Before(op.StartedAt) || (op.NativeExit != nil && (*op.NativeExit < 0 || !op.Started)) || (op.Outcome != "success" && op.Outcome != "error" && op.Outcome != "transient_error") {
			return bad()
		}
	}
	return nil
}
