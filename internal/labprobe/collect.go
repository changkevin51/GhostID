package labprobe

import (
	"io/fs"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/changkevin51/ghostid/internal/check"
)

func loadProbe(e Experiment, eb []byte, root string) (Probe, Snapshot, []byte, error) {
	var p Probe
	b, err := read(filepath.Join(root, "probe.json"))
	if err != nil {
		return p, Snapshot{}, nil, err
	}
	if err := strict(b, &p); err != nil {
		return p, Snapshot{}, nil, err
	}
	if p.Version != 1 || p.Kind != "probe" || p.Experiment != e.ID || !phaseOK(p.Phase) || !caseOK(p.Case) || p.Target != e.Target ||
		p.Exit < 0 || p.Exit > 3 || p.Provenance.ExperimentHash != digest(eb) || p.Provenance.SourceRevision != e.Revision ||
		p.Provenance.Inputs != e.Inputs || p.Provenance.AWSVersion != AWSVersion || !strings.HasPrefix(p.Provenance.GoVersion, "go1.") || !hex64.MatchString(p.Provenance.GhostIDDigest) ||
		!hex64.MatchString(p.Provenance.ProbeDigest) || !hex64.MatchString(p.Provenance.AWSDigest) {
		return p, Snapshot{}, nil, fail("probe_provenance", 3)
	}
	s, files, sb, err := loadSnapshot(e, eb, root)
	if err != nil {
		return p, s, nil, err
	}
	if s.Capture != "before" || s.Phase != p.Phase || p.Provenance.SnapshotHash != digest(sb) || p.RoleID != s.Role.ID ||
		p.Run.Started.Before(s.Captured) || p.Run.Finished.Before(p.Run.Started) || p.Run.Finished.Sub(s.Captured) > 20*time.Minute {
		return p, s, nil, fail("probe_snapshot_alignment", 2)
	}
	r := e.Repositories[p.Case]
	if p.Run.Repository != r.Name || !sha40.MatchString(p.Run.Commit) || !sha40.MatchString(p.Run.WorkflowSHA) || !decimal.MatchString(p.Run.ID) || !decimal.MatchString(p.Run.Attempt) ||
		p.Run.WorkflowRef != r.Name+"/.github/workflows/ghostid-probe.yml@"+r.Ref {
		return p, s, nil, fail("probe_run_context", 3)
	}
	if p.Static == nil || p.ClaimedToken == nil || len(p.Attempts) == 0 || len(p.Attempts) > 3 {
		return p, s, nil, fail("probe_incomplete", 2)
	}
	j, err := read(filepath.Join(root, "check.json"))
	if err != nil {
		return p, s, nil, err
	}
	t, err := read(filepath.Join(root, "check.txt"))
	if err != nil {
		return p, s, nil, err
	}
	if digest(j) != p.Static.JSONHash || digest(t) != p.Static.TextHash {
		return p, s, nil, fail("probe_static_hash", 3)
	}
	var cr check.Result
	if err := strict(j, &cr); err != nil {
		return p, s, nil, err
	}
	ids, _ := check.ParseCandidates(files["candidates.json"])
	if err := validateCheck(cr, ids, e, p.Static.Exit); err != nil {
		return p, s, nil, err
	}
	if err := validateText(cr, files["policy.json"], t); err != nil {
		return p, s, nil, err
	}
	index := 0
	if p.Case == "experimental" {
		index = 5
	}
	if p.Static.CheckStatus != cr.Status || !reflect.DeepEqual(p.Static.Row, cr.Candidates[index]) || p.Static.Row.Approved != (p.Case == "approved") {
		return p, s, nil, fail("probe_static_alignment", 3)
	}
	c := p.ClaimedToken
	if c.Issuer != issuer || c.Audience != audience || c.Subject != p.Static.Row.Identity.Sub || c.Repository != r.Name || c.RepositoryID != r.ID || c.OwnerID != r.OwnerID || c.Ref != r.Ref ||
		c.Owner != strings.Split(r.Name, "/")[0] || c.Event != "workflow_dispatch" || c.SHA != p.Run.Commit || c.WorkflowRef != p.Run.WorkflowRef || c.WorkflowSHA != p.Run.WorkflowSHA || c.RunID != p.Run.ID || c.RunAttempt != p.Run.Attempt {
		return p, s, nil, fail("probe_claim_alignment", 3)
	}
	for i, a := range p.Attempts {
		if err := validateAttempt(e, p, a, i+1); err != nil {
			return p, s, nil, err
		}
		if i > 0 && !p.Attempts[i-1].Finished.Before(a.Started) {
			return p, s, nil, fail("probe_attempt_order", 3)
		}
	}
	last := p.Attempts[len(p.Attempts)-1]
	if c.Issued != *last.TokenIssued || c.Expires != *last.TokenExpires {
		return p, s, nil, fail("probe_claim_timing", 3)
	}
	if p.Comparison.Status != "pending_phase_validation" && p.Comparison.Status != "discrepancy" && p.Comparison.Status != "inconclusive" {
		return p, s, nil, fail("probe_comparison_enum", 3)
	}
	if p.Provenance.ControlHash != nil && !hex64.MatchString(*p.Provenance.ControlHash) {
		return p, s, nil, fail("probe_control_hash", 3)
	}
	expectedExit := probeVerdict(p, p.Case == "approved" || p.Provenance.ControlHash != nil)
	if !p.Cleanup.Removed {
		expectedExit = 3
	}
	if p.Exit != expectedExit && !(len(p.Errors) > 0 && p.Exit >= 2 && p.Exit >= expectedExit) {
		return p, s, nil, fail("probe_exit_inconsistent", 3)
	}
	return p, s, b, nil
}

func validateAttempt(e Experiment, p Probe, a Attempt, number int) error {
	if a.CredentialsIssued != (a.CredentialExpiration != nil) {
		return fail("probe_credential_expiration", 3)
	}
	if a.CredentialExpiration != nil && (a.CredentialExpiration.Before(a.Started.Add(30*time.Second)) || a.CredentialExpiration.After(a.Finished.Add(960*time.Second))) {
		return fail("probe_credential_expiration", 3)
	}
	if a.Number != number || a.Endpoint != stsEndpoint(e) || !label.MatchString(a.Session) || a.Started.Before(p.Run.Started) || a.Finished.Before(a.Started) || a.Finished.After(p.Run.Finished) ||
		a.TokenIssued == nil || a.TokenExpires == nil || *a.TokenIssued > a.Started.Unix()+60 || *a.TokenIssued < a.Started.Unix()-120 || *a.TokenExpires < a.Started.Unix()+30 {
		return fail("probe_attempt_timing", 3)
	}
	if a.AssumeExit != nil && (*a.AssumeExit < 0 || *a.AssumeExit > 255) || a.IdentityExit != nil && (*a.IdentityExit < 0 || *a.IdentityExit > 255) {
		return fail("probe_native_exit", 3)
	}
	if a.RequestID != nil && !requestIDPattern.MatchString(*a.RequestID) {
		return fail("probe_request_id", 3)
	}
	switch a.Observation {
	case "session_confirmed":
		if a.AssumeExit == nil || *a.AssumeExit != 0 || a.IdentityExit == nil || *a.IdentityExit != 0 || !a.CredentialsIssued || a.Identity == nil ||
			a.Identity.Account != e.Target.Account || a.Identity.Arn != sessionARN(e, a.Session) || a.Identity.UserID != p.RoleID+":"+a.Session ||
			a.Identity.Expiration.Before(a.Started.Add(30*time.Second)) || a.Identity.Expiration.After(a.Finished.Add(960*time.Second)) || a.ServiceCode != nil {
			return fail("probe_identity_confirmation", 3)
		}
	case "authorization_denied", "token_provider_error", "configuration_error":
		if a.ServiceCode == nil || a.AssumeExit == nil || *a.AssumeExit == 0 || a.CredentialsIssued || a.Identity != nil || a.IdentityExit != nil {
			return fail("probe_error_observation", 3)
		}
		if a.Observation == "authorization_denied" && *a.ServiceCode != "AccessDenied" {
			return fail("probe_denial_code", 3)
		}
	case "transient_error":
		if a.CredentialsIssued || a.Identity != nil || a.IdentityExit != nil {
			return fail("probe_error_observation", 3)
		}
	case "credentials_unconfirmed":
		if !a.CredentialsIssued || a.AssumeExit == nil || *a.AssumeExit != 0 || a.Identity != nil {
			return fail("probe_unconfirmed_observation", 3)
		}
	case "protocol_error":
		if a.Identity != nil {
			return fail("probe_protocol_observation", 3)
		}
	default:
		return fail("probe_observation_enum", 3)
	}
	return nil
}

func collect(o Options, e Experiment, eb []byte) (Suite, error) {
	s := Suite{Version: 1, Kind: "experiment", Experiment: e.ID, Status: "incomplete", Completion: "implementation_ready", Counts: Counts{Required: 6}, Cases: []CaseResult{}, Snapshots: []Hash{}, Cleanup: "not_recorded", Errors: []string{}, Exit: 2}
	paths := []string{}
	err := filepath.WalkDir(o.Runs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return fail("runs_unavailable", 3)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fail("runs_symlink", 3)
		}
		if !d.IsDir() && d.Name() == "probe.json" {
			paths = append(paths, path)
			if len(paths) > 30 {
				return fail("too_many_reports", 3)
			}
		}
		return nil
	})
	if err != nil {
		return s, err
	}
	sort.Strings(paths)
	groups := map[string][]Probe{}
	hashes := map[string][]Hash{}
	all := map[string]Probe{}
	for _, path := range paths {
		p, _, b, err := loadProbe(e, eb, filepath.Dir(path))
		if err != nil {
			s.Errors = append(s.Errors, Code(err))
			s.Exit = max(s.Exit, Exit(err))
			continue
		}
		key := p.Phase + "/" + p.Case
		h := digest(b)
		if _, dup := all[h]; dup {
			s.Errors = append(s.Errors, "duplicate_report")
			s.Exit = 3
			continue
		}
		for _, prior := range groups[key] {
			if prior.Run.Repository == p.Run.Repository && prior.Run.ID == p.Run.ID && prior.Run.Attempt == p.Run.Attempt {
				s.Errors = append(s.Errors, "duplicate_run")
				s.Exit = 3
			}
		}
		groups[key] = append(groups[key], p)
		all[h] = p
		rel, _ := filepath.Rel(o.Runs, path)
		hashes[key] = append(hashes[key], Hash{filepath.ToSlash(rel), h})
	}
	var previousAfter time.Time
	var baseRole *Role
	var baseProvider *Provider
	allQualified := len(s.Errors) == 0
	for _, phase := range []string{"narrow", "broad", "corrected"} {
		before, _, bb, be := loadSnapshot(e, eb, filepath.Join(o.Snapshots, phase, "before"))
		after, _, ab, ae := loadSnapshot(e, eb, filepath.Join(o.Snapshots, phase, "after"))
		qualified := be == nil && ae == nil && before.Capture == "before" && after.Capture == "after" && before.Phase == phase && after.Phase == phase && settled(before) &&
			before.PolicyCanonical == before.ExpectedPolicyCanonical && after.PolicyCanonical == after.ExpectedPolicyCanonical &&
			reflect.DeepEqual(before.Role, after.Role) && reflect.DeepEqual(before.Provider, after.Provider) && before.PolicyCanonical == after.PolicyCanonical &&
			after.Started.After(before.Captured) && after.Captured.Sub(before.Captured) <= 20*time.Minute && !before.Started.Before(previousAfter)
		if be == nil {
			s.Snapshots = append(s.Snapshots, Hash{phase + "/before/snapshot.json", digest(bb)})
		}
		if ae == nil {
			s.Snapshots = append(s.Snapshots, Hash{phase + "/after/snapshot.json", digest(ab)})
			previousAfter = after.Captured
		}
		if qualified {
			if baseRole == nil {
				role, provider := before.Role, before.Provider
				baseRole = &role
				baseProvider = &provider
			} else if !reflect.DeepEqual(*baseRole, before.Role) || !reflect.DeepEqual(*baseProvider, before.Provider) {
				qualified = false
			}
		}
		if !qualified {
			allQualified = false
			s.Errors = append(s.Errors, phase+"_provenance_incomplete_or_drift")
		}
		for _, which := range []string{"approved", "experimental"} {
			key := phase + "/" + which
			reports := groups[key]
			row := CaseResult{Phase: phase, Case: which, Reports: hashes[key], Comparison: Comparison{Status: "inconclusive", Reasons: []string{}}}
			if row.Reports == nil {
				row.Reports = []Hash{}
			}
			if len(reports) == 0 {
				s.Counts.NotRun++
				row.Comparison.Reasons = append(row.Comparison.Reasons, "case_not_run")
				s.Cases = append(s.Cases, row)
				allQualified = false
				continue
			}
			s.Counts.Observed++
			caseQualified := qualified
			outcome := ""
			caseExit := 0
			for _, p := range reports {
				valid := qualified && p.Provenance.SnapshotHash == digest(bb) && !p.Run.Started.Before(before.Captured) && !p.Run.Finished.After(after.Started)
				control := which == "approved"
				if which == "experimental" && p.Provenance.ControlHash != nil {
					cp, ok := all[*p.Provenance.ControlHash]
					control = ok && positiveControl(cp, p, before, p.Run.Started) && !cp.Run.Finished.After(after.Started)
				}
				valid = valid && control
				caseQualified = caseQualified && valid
				caseExit = max(caseExit, p.Exit)
				for i, a := range p.Attempts {
					if a.CredentialExpiration != nil {
						if s.SessionsExpire == nil || a.CredentialExpiration.After(*s.SessionsExpire) {
							v := *a.CredentialExpiration
							s.SessionsExpire = &v
						}
					}
					if a.Observation == "session_confirmed" && !p.Static.Row.Approved {
						row.OutsideContract = true
					}
					cmp := compare(p.Static.Row.Evaluation.Decision, a.Observation, valid)
					if cmp.Status == "discrepancy" {
						outcome = "discrepancy"
					}
					if i == len(p.Attempts)-1 && outcome != "discrepancy" {
						outcome = cmp.Status
					}
				}
			}
			row.Comparison = Comparison{Status: outcome, ControlsValid: caseQualified, ProvenanceValid: caseQualified, Reasons: []string{}}
			if !caseQualified {
				row.Comparison.Status = "inconclusive"
				row.Comparison.Reasons = append(row.Comparison.Reasons, "phase_or_control_unqualified")
			}
			if row.OutsideContract {
				s.Counts.OutsideContract++
			}
			switch row.Comparison.Status {
			case "admission_agreement", "nonadmission_consistent":
				s.Counts.Agreements++
			case "discrepancy":
				s.Counts.Discrepancies++
			default:
				s.Counts.Inconclusive++
				allQualified = false
			}
			if caseExit >= 2 {
				s.Exit = max(s.Exit, caseExit)
				allQualified = false
			}
			s.Cases = append(s.Cases, row)
		}
	}
	cleanup, _, cb, err := loadSnapshot(e, eb, o.Cleanup)
	if err == nil && cleanup.Capture == "cleanup" && cleanup.Phase == "narrow" && !cleanup.Started.Before(previousAfter) && baseRole != nil &&
		reflect.DeepEqual(*baseRole, cleanup.Role) && reflect.DeepEqual(*baseProvider, cleanup.Provider) {
		// Anchor cleanup to the actual narrow phase, not a self-declared hash.
		narrow, _, _, err := loadSnapshot(e, eb, filepath.Join(o.Snapshots, "narrow", "before"))
		if err == nil && cleanup.PolicyCanonical == narrow.PolicyCanonical {
			s.Cleanup = "restored_narrow"
			s.Snapshots = append(s.Snapshots, Hash{"cleanup/snapshot.json", digest(cb)})
		}
	}
	if s.Cleanup != "restored_narrow" {
		allQualified = false
		s.Errors = append(s.Errors, "cleanup_not_verified")
	}
	if s.Exit < 3 {
		s.Exit = 2
		if allQualified && s.Counts.Inconclusive == 0 && s.Counts.NotRun == 0 {
			s.Exit = 0
			s.Completion = "live_verified"
			s.Status = "matched_expectations"
			if s.Counts.Discrepancies > 0 {
				s.Exit = 1
				s.Status = "discrepancy"
				s.Completion = "implementation_ready"
			}
		}
	} else {
		s.Status = "collection_error"
	}
	return s, nil
}
