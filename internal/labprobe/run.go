package labprobe

import (
	"context"
	"debug/buildinfo"
	"os"
	"runtime"
	"time"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

type dependencies struct {
	run     runner
	token   tokenSource
	now     func() time.Time
	wait    func(context.Context, time.Duration) error
	prove   func(string, string, string) error
	context func(Experiment, string) (RunInfo, error)
}

func defaults() dependencies {
	return dependencies{run: execute, now: time.Now, prove: buildRevision, context: hostedRun,
		token: func(ctx context.Context) (string, error) {
			return requestToken(ctx, os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
		},
		wait: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return fail("cancelled", 2)
			case <-t.C:
				return nil
			}
		}}
}

func hostedRun(e Experiment, which string) (RunInfo, error) {
	r := RunInfo{Repository: os.Getenv("GITHUB_REPOSITORY"), Commit: os.Getenv("GITHUB_SHA"), WorkflowRef: os.Getenv("GITHUB_WORKFLOW_REF"), WorkflowSHA: os.Getenv("GITHUB_WORKFLOW_SHA"), ID: os.Getenv("GITHUB_RUN_ID"), Attempt: os.Getenv("GITHUB_RUN_ATTEMPT")}
	want := e.Repositories[which]
	if runtime.GOOS != "linux" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("GITHUB_EVENT_NAME") != "workflow_dispatch" || os.Getenv("GITHUB_REF") != want.Ref || r.Repository != want.Name ||
		!sha40.MatchString(r.Commit) || !sha40.MatchString(r.WorkflowSHA) || !decimal.MatchString(r.ID) || !decimal.MatchString(r.Attempt) ||
		r.WorkflowRef != want.Name+"/.github/workflows/ghostid-probe.yml@"+want.Ref {
		return r, fail("hosted_context_required", 2)
	}
	return r, nil
}

// Run prepares artifacts; only collect can complete the six-case live experiment.
func Run(ctx context.Context, command string, o Options) (int, error) {
	return runWith(ctx, command, o, defaults())
}

func runWith(ctx context.Context, command string, o Options, d dependencies) (int, error) {
	if o.Out == "" || o.Experiment == "" {
		return 3, fail("required_arguments", 3)
	}
	if _, err := os.Lstat(o.Out); !os.IsNotExist(err) {
		return 3, fail("output_exists", 3)
	}
	e, eb, err := loadExperiment(o.Experiment)
	if err != nil {
		return Exit(err), err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	switch command {
	case "snapshot":
		f, err := loadBundle(e, eb, o.Bundle)
		if err != nil {
			return Exit(err), err
		}
		s, files, err := captureSnapshot(ctx, o, f, d.run, d.now)
		if err != nil {
			return Exit(err), err
		}
		if o.Capture == "before" {
			first := s
			if err := d.wait(ctx, 15*time.Second); err != nil {
				return Exit(err), err
			}
			s, files, err = captureSnapshot(ctx, o, f, d.run, d.now)
			if err != nil {
				return Exit(err), err
			}
			s.Started = first.Started
			s.Readbacks = append(first.Readbacks, s.Readbacks...)
		}
		b, err := jsonBytes(s)
		if err != nil {
			return 3, err
		}
		files["snapshot.json"] = b
		files["summary.md"] = snapshotSummary(s)
		if err := publish(o.Out, files); err != nil {
			return 3, err
		}
		if s.PolicyCanonical != s.ExpectedPolicyCanonical || !settled(s) {
			return 2, fail("readback_not_expected_or_settled", 2)
		}
		return 0, nil
	case "run":
		return runProbe(ctx, o, e, eb, d)
	case "collect":
		s, err := collect(o, e, eb)
		if err != nil {
			return Exit(err), err
		}
		b, err := jsonBytes(s)
		if err != nil {
			return 3, err
		}
		if err := publish(o.Out, map[string][]byte{"experiment.json": b, "summary.md": suiteSummary(s)}); err != nil {
			return 3, err
		}
		return s.Exit, nil
	default:
		return 3, fail("unknown_command", 3)
	}
}

func runProbe(ctx context.Context, o Options, e Experiment, eb []byte, d dependencies) (code int, err error) {
	p := Probe{Version: 1, Kind: "probe", Experiment: e.ID, Target: e.Target, Attempts: []Attempt{}, Errors: []string{}, Comparison: Comparison{Status: "inconclusive", Reasons: []string{}}, Exit: 2}
	files := map[string][]byte{}
	var home string
	defer func() {
		if home != "" {
			p.Cleanup.Removed = os.RemoveAll(home) == nil
		} else {
			p.Cleanup.Removed = true
		}
		if !p.Cleanup.Removed {
			err = fail("private_cleanup_failed", 3)
		}
		if err != nil {
			p.Errors = append(p.Errors, Code(err))
			code = Exit(err)
		}
		p.Exit = code
		p.Run.Finished = d.now().UTC()
		b, e := jsonBytes(p)
		if e == nil {
			files["probe.json"] = b
			files["summary.md"] = probeSummary(p)
			e = publish(o.Out, files)
		}
		if e != nil {
			err = e
			code = 3
		}
	}()
	if !caseOK(o.Case) || o.Snapshot == "" || o.GhostID == "" || o.AWS == "" {
		return 3, fail("probe_arguments", 3)
	}
	p.Case = o.Case
	s, data, sb, err := loadSnapshot(e, eb, o.Snapshot)
	if err != nil {
		return Exit(err), err
	}
	p.Phase = s.Phase
	p.RoleID = s.Role.ID
	p.Provenance = Provenance{SnapshotHash: digest(sb), ExperimentHash: digest(eb), SourceRevision: e.Revision, Inputs: e.Inputs, AWSVersion: AWSVersion}
	if s.Capture != "before" || !settled(s) || s.PolicyCanonical != s.ExpectedPolicyCanonical || d.now().Before(s.Captured) || d.now().Sub(s.Captured) > 20*time.Minute {
		return 2, fail("snapshot_window", 2)
	}
	for name, b := range data {
		files[name] = b
	}
	files["snapshot.json"] = sb
	r, err := d.context(e, o.Case)
	if err != nil {
		return Exit(err), err
	}
	p.Run = r
	p.Run.Started = d.now().UTC()
	ghost, gh, err := executable(o.GhostID)
	if err != nil {
		return Exit(err), err
	}
	p.Provenance.GhostIDDigest = gh
	bi, e2 := buildinfo.ReadFile(ghost)
	if e2 != nil {
		return 3, fail("binary_provenance", 3)
	}
	p.Provenance.GoVersion = bi.GoVersion
	self, err := os.Executable()
	if err != nil {
		return 3, fail("probe_binary", 3)
	}
	self, ph, err := executable(self)
	if err != nil {
		return Exit(err), err
	}
	p.Provenance.ProbeDigest = ph
	if err := d.prove(ghost, "ghostid", e.Revision); err != nil {
		return Exit(err), err
	}
	if err := d.prove(self, "ghostid-probe", e.Revision); err != nil {
		return Exit(err), err
	}
	binary, ah, err := executable(o.AWS)
	if err != nil {
		return Exit(err), err
	}
	p.Provenance.AWSDigest = ah
	home, err = privateDir()
	if err != nil {
		return 3, err
	}
	if err := verifyAWS(ctx, d.run, binary, isolatedEnv(home)); err != nil {
		return Exit(err), err
	}
	result, j, t, n, err := staticCheck(ctx, d.run, ghost, home, e, data)
	if err != nil {
		return Exit(err), err
	}
	files["check.json"], files["check.txt"] = j, t
	index := 0
	if o.Case == "experimental" {
		index = 5
	}
	p.Static = &Static{CheckStatus: result.Status, Exit: n, Row: result.Candidates[index], JSONHash: digest(j), TextHash: digest(t)}
	if p.Static.Row.Approved != (o.Case == "approved") {
		return 3, fail("recorded_approval_mismatch", 3)
	}
	if p.Static.Row.Evaluation.Decision == policy.Indeterminate {
		return 2, fail("static_indeterminate", 2)
	}
	control := o.Case == "approved"
	if o.Case == "experimental" {
		if o.Control == "" {
			return 2, fail("positive_control_required", 2)
		}
		cp, _, cb, err := loadProbe(e, eb, o.Control)
		if err != nil {
			return Exit(err), err
		}
		if !positiveControl(cp, p, s, p.Run.Started) {
			return 2, fail("positive_control_invalid", 2)
		}
		h := digest(cb)
		p.Provenance.ControlHash = &h
		control = true
	}
	ids, _ := check.ParseCandidates(data["candidates.json"])
	for i := 1; i <= 3; i++ {
		if ctx.Err() != nil {
			return 2, fail("cancelled", 2)
		}
		token, err := d.token(ctx)
		if err != nil {
			return Exit(err), err
		}
		claims, err := tokenClaims(token, e, o.Case, p.Run, ids, d.now())
		if err != nil {
			return Exit(err), err
		}
		p.ClaimedToken = &claims
		if !validLifetime(claims, d.now()) {
			return 2, fail("token_lifetime", 2)
		}
		session := "g12-" + p.Phase + "-" + o.Case + "-" + digest([]byte(p.Run.Repository + p.Run.ID + "/" + p.Run.Attempt))[:12] + "-" + string(rune('0'+i))
		a := assume(ctx, d.run, binary, home, e, s, session, token, claims, d.now)
		a.Number = i
		p.Attempts = append(p.Attempts, a)
		if a.Observation != "transient_error" || i == 3 {
			break
		}
		if err := d.wait(ctx, time.Duration(i*2)*time.Second); err != nil {
			return Exit(err), err
		}
	}
	last := p.Attempts[len(p.Attempts)-1]
	p.Comparison = compare(p.Static.Row.Evaluation.Decision, last.Observation, false)
	p.Comparison.ControlsValid = control
	code = probeVerdict(p, control)
	return code, nil
}

func positiveControl(cp, probe Probe, s Snapshot, at time.Time) bool {
	return cp.Exit == 0 && cp.Case == "approved" && cp.Phase == probe.Phase && cp.Experiment == probe.Experiment && cp.RoleID == s.Role.ID && cp.Target == probe.Target &&
		cp.Provenance.SnapshotHash == probe.Provenance.SnapshotHash && cp.Provenance.Inputs == probe.Provenance.Inputs && cp.Static != nil && cp.Static.Row.Status == check.ApprovedAccess &&
		cp.Run.Finished.Before(at) && at.Sub(cp.Run.Finished) <= 20*time.Minute && len(cp.Attempts) > 0 && cp.Attempts[len(cp.Attempts)-1].Observation == "session_confirmed"
}

func settled(s Snapshot) bool {
	if s.Capture != "before" {
		return true
	}
	return len(s.Readbacks) == 2 && s.Readbacks[0].RoleID == s.Readbacks[1].RoleID && s.Readbacks[0].PolicyCanonical == s.Readbacks[1].PolicyCanonical && s.Readbacks[0].ProviderHash == s.Readbacks[1].ProviderHash
}
