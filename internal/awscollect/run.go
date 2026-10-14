package awscollect

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

type deps struct {
	run     runner
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	limits  Limits
	publish func(workspace, Manifest, map[string][]byte) error
}

type engine struct {
	o                            Options
	d                            deps
	m                            Manifest
	binary                       string
	env                          []string
	files                        map[string][]byte
	responseBytes, artifactBytes int
	stopped, invalidated         bool
}

func Run(ctx context.Context, o Options) (int, error) {
	return runWith(ctx, o, deps{execute, time.Now, wait, defaultLimits(), func(w workspace, m Manifest, files map[string][]byte) error { return w.publish(m, files) }})
}

func collectorInfo() Collector {
	c := Collector{Name: "ghostid-aws", Version: "(devel)", GoVersion: runtime.Version()}
	if b, ok := debug.ReadBuildInfo(); ok {
		if b.Main.Version != "" {
			c.Version = b.Main.Version
		}
		for _, setting := range b.Settings {
			if setting.Key == "vcs.revision" && revisionPattern.MatchString(setting.Value) {
				c.Revision = ptr(setting.Value)
			}
			if setting.Key == "vcs.modified" && (setting.Value == "true" || setting.Value == "false") {
				c.Modified = ptr(setting.Value == "true")
			}
		}
	}
	return c
}

func runWith(ctx context.Context, o Options, d deps) (int, error) {
	o, err := validateOptions(o)
	if err != nil {
		return 3, err
	}
	binary, hash, err := executable(o.AWS)
	if err != nil {
		return 3, err
	}
	w, err := prepare(o.Out)
	if err != nil {
		return 3, err
	}
	defer w.close()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(d.limits.OverallSeconds)*time.Second)
	defer cancel()
	w.ctx = ctx
	work, stopWork := context.WithTimeout(ctx, time.Duration(d.limits.OverallSeconds-d.limits.ClosingSeconds)*time.Second)
	defer stopWork()
	e := engine{o: o, d: d, binary: binary, env: profileEnv(os.Environ(), w.scratch), files: map[string][]byte{}}
	e.m = Manifest{Version: 1, Status: "complete", Account: Account{Declared: o.AccountID}, Region: o.Region, Authentication: Authentication{Source: "named_profile"}, Tools: Tools{Collector: collectorInfo(), AWSCLI: Tool{AWSVersion, hash}}, Selection: Selection{Mode: "roles", RoleARNs: []string{}}, ProviderScope: "exact_referenced_same_account_canonical_github", StartedAt: d.now().UTC(), Limits: d.limits, Roles: []Role{}, Providers: []Provider{}, Operations: []Operation{}, Issues: []Issue{}}
	version := d.run(work, binary, []string{"--version"}, e.env, d.limits)
	valid := version.err == nil && version.exit != nil && *version.exit == 0 && len(version.errs) == 0 && strings.HasPrefix(strings.TrimSpace(string(version.out)), "aws-cli/"+AWSVersion+" ")
	e.responseBytes = len(version.out) + len(version.errs)
	clear(version.out)
	clear(version.errs)
	if !valid {
		return 3, fail("aws_version", 3)
	}
	e.m.Operations = append(e.m.Operations, Operation{Stage: "preflight", Operation: "version", Attempt: 1, StartedAt: e.m.StartedAt, FinishedAt: d.now().UTC(), Started: version.started, NativeExit: version.exit, Outcome: "success"})
	if o.PathPrefix != "" {
		e.m.Selection.Mode, e.m.Selection.PathPrefix = "path_prefix", ptr(o.PathPrefix)
		e.m.Enumeration = Enumeration{Required: true, Complete: ptr(false), MayHaveUnseen: true}
	} else {
		e.m.Selection.RoleARNs = append(e.m.Selection.RoleARNs, o.Roles...)
		e.m.Enumeration.ScopeTotal = ptr(len(o.Roles))
		for _, arn := range o.Roles {
			e.m.Roles = append(e.m.Roles, Role{ARN: arn, RequestedARN: ptr(arn), Status: "not_attempted", ProviderScan: emptyScan()})
		}
	}
	m, err := e.call(work, "auth_before", "sts", "get-caller-identity", nil, nil)
	if err == nil {
		e.m.Authentication.Before, err = caller(m, o.AccountID, d.now().UTC())
		if e.m.Authentication.Before != nil {
			e.m.Account.Before = ptr(e.m.Authentication.Before.Account)
		}
	}
	if err != nil {
		f := faultOf(err)
		f.exit = 3
		e.add("auth_before", "get-caller-identity", nil, nil, f)
		e.invalidated, e.stopped = true, true
	} else {
		if o.PathPrefix != "" {
			e.enumerate(work)
		}
		sort.Slice(e.m.Roles, func(i, j int) bool { return e.m.Roles[i].ARN < e.m.Roles[j].ARN })
		for i := range e.m.Roles {
			if e.stopped || work.Err() != nil {
				break
			}
			e.readRole(work, i)
		}
		for i := range e.m.Providers {
			if e.stopped || work.Err() != nil {
				break
			}
			e.readProvider(work, i)
		}
		if work.Err() != nil {
			e.add("roles", "collection", nil, nil, fail("work_deadline", 2))
		}
		if ctx.Err() != nil {
			e.add("auth_after", "get-caller-identity", nil, nil, fail("collection_interrupted", 3))
		} else {
			m, err = e.call(ctx, "auth_after", "sts", "get-caller-identity", nil, nil)
			if err == nil {
				e.m.Authentication.After, err = caller(m, o.AccountID, d.now().UTC())
				if e.m.Authentication.After != nil {
					e.m.Account.After = ptr(e.m.Authentication.After.Account)
				}
			}
			if err != nil {
				f := faultOf(err)
				f.exit = 3
				e.add("auth_after", "get-caller-identity", nil, nil, f)
			} else {
				e.m.Authentication.FinalVerified = true
			}
		}
	}
	e.finish()
	if err := d.publish(w, e.m, e.files); err != nil {
		return 3, err
	}
	if e.m.ExitCode != 0 {
		return e.m.ExitCode, fail("collection_"+e.m.Status, e.m.ExitCode)
	}
	return 0, nil
}

func (e *engine) store(name string, b []byte) bool {
	if _, exists := e.files[name]; exists || len(b) > e.m.Limits.ArtifactBytes-e.m.Limits.StdoutBytes-e.artifactBytes {
		return false
	}
	e.files[name] = b
	e.artifactBytes += len(b)
	return true
}

func (e *engine) add(stage, operation string, entity *string, window *int, err error) {
	f := faultOf(err)
	severity := "incomplete"
	if f.exit == 3 {
		severity = "error"
	}
	if f.binding {
		severity = "binding"
		e.invalidated = true
	}
	if f.auth || f.binding || f.code == "response_limit" || f.code == "collection_stopped" || f.code == "process_start_or_signal" {
		e.stopped = true
	}
	var attempt *int
	if len(e.m.Operations) > 0 {
		last := e.m.Operations[len(e.m.Operations)-1]
		if last.Stage == stage && last.Operation == operation {
			attempt = ptr(last.Attempt)
		}
	}
	e.m.Issues = append(e.m.Issues, Issue{stage, operation, entity, window, attempt, f.code, severity, f.service, f.request})
	if f.exit > e.m.ExitCode {
		e.m.ExitCode = f.exit
	}
}

func (e *engine) finish() {
	if e.invalidated {
		e.files = map[string][]byte{}
		e.m.Roles, e.m.Providers = []Role{}, []Provider{}
		if e.m.Enumeration.Required {
			e.m.Enumeration.Complete, e.m.Enumeration.ScopeTotal, e.m.Enumeration.MayHaveUnseen = ptr(false), nil, true
		}
	} else {
		counts, _ := count(e.m)
		counts.ResponseBytes = e.responseBytes
		e.m.Counts = &counts
	}
	e.m.Enumeration.KnownRoles = len(e.m.Roles)
	switch e.m.ExitCode {
	case 0:
		e.m.Status = "complete"
	case 2:
		e.m.Status = "partial"
	default:
		e.m.Status, e.m.ExitCode = "error", 3
	}
	e.m.FinishedAt = e.d.now().UTC()
	sort.SliceStable(e.m.Issues, func(i, j int) bool {
		a, b := e.m.Issues[i], e.m.Issues[j]
		if stageRank(a.Stage) != stageRank(b.Stage) {
			return stageRank(a.Stage) < stageRank(b.Stage)
		}
		if value(a.EntityARN) != value(b.EntityARN) {
			return value(a.EntityARN) < value(b.EntityARN)
		}
		if number(a.Window) != number(b.Window) {
			return number(a.Window) < number(b.Window)
		}
		if number(a.Attempt) != number(b.Attempt) {
			return number(a.Attempt) < number(b.Attempt)
		}
		return a.Code < b.Code
	})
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
func stageRank(s string) int {
	for i, stage := range []string{"preflight", "auth_before", "enumeration", "roles", "providers", "auth_after", "publication"} {
		if s == stage {
			return i
		}
	}
	return -1
}
