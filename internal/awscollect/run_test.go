package awscollect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testAccount = "123456789012"
const testARN = "arn:aws:iam::123456789012:role/team/deployer"
const testRoleFile = "roles/8416e375d2b9e934f5b0c1f0201338bf382bb5da6e292556700db2becf6b299d/trust-policy.json"
const testProviderFile = "providers/b4e3e2aef172c1baa0b886fc4dff9dde381789df7d88447cda8a822369bfe945.json"

type simulation struct {
	policy any
	pages  []any
	page   int
	calls  [][]string
	modify func(string, int, map[string]any) capture
	counts map[string]int
}

func supportedPolicy() map[string]any {
	return map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{"Effect": "Allow", "Principal": map[string]any{"Federated": githubProvider(testAccount)}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": map[string]any{"StringEquals": map[string]any{"token.actions.githubusercontent.com:aud": "sts.amazonaws.com", "token.actions.githubusercontent.com:sub": "repo:ghostid-lab/production-deploy:ref:refs/heads/main"}}}}}
}

func listed(name string) map[string]any {
	return map[string]any{"Arn": "arn:aws:iam::123456789012:role/team/" + name, "RoleName": name, "Path": "/team/", "RoleId": "AROASYNTHETIC123456789" + name}
}

func success(v any) capture {
	b, _ := json.Marshal(v)
	return capture{out: b, exit: ptr(0), started: true}
}
func serviceError(code string) capture {
	return capture{errs: []byte(fmt.Sprintf(`{"Code":%q,"Message":"SECRET_RESPONSE_SENTINEL","RequestId":"11111111-2222-3333-4444-555555555555"}`, code)), exit: ptr(254), started: true}
}

func (s *simulation) run(_ context.Context, _ string, args, env []string, _ Limits) capture {
	s.calls = append(s.calls, append([]string(nil), args...))
	if args[0] == "--version" {
		return capture{out: []byte("aws-cli/2.37.12 synthetic\n"), exit: ptr(0), started: true}
	}
	op := args[1]
	s.counts[op]++
	m := map[string]any{}
	switch op {
	case "get-caller-identity":
		m = map[string]any{"Account": testAccount, "Arn": "arn:aws:sts::123456789012:assumed-role/reader/session", "UserId": "AROAREADER123456789:session"}
	case "list-roles":
		if s.page < len(s.pages) {
			m = s.pages[s.page].(map[string]any)
			s.page++
		} else {
			m = map[string]any{"Roles": []any{}}
		}
	case "get-role":
		name := arg(args, "--role-name")
		role := listed(name)
		role["AssumeRolePolicyDocument"] = s.policy
		role["MaxSessionDuration"] = 43200
		role["PermissionsBoundary"] = map[string]any{"anything": true}
		role["Tags"] = "not_collected"
		m = map[string]any{"Role": role, "Credentials": "SECRET_RESPONSE_SENTINEL"}
	case "get-open-id-connect-provider":
		m = map[string]any{"Url": "https://token.actions.githubusercontent.com", "ClientIDList": []any{"sts.amazonaws.com", "other-audience"}, "ThumbprintList": []any{strings.Repeat("a", 40)}}
	default:
		panic("unallowed operation")
	}
	if s.modify != nil {
		if c := s.modify(op, s.counts[op], m); c.exit != nil || c.err != nil {
			return c
		}
	}
	return success(m)
}

func arg(args []string, key string) string {
	for i, v := range args {
		if strings.HasPrefix(v, key+"=") {
			return strings.TrimPrefix(v, key+"=")
		}
		if v == key && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestLeadingDashRoleName(t *testing.T) {
	o, s, d := setup(t)
	o.Roles = []string{"arn:aws:iam::123456789012:role/team/--debug"}
	s.modify = func(op string, _ int, m map[string]any) capture {
		if op == "get-role" {
			m["Role"].(map[string]any)["RoleId"] = "AROASYNTHETIC123456789"
		}
		return capture{}
	}
	code, err := runWith(context.Background(), o, d)
	if code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if !strings.Contains(strings.Join(s.calls[2], " "), "--role-name=--debug") {
		t.Fatal("role name became a CLI flag")
	}
}

func setup(t *testing.T) (Options, *simulation, deps) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	o := Options{AWS: binary, Profile: "read only", AccountID: testAccount, Region: "us-east-1", Roles: []string{testARN}, Out: filepath.Join(t.TempDir(), "collection with spaces")}
	s := &simulation{policy: supportedPolicy(), counts: map[string]int{}}
	at := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	d := deps{s.run, func() time.Time { return at }, func(context.Context, time.Duration) error { return nil }, defaultLimits(), func(w workspace, m Manifest, f map[string][]byte) error { return w.publish(m, f) }}
	return o, s, d
}

func readManifest(t *testing.T, out string) Manifest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(out, "collection.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "SECRET_RESPONSE_SENTINEL") || strings.Contains(string(b), "read only") {
		t.Fatal("private diagnostic/profile escaped")
	}
	var m Manifest
	if json.Unmarshal(b, &m) != nil {
		t.Fatal("manifest JSON")
	}
	return m
}

func TestExplicitCollection(t *testing.T) {
	o, s, d := setup(t)
	code, err := runWith(context.Background(), o, d)
	if code != 0 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	m := readManifest(t, o.Out)
	want := Counts{RolesKnown: 1, RolesCollected: 1, RoleReadsAttempted: 1, ProvidersKnown: 1, ProvidersComplete: 1, ProviderReadsAttempted: 1, CLIAttempts: 5, CLIStarts: 5, ResponseBytes: m.Counts.ResponseBytes}
	if !reflect.DeepEqual(*m.Counts, want) || m.Status != "complete" || m.AnalysisPerformed || !m.Authentication.FinalVerified || m.Enumeration.Complete != nil || *m.Enumeration.ScopeTotal != 1 || m.Roles[0].Policy.File != testRoleFile || m.Providers[0].Artifact.File != testProviderFile || s.counts["list-roles"] != 0 {
		t.Fatalf("%+v", m)
	}
	if !reflect.DeepEqual(m.Providers[0].ReferencedBy, []Reference{{testARN, "/Statement/0/Principal/Federated"}}) {
		t.Fatal("provider pointer")
	}
	for _, args := range s.calls[1:] {
		if arg(args, "--profile") != "read only" || arg(args, "--region") != "us-east-1" || arg(args, "--output") != "json" || arg(args, "--cli-error-format") != "json" || arg(args, "--endpoint-url") == "" || arg(args, "--color") != "off" || strings.Contains(strings.Join(args, " "), "--no-sign-request") {
			t.Fatal("authentication/endpoint arguments")
		}
	}
	if arg(s.calls[2], "--role-name") != "deployer" {
		t.Fatal("path used as RoleName")
	}
}

func TestPagination(t *testing.T) {
	o, s, d := setup(t)
	o.Roles = nil
	o.PathPrefix = "/team/"
	s.pages = []any{map[string]any{"Roles": []any{}, "NextToken": "opaque+first"}, map[string]any{"Roles": []any{listed("z"), listed("deployer")}, "NextToken": "opaque-second"}, map[string]any{"Roles": []any{listed("a")}}}
	code, err := runWith(context.Background(), o, d)
	if code != 0 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	m := readManifest(t, o.Out)
	got := []string{}
	for _, r := range m.Roles {
		got = append(got, r.ARN)
	}
	want := []string{"arn:aws:iam::123456789012:role/team/a", testARN, "arn:aws:iam::123456789012:role/team/z"}
	if !reflect.DeepEqual(got, want) || *m.Enumeration.ScopeTotal != 3 || !*m.Enumeration.Complete || m.Enumeration.WindowsCompleted != 3 || s.counts["get-open-id-connect-provider"] != 1 || arg(s.calls[3], "--starting-token") != "opaque+first" || arg(s.calls[4], "--starting-token") != "opaque-second" {
		t.Fatalf("%+v %v", m.Enumeration, got)
	}
	for _, a := range s.calls {
		if len(a) > 1 && a[1] == "list-roles" && (arg(a, "--page-size") != "25" || arg(a, "--max-items") != "25" || arg(a, "--marker") != "") {
			t.Fatal("mixed pagination")
		}
	}
}

func TestEnumerationFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		later map[string]any
		want  int
	}{{"empty_continuation", map[string]any{"Roles": []any{}, "NextToken": "first"}, 3}, {"empty_token", map[string]any{"Roles": []any{}, "NextToken": ""}, 3}, {"null_token", map[string]any{"Roles": []any{}, "NextToken": nil}, 3}, {"service_marker", map[string]any{"Roles": []any{}, "Marker": "m"}, 3}, {"duplicate", map[string]any{"Roles": []any{listed("deployer")}}, 3}, {"role_cap", map[string]any{"Roles": []any{listed("another")}}, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			o, s, d := setup(t)
			o.Roles = nil
			o.PathPrefix = "/team/"
			s.pages = []any{map[string]any{"Roles": []any{listed("deployer")}, "NextToken": "first"}, tc.later}
			if tc.name == "role_cap" {
				d.limits.Roles = 1
			}
			code, _ := runWith(context.Background(), o, d)
			m := readManifest(t, o.Out)
			if code != tc.want || m.Enumeration.ScopeTotal != nil || !m.Enumeration.MayHaveUnseen || *m.Enumeration.Complete || m.Counts.RolesCollected != 1 || m.Roles[0].Policy == nil {
				t.Fatalf("%d %+v", code, m)
			}
		})
	}
	for _, denied := range []bool{false, true} {
		o, s, d := setup(t)
		o.Roles = nil
		o.PathPrefix = "/"
		if denied {
			s.modify = func(op string, _ int, _ map[string]any) capture {
				if op == "list-roles" {
					return serviceError("AccessDenied")
				}
				return capture{}
			}
		}
		code, _ := runWith(context.Background(), o, d)
		m := readManifest(t, o.Out)
		if denied {
			if code != 2 || m.Enumeration.ScopeTotal != nil || *m.Enumeration.Complete {
				t.Fatal("failed empty enumeration called complete")
			}
		} else if code != 0 || *m.Enumeration.ScopeTotal != 0 || !*m.Enumeration.Complete {
			t.Fatal("empty exhausted prefix")
		}
	}
}

func TestPartialAndProtocolResults(t *testing.T) {
	for _, tc := range []struct {
		name, op, service string
		exit              int
	}{{"missing_role", "get-role", "NoSuchEntity", 2}, {"denied_provider", "get-open-id-connect-provider", "AccessDenied", 2}, {"expired", "get-role", "ExpiredToken", 3}, {"unknown_error", "get-open-id-connect-provider", "SECRET_CODE_SENTINEL", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			o, s, d := setup(t)
			s.modify = func(op string, _ int, _ map[string]any) capture {
				if op == tc.op {
					return serviceError(tc.service)
				}
				return capture{}
			}
			code, _ := runWith(context.Background(), o, d)
			m := readManifest(t, o.Out)
			if code != tc.exit || len(m.Issues) == 0 || s.counts[tc.op] != 1 || !m.Authentication.FinalVerified {
				t.Fatalf("%d %+v", code, m)
			}
			if tc.op == "get-open-id-connect-provider" && m.Counts.RolesCollected != 1 {
				t.Fatal("provider failure dropped policy")
			}
		})
	}
	o, s, d := setup(t)
	o.Roles = []string{testARN, "arn:aws:iam::123456789012:role/team/z"}
	s.modify = func(op string, n int, _ map[string]any) capture {
		if op == "get-role" && n == 2 {
			return capture{out: []byte(`{"Role":`), exit: ptr(0), started: true}
		}
		return capture{}
	}
	code, _ := runWith(context.Background(), o, d)
	m := readManifest(t, o.Out)
	if code != 3 || m.Counts.RolesCollected != 1 || m.Counts.RolesFailed != 1 || m.Roles[0].Policy == nil || m.Roles[1].Policy != nil {
		t.Fatal("later protocol failure lost prior policy")
	}
}

func TestAccountAndResourceBinding(t *testing.T) {
	for _, scenario := range []string{"initial", "closing", "role_account", "requested", "prefix", "name"} {
		t.Run(scenario, func(t *testing.T) {
			o, s, d := setup(t)
			if scenario == "prefix" {
				o.Roles = nil
				o.PathPrefix = "/other/"
				s.pages = []any{map[string]any{"Roles": []any{listed("deployer")}}}
			}
			s.modify = func(op string, n int, m map[string]any) capture {
				if op == "get-caller-identity" && ((scenario == "initial" && n == 1) || (scenario == "closing" && n == 2)) {
					m["Account"] = "999999999999"
					m["Arn"] = "arn:aws:iam::999999999999:user/reader"
				}
				if op == "get-role" {
					r := m["Role"].(map[string]any)
					switch scenario {
					case "role_account":
						r["Arn"] = "arn:aws:iam::999999999999:role/team/deployer"
					case "requested":
						r["Arn"] = "arn:aws:iam::123456789012:role/team/other"
						r["RoleName"] = "other"
					case "name":
						r["RoleName"] = "other"
					}
				}
				return capture{}
			}
			code, _ := runWith(context.Background(), o, d)
			m := readManifest(t, o.Out)
			if code != 3 || m.Counts != nil || len(m.Roles) != 0 || len(m.Providers) != 0 {
				t.Fatal("binding failure retained resource bundle")
			}
			entries, _ := os.ReadDir(o.Out)
			if len(entries) != 1 || entries[0].Name() != "collection.json" {
				t.Fatal("binding failure published files")
			}
			if scenario == "initial" && s.counts["get-role"] != 0 {
				t.Fatal("IAM started before account verification")
			}
		})
	}
}

func TestDriftRetryAndPreservation(t *testing.T) {
	o, s, d := setup(t)
	o.Roles = nil
	o.PathPrefix = "/team/"
	s.pages = []any{map[string]any{"Roles": []any{listed("deployer")}}}
	s.modify = func(op string, _ int, m map[string]any) capture {
		if op == "get-role" {
			m["Role"].(map[string]any)["RoleId"] = "AROAREPLACEMENT123456789"
		}
		return capture{}
	}
	code, _ := runWith(context.Background(), o, d)
	m := readManifest(t, o.Out)
	if code != 2 || m.Roles[0].Listed.RoleID == m.Roles[0].Observed.RoleID || m.Roles[0].Policy != nil {
		t.Fatal("recreated role promoted")
	}
	o, s, d = setup(t)
	s.modify = func(op string, n int, m map[string]any) capture {
		if op == "get-role" && n < 3 {
			return serviceError("Throttling")
		}
		if op == "get-caller-identity" && n == 2 {
			m["Arn"] = "arn:aws:sts::123456789012:assumed-role/reader/renewed"
			m["UserId"] = "AROAREADER123456789:renewed"
		}
		return capture{}
	}
	code, _ = runWith(context.Background(), o, d)
	m = readManifest(t, o.Out)
	if code != 0 || len(m.Issues) != 0 || m.Counts.RoleReadsAttempted != 1 || m.Counts.CLIAttempts != 7 || s.counts["get-role"] != 3 {
		t.Fatal("recovered retry became an unresolved issue")
	}
	o, s, d = setup(t)
	p := supportedPolicy()
	p["Statement"].([]any)[0].(map[string]any)["Condition"] = map[string]any{"StringNotLike": map[string]any{"non-Github": "%3A+é"}}
	p["Statement"] = append(p["Statement"].([]any), map[string]any{"Principal": map[string]any{"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"})
	s.policy = p
	code, _ = runWith(context.Background(), o, d)
	m = readManifest(t, o.Out)
	b, _ := os.ReadFile(filepath.Join(o.Out, filepath.FromSlash(m.Roles[0].Policy.File)))
	got, _ := object(b)
	if code != 0 || !reflect.DeepEqual(got, p) {
		t.Fatal("unsupported/mixed policy filtered")
	}
}

func TestLimitsAndCancellation(t *testing.T) {
	for _, mode := range []string{"windows", "artifacts", "responses", "cancel", "missing_provider_fields", "opaque", "missing_policy"} {
		t.Run(mode, func(t *testing.T) {
			o, s, d := setup(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := 2
			switch mode {
			case "windows":
				o.Roles = nil
				o.PathPrefix = "/team/"
				d.limits.Windows = 1
				s.pages = []any{map[string]any{"Roles": []any{listed("deployer")}, "NextToken": "more"}}
			case "artifacts":
				d.limits.ArtifactBytes = d.limits.StdoutBytes + 10
			case "responses":
				d.limits.ResponseBytes = d.limits.StdoutBytes + d.limits.StderrBytes + 100
			case "cancel":
				want = 3
				s.modify = func(op string, _ int, _ map[string]any) capture {
					if op == "get-role" {
						cancel()
					}
					return capture{}
				}
			case "missing_provider_fields":
				s.modify = func(op string, _ int, m map[string]any) capture {
					if op == "get-open-id-connect-provider" {
						delete(m, "ThumbprintList")
					}
					return capture{}
				}
			case "opaque":
				s.policy = map[string]any{"Statement": []any{true}}
			case "missing_policy":
				s.modify = func(op string, _ int, m map[string]any) capture {
					if op == "get-role" {
						delete(m["Role"].(map[string]any), "AssumeRolePolicyDocument")
					}
					return capture{}
				}
			}
			code, _ := runWith(ctx, o, d)
			m := readManifest(t, o.Out)
			if code != want || m.Status == "complete" {
				t.Fatalf("%d %+v", code, m)
			}
		})
	}
}

func TestRepeatedCollection(t *testing.T) {
	var before []byte
	for i := 0; i < 50; i++ {
		o, _, d := setup(t)
		if code, err := runWith(context.Background(), o, d); code != 0 || err != nil {
			t.Fatal(code, err)
		}
		b, _ := os.ReadFile(filepath.Join(o.Out, "collection.json"))
		if i == 0 {
			before = b
		} else if !reflect.DeepEqual(before, b) {
			t.Fatal("nondeterministic manifest")
		}
	}
}
