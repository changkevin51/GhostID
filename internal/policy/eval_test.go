package policy

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	P  = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	A  = "sts.amazonaws.com"
	S  = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	KA = "token.actions.githubusercontent.com:aud"
	KS = "token.actions.githubusercontent.com:sub"
	B  = "/Statement/0"
	SE = B + "/Condition/StringEquals"
)

// JSON fragment builders. Values are inserted verbatim and must not need escaping.
func raw(k, v string) string                 { return `"` + k + `":` + v }
func pair(k, v string) string                { return raw(k, `"`+v+`"`) }
func obj(k string, members ...string) string { return raw(k, "{"+strings.Join(members, ",")+"}") }
func join(members ...string) string          { return strings.Join(members, ",") }
func doc(members ...string) string {
	return `{"Version":"2012-10-17","Statement":[{` + join(members...) + `}]}`
}

var (
	sid        = pair("Sid", "ProductionDeploy")
	effect     = pair("Effect", "Allow")
	principal  = obj("Principal", pair("Federated", P))
	action     = pair("Action", "sts:AssumeRoleWithWebIdentity")
	cond       = obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)))
	canonical  = join(sid, effect, principal, action, cond)
	stringLike = obj("StringLike", pair(KS, "repo:ghostid-lab/*"))
)

func trust(provider, aud, sub string) string {
	return doc(sid, effect, obj("Principal", pair("Federated", provider)), action,
		obj("Condition", obj("StringEquals", pair(KA, aud), pair(KS, sub))))
}

func ident(provider, aud, sub string) string {
	return "{" + join(pair("providerArn", provider), pair("aud", aud), pair("sub", sub)) + "}"
}

func evaluate(t *testing.T, policy, identity string) Result {
	t.Helper()
	p, err := ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	id, err := ParseIdentity([]byte(identity))
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	return Evaluate(p, id)
}

func TestDecisions(t *testing.T) {
	const (
		otherRepo = "repo:ghostid-lab/experimental:ref:refs/heads/main"
		gov       = "arn:aws-us-gov:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
		accented  = "repo:ghostid-lab/déploiement:ref:refs/heads/main"
	)
	tests := []struct {
		name     string
		policy   string
		identity string
		want     Decision
		mismatch []string
	}{
		{"exact match", trust(P, A, S), ident(P, A, S), MatchesTrust, nil},
		{"different repository", trust(P, A, S), ident(P, A, otherRepo), DoesNotMatchTrust, []string{"sub"}},
		{"different branch", trust(P, A, S), ident(P, A, "repo:ghostid-lab/production-deploy:ref:refs/heads/feature-x"), DoesNotMatchTrust, []string{"sub"}},
		{"wrong audience", trust(P, A, S), ident(P, "https://github.com/ghostid-lab", S), DoesNotMatchTrust, []string{"aud"}},
		{"different provider ARN", trust(P, A, S), ident("arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com", A, S), DoesNotMatchTrust, []string{"providerArn"}},
		{"sub differs only in case", trust(P, A, S), ident(P, A, "repo:GhostID-Lab/production-deploy:ref:refs/heads/main"), DoesNotMatchTrust, []string{"sub"}},
		{"aud differs only in case", trust(P, A, S), ident(P, "STS.amazonaws.com", S), DoesNotMatchTrust, []string{"aud"}},
		{"aud matches sub does not", trust(P, A, S), ident(P, A, "repo:other-org/production-deploy:ref:refs/heads/main"), DoesNotMatchTrust, []string{"sub"}},
		{"sub matches aud does not", trust(P, A, S), ident(P, "api://AzureADTokenExchange", S), DoesNotMatchTrust, []string{"aud"}},
		{"all three differ", trust(P, A, S), ident("arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com", "https://github.com/ghostid-lab", otherRepo), DoesNotMatchTrust, []string{"providerArn", "aud", "sub"}},
		{"star in policy is literal", trust(P, A, "repo:ghostid-lab/*"), ident(P, A, S), DoesNotMatchTrust, []string{"sub"}},
		{"question mark in policy is literal", trust(P, A, "repo:ghostid-lab/production-deplo?:ref:refs/heads/main"), ident(P, A, S), DoesNotMatchTrust, []string{"sub"}},
		{"literal wildcard on both sides", trust(P, A, "repo:ghostid-lab/*"), ident(P, A, "repo:ghostid-lab/*"), MatchesTrust, nil},
		{"sid absent", doc(effect, principal, action, cond), ident(P, A, S), MatchesTrust, nil},
		{"sid different", doc(pair("Sid", "Other"), effect, principal, action, cond), ident(P, A, S), MatchesTrust, nil},
		{"sid present with mismatch", trust(P, A, S), ident(P, A, otherRepo), DoesNotMatchTrust, []string{"sub"}},
		{"aws-us-gov partition", trust(gov, A, S), ident(gov, A, S), MatchesTrust, nil},
		{"trailing space in identity sub", trust(P, A, S), ident(P, A, S+" "), DoesNotMatchTrust, []string{"sub"}},
		{"bom and trailing newlines", "\xef\xbb\xbf" + trust(P, A, S) + "\n\n", "\xef\xbb\xbf" + ident(P, A, S) + "\r\n", MatchesTrust, nil},
		{"non-ascii sub", trust(P, A, accented), ident(P, A, accented), MatchesTrust, nil},
	}
	wantChecks := []Check{
		{Field: "providerArn", Pointer: B + "/Principal/Federated"},
		{Field: "aud", Pointer: SE + "/" + KA},
		{Field: "sub", Pointer: SE + "/" + KS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := evaluate(t, tt.policy, tt.identity)
			if r.Decision != tt.want {
				t.Fatalf("decision = %q, want %q (%+v)", r.Decision, tt.want, r)
			}
			if r.Scope != "supplied_identity" || r.Statement != B || r.Unsupported != nil {
				t.Errorf("scope/statement/unsupported = %q/%q/%v", r.Scope, r.Statement, r.Unsupported)
			}
			if len(r.Checks) != len(wantChecks) {
				t.Fatalf("checks = %+v", r.Checks)
			}
			var mismatch []string
			for i, c := range r.Checks {
				if c.Field != wantChecks[i].Field || c.Pointer != wantChecks[i].Pointer {
					t.Errorf("check %d = %+v, want field %q pointer %q", i, c, wantChecks[i].Field, wantChecks[i].Pointer)
				}
				if !c.Match {
					mismatch = append(mismatch, c.Field)
				}
			}
			if !slices.Equal(mismatch, tt.mismatch) {
				t.Errorf("mismatched = %v, want %v", mismatch, tt.mismatch)
			}
		})
	}
}

var multiIssue = `{"Id":"x","Version":"2012-10-17","Statement":[{` + join(sid, pair("Effect", "Deny"), principal, action,
	obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringLike), pair("Resource", "*")) + `}]}`

func TestIndeterminate(t *testing.T) {
	const otherRepo = "repo:ghostid-lab/experimental:ref:refs/heads/main"
	tests := []struct {
		name     string
		policy   string
		identity string
		want     []string
		noStmt   bool
	}{
		{"stringlike sub", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A)), stringLike)), "",
			[]string{SE + "/" + KS, B + "/Condition/StringLike"}, false},
		{"stringlike added to complete policy", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringLike)), "",
			[]string{B + "/Condition/StringLike"}, false},
		{"multiple statements", `{"Version":"2012-10-17","Statement":[{` + canonical + `},{` + canonical + `}]}`, "",
			[]string{"/Statement"}, true},
		{"deny", doc(sid, pair("Effect", "Deny"), principal, action, cond), "",
			[]string{B + "/Effect"}, false},
		{"deny with mismatching sub", doc(sid, pair("Effect", "Deny"), principal, action, cond), ident(P, A, otherRepo),
			[]string{B + "/Effect"}, false},
		{"extra condition key", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S), pair("token.actions.githubusercontent.com:repository_owner_id", "123456")))), "",
			[]string{SE + "/token.actions.githubusercontent.com:repository_owner_id"}, false},
		{"extra condition operator", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringNotEquals", pair(KS, "repo:ghostid-lab/production-deploy:ref:refs/heads/dev")))), "",
			[]string{B + "/Condition/StringNotEquals"}, false},
		{"extra condition key with mismatching identity", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S), pair("token.actions.githubusercontent.com:repository_owner_id", "123456")))), ident(P, A, otherRepo),
			[]string{SE + "/token.actions.githubusercontent.com:repository_owner_id"}, false},
		{"policy variable in sub", trust(P, A, "repo:ghostid-lab/${aws:PrincipalTag/repo}:ref:refs/heads/main"), "",
			[]string{SE + "/" + KS}, false},
		{"special variable in sub", trust(P, A, "repo:ghostid-lab/${*}"), "",
			[]string{SE + "/" + KS}, false},
		{"policy variable in aud", trust(P, "${aws:PrincipalTag/aud}", S), "",
			[]string{SE + "/" + KA}, false},
		{"sub as one-element array", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), raw(KS, `["`+S+`"]`)))), "",
			[]string{SE + "/" + KS}, false},
		{"aud as number", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", raw(KA, "123"), pair(KS, S)))), "",
			[]string{SE + "/" + KA}, false},
		{"action array", doc(sid, effect, principal, raw("Action", `["sts:AssumeRoleWithWebIdentity"]`), cond), "",
			[]string{B + "/Action"}, false},
		{"action assume role", doc(sid, effect, principal, pair("Action", "sts:AssumeRole"), cond), "",
			[]string{B + "/Action"}, false},
		{"action case variant", doc(sid, effect, principal, pair("Action", "sts:assumerolewithwebidentity"), cond), "",
			[]string{B + "/Action"}, false},
		{"federated array", doc(sid, effect, obj("Principal", raw("Federated", `["`+P+`"]`)), action, cond), "",
			[]string{B + "/Principal/Federated"}, false},
		{"principal star", doc(sid, effect, pair("Principal", "*"), action, cond), "",
			[]string{B + "/Principal"}, false},
		{"principal adds AWS", doc(sid, effect, obj("Principal", pair("Federated", P), pair("AWS", "arn:aws:iam::123456789012:root")), action, cond), "",
			[]string{B + "/Principal/AWS"}, false},
		{"federated non-github provider", trust("arn:aws:iam::123456789012:oidc-provider/gitlab.com", A, S), ident("arn:aws:iam::123456789012:oidc-provider/gitlab.com", A, S),
			[]string{B + "/Principal/Federated"}, false},
		{"federated host mixed case", trust("arn:aws:iam::123456789012:oidc-provider/Token.Actions.GithubUserContent.com", A, S), "",
			[]string{B + "/Principal/Federated"}, false},
		{"statement single object", `{"Version":"2012-10-17","Statement":{` + canonical + `}}`, "",
			[]string{"/Statement"}, true},
		{"missing sub", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A)))), "",
			[]string{SE + "/" + KS}, false},
		{"missing aud", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KS, S)))), "",
			[]string{SE + "/" + KA}, false},
		{"missing condition", doc(sid, effect, principal, action), "",
			[]string{B + "/Condition"}, false},
		{"condition key case variant", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair("token.actions.githubusercontent.com:SUB", S)))), "",
			[]string{SE + "/token.actions.githubusercontent.com:SUB", SE + "/" + KS}, false},
		{"pointer escaping", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S), pair("token.actions.githubusercontent.com/ghostid-lab:sub", S)))), "",
			[]string{SE + "/token.actions.githubusercontent.com~1ghostid-lab:sub"}, false},
		{"version 2008", `{"Version":"2008-10-17","Statement":[{` + canonical + `}]}`, "",
			[]string{"/Version"}, false},
		{"version missing", `{"Statement":[{` + canonical + `}]}`, "",
			[]string{"/Version"}, false},
		{"top-level id", `{"Id":"x","Version":"2012-10-17","Statement":[{` + canonical + `}]}`, "",
			[]string{"/Id"}, false},
		{"resource element", doc(canonical, pair("Resource", "*")), "",
			[]string{B + "/Resource"}, false},
		{"notaction element", doc(canonical, pair("NotAction", "sts:AssumeRole")), "",
			[]string{B + "/NotAction"}, false},
		{"misspelled effect", doc(sid, pair("Effects", "Allow"), principal, action, cond), "",
			[]string{B + "/Effect", B + "/Effects"}, false},
		{"effect lowercase", doc(sid, pair("Effect", "allow"), principal, action, cond), "",
			[]string{B + "/Effect"}, false},
		{"empty statement array", `{"Version":"2012-10-17","Statement":[]}`, "",
			[]string{"/Statement"}, true},
		{"multiple issues sorted", multiIssue, "",
			[]string{"/Id", B + "/Condition/StringLike", B + "/Effect", B + "/Resource"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			identity := tt.identity
			if identity == "" {
				identity = ident(P, A, S)
			}
			r := evaluate(t, tt.policy, identity)
			if r.Decision != Indeterminate {
				t.Fatalf("decision = %q, want indeterminate (%+v)", r.Decision, r)
			}
			wantStmt := B
			if tt.noStmt {
				wantStmt = ""
			}
			if r.Scope != "supplied_identity" || r.Statement != wantStmt || r.Checks != nil {
				t.Errorf("scope/statement/checks = %q/%q/%v, want statement %q", r.Scope, r.Statement, r.Checks, wantStmt)
			}
			var got []string
			for _, is := range r.Unsupported {
				got = append(got, is.Pointer)
				if is.Reason == "" {
					t.Errorf("issue at %s has no reason", is.Pointer)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("unsupported pointers = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestKeyOrderIndependence(t *testing.T) {
	tests := []struct {
		name      string
		policy    string
		reordered string
		want      Decision
	}{
		{"supported", trust(P, A, S),
			`{"Statement":[{` + join(obj("Condition", obj("StringEquals", pair(KS, S), pair(KA, A))), action, principal, effect, sid) + `}],"Version":"2012-10-17"}`,
			MatchesTrust},
		{"multiple issues", multiIssue,
			`{"Statement":[{` + join(pair("Resource", "*"), obj("Condition", stringLike, obj("StringEquals", pair(KS, S), pair(KA, A))), action, principal, pair("Effect", "Deny"), sid) + `}],"Version":"2012-10-17","Id":"x"}`,
			Indeterminate},
	}
	reorderedIdent := "{" + join(pair("sub", S), pair("aud", A), pair("providerArn", P)) + "}"
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := evaluate(t, tt.policy, ident(P, A, S))
			b := evaluate(t, tt.reordered, reorderedIdent)
			if a.Decision != tt.want {
				t.Errorf("decision = %q, want %q", a.Decision, tt.want)
			}
			if !reflect.DeepEqual(a, b) {
				t.Errorf("results differ:\n%+v\n%+v", a, b)
			}
		})
	}
}

func TestDeterministicOutput(t *testing.T) {
	inputs := map[string][2]string{
		"multiple issues": {multiIssue, ident(P, A, S)},
		"all differ":      {trust(P, A, S), ident("arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com", "x", "y")},
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			var first []byte
			for i := 0; i < 50; i++ {
				out, err := json.Marshal(evaluate(t, in[0], in[1]))
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					first = out
				} else if string(out) != string(first) {
					t.Fatalf("run %d differs:\n%s\n%s", i, first, out)
				}
			}
		})
	}
}
