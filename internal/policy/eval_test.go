package policy

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	P   = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	A   = "sts.amazonaws.com"
	S   = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	KA  = "token.actions.githubusercontent.com:aud"
	KS  = "token.actions.githubusercontent.com:sub"
	B   = "/Statement/0"
	C   = B + "/Condition"
	SE  = C + "/StringEquals"
	SL  = C + "/StringLike"
	ORG = "repo:ghostid-lab/*:ref:refs/heads/main"
	EXP = "repo:ghostid-lab/experimental:ref:refs/heads/main"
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
	sid           = pair("Sid", "ProductionDeploy")
	effect        = pair("Effect", "Allow")
	principal     = obj("Principal", pair("Federated", P))
	action        = pair("Action", "sts:AssumeRoleWithWebIdentity")
	cond          = obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)))
	canonical     = join(sid, effect, principal, action, cond)
	stringLike    = obj("StringLike", pair(KS, ORG))
	stringNotLike = obj("StringNotLike", pair(KS, "repo:ghostid-lab/experimental:*"))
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
		{Field: "aud", Operator: "StringEquals", Pointer: SE + "/" + KA},
		{Field: "sub", Operator: "StringEquals", Pointer: SE + "/" + KS},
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
				if c.Field != wantChecks[i].Field || c.Operator != wantChecks[i].Operator || c.Pointer != wantChecks[i].Pointer {
					t.Errorf("check %d = %+v, want metadata %+v", i, c, wantChecks[i])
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

func TestConditionLayouts(t *testing.T) {
	const (
		unicodeSub = "repo:ghostid-lab/déploiement:ref:refs/heads/main"
		encodedSub = "repo:ghostid-lab/production-deploy:environment:Production%3AV1"
	)
	ae := Check{Field: "aud", Operator: "StringEquals", Pointer: SE + "/" + KA, Match: true}
	aef := Check{Field: "aud", Operator: "StringEquals", Pointer: SE + "/" + KA, Match: false}
	al := Check{Field: "aud", Operator: "StringLike", Pointer: SL + "/" + KA, Match: true}
	alf := Check{Field: "aud", Operator: "StringLike", Pointer: SL + "/" + KA, Match: false}
	se := Check{Field: "sub", Operator: "StringEquals", Pointer: SE + "/" + KS, Match: true}
	sef := Check{Field: "sub", Operator: "StringEquals", Pointer: SE + "/" + KS, Match: false}
	sl := Check{Field: "sub", Operator: "StringLike", Pointer: SL + "/" + KS, Match: true}
	slf := Check{Field: "sub", Operator: "StringLike", Pointer: SL + "/" + KS, Match: false}
	seAud := obj("StringEquals", pair(KA, A))
	split := obj("Condition", seAud, stringLike)
	likeAud := obj("Condition", obj("StringLike", pair(KA, "sts.amazonaws.*")), obj("StringEquals", pair(KS, S)))
	likeBoth := obj("Condition", obj("StringLike", pair(KA, A), pair(KS, ORG)))
	bothSub := obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringLike)
	literalUnicode := obj("Condition", seAud, obj("StringLike", pair(KS, unicodeSub)))
	tests := []struct {
		name, condition, identity string
		want                      Decision
		providerMatch             bool
		checks                    []Check
	}{
		{"L1 equals only", cond, ident(P, A, S), MatchesTrust, true, []Check{ae, se}},
		{"L2 split production", split, ident(P, A, S), MatchesTrust, true, []Check{ae, sl}},
		{"L3 split experimental", split, ident(P, A, EXP), MatchesTrust, true, []Check{ae, sl}},
		{"L4 other organization", split, ident(P, A, "repo:other-org/experimental:ref:refs/heads/main"), DoesNotMatchTrust, true, []Check{ae, slf}},
		{"L5 other branch", split, ident(P, A, "repo:ghostid-lab/experimental:ref:refs/heads/feature-x"), DoesNotMatchTrust, true, []Check{ae, slf}},
		{"L6 wrong audience", split, ident(P, "https://github.com/ghostid-lab", EXP), DoesNotMatchTrust, true, []Check{aef, sl}},
		{"L7 wrong provider", split, ident("arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com", A, EXP), DoesNotMatchTrust, false, []Check{ae, sl}},
		{"L8 wildcard audience", likeAud, ident(P, A, S), MatchesTrust, true, []Check{al, se}},
		{"L9 wildcard audience fails", likeAud, ident(P, "api://AzureADTokenExchange", S), DoesNotMatchTrust, true, []Check{alf, se}},
		{"L10 like only", likeBoth, ident(P, A, EXP), MatchesTrust, true, []Check{al, sl}},
		{"L11 like only fails", likeBoth, ident(P, A, "repo:other-org/experimental:ref:refs/heads/main"), DoesNotMatchTrust, true, []Check{al, slf}},
		{"L12 both sub clauses pass", bothSub, ident(P, A, S), MatchesTrust, true, []Check{ae, se, sl}},
		{"L13 equals fails like passes", bothSub, ident(P, A, EXP), DoesNotMatchTrust, true, []Check{ae, sef, sl}},
		{"L14 equals passes like fails", obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringLike", pair(KS, "repo:ghostid-lab/*:ref:refs/heads/release-*"))), ident(P, A, S), DoesNotMatchTrust, true, []Check{ae, se, slf}},
		{"L15 both aud clauses", obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringLike", pair(KA, "sts.*"))), ident(P, A, S), MatchesTrust, true, []Check{ae, al, se}},
		{"L16 equals star literal", obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, "repo:ghostid-lab/*"))), ident(P, A, EXP), DoesNotMatchTrust, true, []Check{ae, sef}},
		{"L17 wildcard crosses separators", obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/*"))), ident(P, A, "repo:ghostid-lab/experimental:ref:refs/heads/feature-x"), MatchesTrust, true, []Check{ae, sl}},
		{"L18 question mark matches one", obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/production-deplo?:ref:refs/heads/main"))), ident(P, A, S), MatchesTrust, true, []Check{ae, sl}},
		{"L19 question mark needs one", obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/production-deploy?:ref:refs/heads/main"))), ident(P, A, S), DoesNotMatchTrust, true, []Check{ae, slf}},
		{"L20 case sensitive", split, ident(P, A, "repo:GhostID-Lab/experimental:ref:refs/heads/main"), DoesNotMatchTrust, true, []Check{ae, slf}},
		{"L21 literal Unicode", literalUnicode, ident(P, A, unicodeSub), MatchesTrust, true, []Check{ae, sl}},
		{"L22 literal Unicode fails", literalUnicode, ident(P, A, "repo:ghostid-lab/deploiement:ref:refs/heads/main"), DoesNotMatchTrust, true, []Check{ae, slf}},
		{"L23 encoded text matches wildcard", obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/production-deploy:environment:Production*"))), ident(P, A, encodedSub), MatchesTrust, true, []Check{ae, sl}},
		{"L24 no percent decoding", obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/production-deploy:environment:Production:V1"))), ident(P, A, encodedSub), DoesNotMatchTrust, true, []Check{ae, slf}},
		// Matcher semantics only: AWS rejects a wildcard-only GitHub sub.
		{"L25 wildcard only", obj("Condition", seAud, obj("StringLike", pair(KS, "*"))), ident(P, A, EXP), MatchesTrust, true, []Check{ae, sl}},
		{"literal Unicode audience", obj("Condition", obj("StringLike", pair(KA, "déploiement"), pair(KS, S))), ident(P, "déploiement", S), MatchesTrust, true, []Check{al, sl}},
		{"both clauses for both claims", obj("Condition", obj("StringLike", pair(KS, ORG), pair(KA, "sts.*")), obj("StringEquals", pair(KS, S), pair(KA, A))), ident(P, A, S), MatchesTrust, true, []Check{ae, al, se, sl}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := evaluate(t, doc(sid, effect, principal, action, tt.condition), tt.identity)
			wantChecks := append([]Check{{Field: "providerArn", Pointer: B + "/Principal/Federated", Match: tt.providerMatch}}, tt.checks...)
			if r.Decision != tt.want || r.Scope != "supplied_identity" || r.Statement != B || r.Unsupported != nil {
				t.Errorf("result = %+v, want supported decision %q", r, tt.want)
			}
			if !reflect.DeepEqual(r.Checks, wantChecks) {
				t.Errorf("checks = %+v, want %+v", r.Checks, wantChecks)
			}
		})
	}
}

var multiIssue = `{"Id":"x","Version":"2012-10-17","Statement":[{` + join(sid, pair("Effect", "Deny"), principal, action,
	obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringNotLike), pair("Resource", "*")) + `}]}`

func TestIndeterminate(t *testing.T) {
	const otherRepo = "repo:ghostid-lab/experimental:ref:refs/heads/main"
	const unicodeBranch = "repo:ghostid-lab/production-deploy:ref:refs/heads/déploiement"
	seAud := obj("StringEquals", pair(KA, A))
	split := obj("Condition", seAud, stringLike)
	unicodeContext := obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/production-deploy:ref:refs/heads/*")))
	type testCase struct {
		name     string
		policy   string
		identity string
		want     []string
		noStmt   bool
	}
	tests := []testCase{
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
			[]string{C}, false},
		{"missing aud", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KS, S)))), "",
			[]string{C}, false},
		{"missing condition", doc(sid, effect, principal, action), "",
			[]string{B + "/Condition"}, false},
		{"condition key case variant", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair("token.actions.githubusercontent.com:SUB", S)))), "",
			[]string{C, SE + "/token.actions.githubusercontent.com:SUB"}, false},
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
			[]string{"/Id", C + "/StringNotLike", B + "/Effect", B + "/Resource"}, false},
		{"N8 operator case variant", doc(sid, effect, principal, action, obj("Condition", seAud, obj("stringlike", pair(KS, ORG)))), "", []string{C, C + "/stringlike"}, false},
		{"N9 empty like", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringLike"))), "", []string{SL}, false},
		{"N10 empty equals", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals"), obj("StringLike", pair(KA, A), pair(KS, ORG)))), "", []string{SE}, false},
		{"N11 empty condition", doc(sid, effect, principal, action, obj("Condition")), "", []string{C, C}, false},
		{"N12 missing sub across operators", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", pair(KA, "sts.*")))), "", []string{C}, false},
		{"N13 missing aud across operators", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KS, S)), stringLike)), "", []string{C}, false},
		{"N14 like array counts for coverage", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", raw(KS, `["`+ORG+`"]`)))), "", []string{SL + "/" + KS}, false},
		{"N15 like variable", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", pair(KS, "repo:${aws:PrincipalTag/org}/*")))), "", []string{SL + "/" + KS}, false},
		{"N16 like escaped star", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/${*}")))), "", []string{SL + "/" + KS}, false},
		{"N17 unknown like key", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringLike", pair("token.actions.githubusercontent.com:repository_owner_id", "1*")))), "", []string{SL + "/token.actions.githubusercontent.com:repository_owner_id"}, false},
		{"N18 like key case variant", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", pair("token.actions.githubusercontent.com:SUB", ORG)))), "", []string{C, SL + "/token.actions.githubusercontent.com:SUB"}, false},
		{"N19 unsupported wins over match", doc(sid, effect, principal, action, obj("Condition", seAud, stringLike, stringNotLike)), ident(P, A, EXP), []string{C + "/StringNotLike"}, false},
		{"N20 unsupported wins over mismatch", doc(sid, effect, principal, action, obj("Condition", seAud, stringLike, stringNotLike)), ident(P, A, "repo:other-org/experimental:ref:refs/heads/main"), []string{C + "/StringNotLike"}, false},
		{"N21 deny with split clauses", doc(sid, pair("Effect", "Deny"), principal, action, split), "", []string{B + "/Effect"}, false},
		{"N22 two split statements", `{"Version":"2012-10-17","Statement":[{` + join(sid, effect, principal, action, split) + `},{` + join(sid, effect, principal, action, split) + `}]}`, "", []string{"/Statement"}, true},
		{"N23 non-ASCII wildcard pattern", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/dé*")))), "", []string{SL + "/" + KS}, false},
		{"N24 non-ASCII wildcard context", doc(sid, effect, principal, action, unicodeContext), ident(P, A, unicodeBranch), []string{SL + "/" + KS}, false},
		{"N25 Unicode wins over wrong provider", doc(sid, effect, principal, action, unicodeContext), ident("arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com", A, unicodeBranch), []string{SL + "/" + KS}, false},
		{"N26 question mark Unicode context", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", pair(KS, "repo:ghostid-lab/production-deploy:ref:refs/heads/d?ploiement")))), ident(P, A, unicodeBranch), []string{SL + "/" + KS}, false},
		{"like number", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", raw(KS, "123")))), "", []string{SL + "/" + KS}, false},
		{"like boolean", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", raw(KS, "true")))), "", []string{SL + "/" + KS}, false},
		{"like variable before Unicode", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", pair(KS, "dé${*}")))), "", []string{SL + "/" + KS}, false},
		{"unsupported contents uninspected", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), raw("StringNotLike", "null"))), "", []string{C + "/StringNotLike"}, false},
		{"unknown key contents uninspected", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringLike", raw("unknown", "null")))), "", []string{SL + "/unknown"}, false},
		{"policy issues precede Unicode context", doc(sid, effect, principal, action, obj("Condition", seAud, obj("StringLike", pair(KS, "*")), stringNotLike)), ident(P, A, unicodeBranch), []string{C + "/StringNotLike"}, false},
		{"both Unicode claims sorted", doc(sid, effect, principal, action, obj("Condition", obj("StringLike", pair(KA, "sts.*"), pair(KS, "repo:*")))), ident(P, "stś.amazonaws.com", unicodeBranch), []string{SL + "/" + KA, SL + "/" + KS}, false},
		{"non-ASCII audience pattern", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KS, S)), obj("StringLike", pair(KA, "stś.*")))), "", []string{SL + "/" + KA}, false},
		{"Unicode context wins over equals mismatch", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringLike", pair(KS, "repo:*")))), ident(P, A, unicodeBranch), []string{SL + "/" + KS}, false},
	}
	for _, op := range []string{"StringNotLike", "StringEqualsIgnoreCase", "StringLikeIfExists", "ForAnyValue:StringLike", "ForAllValues:StringLike", "Null", "ArnLike"} {
		tests = append(tests, testCase{"unsupported " + op, doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj(op, pair(KS, "*")))), "", []string{C + "/" + op}, false})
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
			for i := 1; i < len(r.Unsupported); i++ {
				a, b := r.Unsupported[i-1], r.Unsupported[i]
				if a.Pointer > b.Pointer || (a.Pointer == b.Pointer && a.Reason > b.Reason) {
					t.Errorf("issues are not sorted by pointer then reason: %+v", r.Unsupported)
				}
			}
		})
	}
}

func TestKeyOrderIndependence(t *testing.T) {
	tests := []struct {
		name      string
		policy    string
		reordered string
		sub       string
		want      Decision
	}{
		{"supported", trust(P, A, S),
			`{"Statement":[{` + join(obj("Condition", obj("StringEquals", pair(KS, S), pair(KA, A))), action, principal, effect, sid) + `}],"Version":"2012-10-17"}`,
			S, MatchesTrust},
		{"multiple issues", multiIssue,
			`{"Statement":[{` + join(pair("Resource", "*"), obj("Condition", stringNotLike, obj("StringEquals", pair(KS, S), pair(KA, A))), action, principal, pair("Effect", "Deny"), sid) + `}],"Version":"2012-10-17","Id":"x"}`,
			S, Indeterminate},
		{"combined clauses", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringLike)),
			`{"Statement":[{` + join(obj("Condition", stringLike, obj("StringEquals", pair(KS, S), pair(KA, A))), action, principal, effect, sid) + `}],"Version":"2012-10-17"}`,
			EXP, DoesNotMatchTrust},
		{"all clauses reordered", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), obj("StringLike", pair(KA, "sts.*"), pair(KS, ORG)))),
			`{"Statement":[{` + join(obj("Condition", obj("StringLike", pair(KS, ORG), pair(KA, "sts.*")), obj("StringEquals", pair(KS, S), pair(KA, A))), action, principal, effect, sid) + `}],"Version":"2012-10-17"}`,
			S, MatchesTrust},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reorderedIdent := "{" + join(pair("sub", tt.sub), pair("aud", A), pair("providerArn", P)) + "}"
			a := evaluate(t, tt.policy, ident(P, A, tt.sub))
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
		"multiple issues":          {multiIssue, ident(P, A, S)},
		"all differ":               {trust(P, A, S), ident("arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com", "x", "y")},
		"both operators match":     {doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringLike)), ident(P, A, S)},
		"equals fails like passes": {doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A), pair(KS, S)), stringLike)), ident(P, A, EXP)},
		"shared issue pointer":     {doc(sid, effect, principal, action, obj("Condition")), ident(P, A, S)},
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
