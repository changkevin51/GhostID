package policy

import (
	"strings"
	"testing"
)

func TestPolicyErrors(t *testing.T) {
	seWith := func(pairs ...string) string { return obj("Condition", obj("StringEquals", pairs...)) }
	slWith := func(pairs ...string) string {
		return obj("Condition", obj("StringEquals", pair(KA, A)), obj("StringLike", pairs...))
	}
	tests := []struct{ name, policy string }{
		{"truncated", trust(P, A, S)[:40]},
		{"empty", ""},
		{"root null", "null"},
		{"root array", "[" + trust(P, A, S) + "]"},
		{"duplicate effect", doc(sid, effect, effect, principal, action, cond)},
		{"duplicate sub key", doc(sid, effect, principal, action, seWith(pair(KA, A), pair(KS, S), pair(KS, "repo:ghostid-lab/experimental:ref:refs/heads/main")))},
		{"duplicate key via escape", doc(sid, effect, principal, action, seWith(pair(KA, A), pair(KS, S), pair(`token.actions.githubusercontent.com:\u0073ub`, S)))},
		{"trailing object", trust(P, A, S) + "{}"},
		{"trailing garbage", trust(P, A, S) + " x"},
		{"version number", `{"Version":2012,"Statement":[{` + canonical + `}]}`},
		{"statement string", `{"Version":"2012-10-17","Statement":"x"}`},
		{"statement item string", `{"Version":"2012-10-17","Statement":["x"]}`},
		{"effect boolean", doc(sid, raw("Effect", "true"), principal, action, cond)},
		{"sid number", doc(raw("Sid", "5"), effect, principal, action, cond)},
		{"principal array", doc(sid, effect, raw("Principal", `[{"Federated":"`+P+`"}]`), action, cond)},
		{"federated object", doc(sid, effect, obj("Principal", obj("Federated", pair("Arn", P))), action, cond)},
		{"action number", doc(sid, effect, principal, raw("Action", "5"), cond)},
		{"condition array", doc(sid, effect, principal, action, raw("Condition", "[]"))},
		{"stringequals string", doc(sid, effect, principal, action, obj("Condition", pair("StringEquals", "x")))},
		{"sub null", doc(sid, effect, principal, action, seWith(pair(KA, A), raw(KS, "null")))},
		{"sub object", doc(sid, effect, principal, action, seWith(pair(KA, A), raw(KS, `{"value":"x"}`)))},
		{"invalid utf-8 in sub", trust(P, A, "repo:ghostid-lab/\xff:ref:refs/heads/main")},
		{"nesting too deep", doc(canonical, raw("Resource", strings.Repeat("[", 70)+strings.Repeat("]", 70)))},
		{"type error wins over unsupported", doc(raw("Sid", "5"), pair("Effect", "deny"), principal, action, cond)},
		{"stringlike string", doc(sid, effect, principal, action, obj("Condition", pair("StringLike", "x")))},
		{"stringlike array", doc(sid, effect, principal, action, obj("Condition", raw("StringLike", "[]")))},
		{"stringlike number", doc(sid, effect, principal, action, obj("Condition", raw("StringLike", "1")))},
		{"stringlike boolean", doc(sid, effect, principal, action, obj("Condition", raw("StringLike", "true")))},
		{"stringlike null", doc(sid, effect, principal, action, obj("Condition", raw("StringLike", "null")))},
		{"stringlike sub null", doc(sid, effect, principal, action, slWith(raw(KS, "null")))},
		{"stringlike sub object", doc(sid, effect, principal, action, slWith(raw(KS, `{"value":"x"}`)))},
		{"duplicate stringlike sub", doc(sid, effect, principal, action, slWith(pair(KS, ORG), pair(KS, S)))},
		{"duplicate stringlike operator", doc(sid, effect, principal, action, obj("Condition", obj("StringEquals", pair(KA, A)), stringLike, stringLike))},
		{"stringlike error wins over unsupported operator", doc(sid, effect, principal, action, obj("Condition", obj("ArnLike", pair(KS, "*")), obj("StringEquals", pair(KA, A)), obj("StringLike", raw(KS, "null"))))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if p, err := ParsePolicy([]byte(tt.policy)); err == nil {
				t.Errorf("ParsePolicy succeeded, want error: %+v", p)
			}
		})
	}
}

func TestIdentityErrors(t *testing.T) {
	obj := func(members ...string) string { return "{" + join(members...) + "}" }
	tests := []struct{ name, identity string }{
		{"missing providerArn", obj(pair("aud", A), pair("sub", S))},
		{"missing aud", obj(pair("providerArn", P), pair("sub", S))},
		{"missing sub", obj(pair("providerArn", P), pair("aud", A))},
		{"empty sub", ident(P, A, "")},
		{"sub number", obj(pair("providerArn", P), pair("aud", A), raw("sub", "5"))},
		{"sub null", obj(pair("providerArn", P), pair("aud", A), raw("sub", "null"))},
		{"unknown field", obj(pair("providerArn", P), pair("aud", A), pair("sub", S), pair("repository", "x"))},
		{"field name case variant", obj(pair("ProviderArn", P), pair("aud", A), pair("sub", S))},
		{"root array", "[" + ident(P, A, S) + "]"},
		{"malformed", `{"providerArn":`},
		{"duplicate sub", obj(pair("providerArn", P), pair("aud", A), pair("sub", S), pair("sub", S))},
		{"trailing value", ident(P, A, S) + ` "x"`},
		{"unpaired surrogate", ident(P, A, `repo:ghostid-lab/\ud800`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if id, err := ParseIdentity([]byte(tt.identity)); err == nil {
				t.Errorf("ParseIdentity succeeded, want error: %+v", id)
			}
		})
	}
}
