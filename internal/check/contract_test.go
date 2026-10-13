package check

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/policy"
)

const (
	role         = "arn:aws:iam::123456789012:role/production-deploy"
	provider     = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
	audience     = "sts.amazonaws.com"
	prod         = "repo:ghostid-lab/production-deploy:ref:refs/heads/main"
	experimental = "repo:ghostid-lab/experimental:ref:refs/heads/main"
	unicodeSub   = "repo:ghostid-lab/production-deploy:ref:refs/heads/déploiement"
)

func id(p, a, s string) policy.Identity { return policy.Identity{ProviderArn: p, Aud: a, Sub: s} }

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func contractText(approved ...policy.Identity) string {
	if approved == nil {
		approved = []policy.Identity{}
	}
	return jsonText(map[string]any{"version": 1, "roleArn": role, "approvedIdentities": approved})
}

func candidateText(ids ...policy.Identity) string {
	if ids == nil {
		ids = []policy.Identity{}
	}
	return jsonText(ids)
}

func TestParseContract(t *testing.T) {
	approved := id(provider, audience, prod)
	for _, tt := range []struct {
		name, data string
		want       []policy.Identity
	}{
		{"one", contractText(approved), []policy.Identity{approved}},
		{"empty", contractText(), []policy.Identity{}},
		{"duplicates", contractText(approved, approved), []policy.Identity{approved, approved}},
		{"literal wildcard", contractText(id(provider, "*", "?")), []policy.Identity{id(provider, "*", "?")}},
		{"accepted Unicode and BOM", "\xef\xbb\xbf" + contractText(id(provider, "stś", unicodeSub)) + "\n", []policy.Identity{id(provider, "stś", unicodeSub)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := ParseContract([]byte(tt.data))
			if err != nil || c.RoleArn != role || !reflect.DeepEqual(c.Approved, tt.want) {
				t.Fatalf("contract = %+v, error %v, want %+v", c, err, tt.want)
			}
		})
	}
}

func TestContractErrors(t *testing.T) {
	valid := contractText(id(provider, audience, prod))
	type invalid struct{ name, data, pointer string }
	tests := []invalid{
		{"empty document", "", ""}, {"malformed", `{"version":`, ""},
		{"root array", "[]", "document root"}, {"root null", "null", "document root"},
		{"missing version", strings.Replace(valid, `,"version":1`, "", 1), "/version"},
		{"missing role", `{"version":1,"approvedIdentities":[]}`, "/roleArn"},
		{"missing approved", `{"version":1,"roleArn":"` + role + `"}`, "/approvedIdentities"},
		{"unknown", strings.Replace(valid, `"version":1`, `"version":1,"extra":true`, 1), "/extra"},
		{"escaped unknown pointer", strings.Replace(valid, `"version":1`, `"version":1,"a/~":true`, 1), "/a~1~0"},
		{"later invalid entry", `{"version":1,"roleArn":"` + role + `","approvedIdentities":[` + jsonText(id(provider, audience, prod)) + `,null]}`, "/approvedIdentities/1"},
		{"nested unknown", strings.Replace(valid, `"sub":"`+prod+`"`, `"sub":"`+prod+`","unknown":false`, 1), "/approvedIdentities/0/unknown"},
		{"nested missing", strings.Replace(valid, `,"sub":"`+prod+`"`, "", 1), "/approvedIdentities/0/sub"},
		{"duplicate root", strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1), "duplicate key"},
		{"duplicate escaped root", strings.Replace(valid, `"version":1`, `"version":1,"\u0076ersion":1`, 1), "duplicate key"},
		{"duplicate nested", strings.Replace(valid, `"sub":"`+prod+`"`, `"sub":"`+prod+`","sub":"other"`, 1), "/approvedIdentities/0"},
		{"trailing JSON", valid + "{}", ""}, {"trailing garbage", valid + "x", ""},
		{"invalid UTF8", strings.Replace(valid, prod, "\xff", 1), "/approvedIdentities/0/sub"},
		{"surrogate", strings.Replace(valid, prod, `\ud800`, 1), "/approvedIdentities/0/sub"},
		{"replacement rune", contractText(id(provider, audience, "\ufffd")), "/approvedIdentities/0/sub"},
		{"excess depth even unknown", strings.Replace(valid, `"version":1`, `"version":1,"extra":`+strings.Repeat("[", 70)+strings.Repeat("]", 70), 1), "nesting exceeds"},
	}
	for _, value := range []string{`"1"`, "1.0", "1e0", "2", "-1", "0", "true", "null", "{}", "[]"} {
		tests = append(tests, invalid{"version " + value, strings.Replace(valid, `"version":1`, `"version":`+value, 1), "/version"})
	}
	for _, value := range []string{`""`, "123", "true", "null", "[]", "{}", `"arn:aws:sts::123456789012:assumed-role/r/s"`} {
		tests = append(tests, invalid{"role " + value, strings.Replace(valid, `"roleArn":"`+role+`"`, `"roleArn":`+value, 1), "/roleArn"})
	}
	for _, value := range []string{"null", "{}", `"x"`, "true", "1"} {
		tests = append(tests, invalid{"approved " + value, `{"version":1,"roleArn":"` + role + `","approvedIdentities":` + value + `}`, "/approvedIdentities"})
	}
	for _, field := range []string{"providerArn", "aud", "sub"} {
		for _, value := range []any{"", nil, 1, true, []string{"x"}, map[string]any{}} {
			entry := map[string]any{"providerArn": provider, "aud": audience, "sub": prod}
			entry[field] = value
			data := jsonText(map[string]any{"version": 1, "roleArn": role, "approvedIdentities": []any{id(provider, audience, prod), entry}})
			tests = append(tests, invalid{field + jsonText(value), data, "/approvedIdentities/1/" + field})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := ParseContract([]byte(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.pointer) {
				t.Fatalf("contract = %+v, error = %v, want error containing %q", c, err, tt.pointer)
			}
			if !reflect.DeepEqual(c, Contract{}) {
				t.Errorf("partial contract returned: %+v", c)
			}
		})
	}
}

func TestRoleBinding(t *testing.T) {
	for _, label := range []string{role, "arn:aws-us-gov:iam::123456789012:role/path/name", "arn:aws-cn:iam::123456789012:role/service-role/Name"} {
		c, err := ParseContract([]byte(strings.Replace(contractText(), role, label, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if err := BindRole(c, label); err != nil {
			t.Errorf("binding %q: %v", label, err)
		}
	}
	for _, label := range []string{"", "x", " " + role, role + " ", strings.Replace(role, "production", "Production", 1), "arn:aws:iam::123456789012:role/other", "arn:aws:iam:us-east-1:123456789012:role/r", "arn:aws:iam::123:role/r", "arn:aws:iam::12345678901a:role/r", "arn::iam::123456789012:role/r", "arn:aws:iam::123456789012:user/r", "arn:aws:iam::123456789012:role/", "arn:aws:iam::123456789012:role/path/", "arn:aws:iam::123456789012:role/*", "arn:aws:iam::123456789012:role/r?", "arn:aws:iam::123456789012:role/na\nme"} {
		if err := BindRole(Contract{RoleArn: role}, label); err == nil {
			t.Errorf("accepted invalid or mismatched role %q", label)
		}
	}
}

func TestParseCandidates(t *testing.T) {
	ids := []policy.Identity{id(provider, audience, prod), id(provider, audience, experimental), id(provider, audience, prod)}
	rows, err := ParseCandidates([]byte("\xef\xbb\xbf" + candidateText(ids...) + "\n"))
	want := []Candidate{{Pointer: "/0", Identity: ids[0]}, {Pointer: "/1", Identity: ids[1]}, {Pointer: "/2", Identity: ids[2]}}
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("candidates = %+v, error %v, want %+v", rows, err, want)
	}
}

func TestCandidateErrors(t *testing.T) {
	valid := jsonText(id(provider, audience, prod))
	type invalid struct{ name, data, pointer string }
	tests := []invalid{
		{"empty", "[]", "document root"}, {"object", valid, "document root"}, {"null", "null", "document root"},
		{"malformed", "[", ""}, {"trailing", "[" + valid + "]{}", ""},
		{"later null", "[" + valid + ",null]", "/1"}, {"later array", "[" + valid + ",[]]", "/1"},
		{"later missing", "[" + valid + ",{}]", "/1/providerArn"},
		{"duplicate nested", "[" + valid + "," + strings.Replace(valid, `"sub":"`+prod+`"`, `"sub":"x","sub":"y"`, 1) + "]", "/1"},
		{"surrogate", "[" + strings.Replace(valid, prod, `\ud800`, 1) + "]", "/0/sub"},
		{"invalid UTF8 string", "[" + strings.Replace(valid, prod, "\xff", 1) + "]", "/0/sub"},
		{"replacement character", candidateText(id(provider, audience, "\ufffd")), "/0/sub"},
	}
	for _, field := range []string{"providerArn", "aud", "sub"} {
		for _, value := range []any{"", nil, 1, true, []string{"x"}, map[string]any{}} {
			entry := map[string]any{"providerArn": provider, "aud": audience, "sub": prod}
			entry[field] = value
			tests = append(tests, invalid{field + jsonText(value), "[" + valid + "," + jsonText(entry) + "]", "/1/" + field})
		}
		entry := map[string]any{"providerArn": provider, "aud": audience, "sub": prod}
		delete(entry, field)
		tests = append(tests, invalid{"missing " + field, "[" + valid + "," + jsonText(entry) + "]", "/1/" + field})
	}
	entry := strings.Replace(valid, `"sub":"`+prod+`"`, `"sub":"x","other/~":1`, 1)
	tests = append(tests, invalid{"unknown field", "[" + valid + "," + entry + "]", "/1/other~1~0"})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows, err := ParseCandidates([]byte(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.pointer) || rows != nil {
				t.Fatalf("rows = %+v, error %v, want error at %q without partial rows", rows, err, tt.pointer)
			}
		})
	}
}
