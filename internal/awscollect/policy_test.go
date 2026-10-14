package awscollect

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPolicyRepresentations(t *testing.T) {
	raw := `{"number":1e2,"Statement":[{"Principal":{"AWS":"*"},"Condition":{"Unknown":{"x":["%3A","%25","+","É","a\n\tb","same","same"]}}}]}`
	obj, err := object([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value any
		kind  string
	}{{obj, "decoded_object"}, {raw, "plain_json_string"}, {url.PathEscape(raw), "rfc3986_json_string"}} {
		b, kind, m, err := policyBytes(tc.value, 1<<20)
		if err != nil || kind != tc.kind || !reflect.DeepEqual(m, obj) || !strings.Contains(string(b), "1e2") || !strings.HasSuffix(string(b), "\n") {
			t.Fatalf("%s: %s %v", tc.kind, kind, err)
		}
		got, _ := object(b)
		if !reflect.DeepEqual(got, obj) {
			t.Fatal("literal or array loss")
		}
	}
	for _, value := range []any{nil, true, json.Number("1"), []any{}, `{"x":"%ZZ"`, `{"x":1,"x":2}`, `{} {}`, `%257B%257D`, `%7B%ZZ%7D`, `"{}"`, `{ "x":"\ud800" }`, strings.Repeat("[", 65) + strings.Repeat("]", 65)} {
		if b, _, _, err := policyBytes(value, 1<<20); err == nil || b != nil {
			t.Fatalf("invalid policy promoted: %v", value)
		}
	}
	if _, _, _, err := policyBytes(obj, 10); Code(err) != "policy_limit" {
		t.Fatal("policy cap")
	}
	plain := `{"literal":"%7B%3A%25+"}`
	b, _, _, err := policyBytes(plain, 1<<20)
	if err != nil || !strings.Contains(string(b), `%7B%3A%25+`) {
		t.Fatal("plain JSON was decoded")
	}
}

func TestProviderScope(t *testing.T) {
	provider := githubProvider("123456789012")
	m := map[string]any{"Statement": []any{
		map[string]any{"Principal": map[string]any{"AWS": "*", "Federated": []any{provider, "arn:aws:iam::999999999999:oidc-provider/token.actions.githubusercontent.com", provider}}, "Condition": map[string]any{"Unrecognized": true}},
		map[string]any{"NotPrincipal": map[string]any{"Federated": provider}},
		map[string]any{"Principal": "*"},
		map[string]any{"Principal": map[string]any{"Federated": []any{"${variable}", []any{provider}}}},
	}}
	s, refs := scanPolicy(m, provider)
	if s.Status != "limited" || !reflect.DeepEqual(refs, []string{"/Statement/0/Principal/Federated/0", "/Statement/0/Principal/Federated/2", "/Statement/1/NotPrincipal/Federated"}) || !reflect.DeepEqual(s.OpaquePointers, []string{"/Statement/3/Principal/Federated/1"}) || !reflect.DeepEqual(s.ProviderARNs, []string{provider}) || !reflect.DeepEqual(s.UnfollowedPointers, []string{"/Statement/0/Principal/Federated/1", "/Statement/3/Principal/Federated/0"}) {
		t.Fatalf("%+v %v", s, refs)
	}
	for _, st := range []any{true, nil, "opaque", []any{nullValue()}, map[string]any{"Principal": []any{provider}}, map[string]any{"Principal": map[string]any{"Future": provider}}} {
		s, _ := scanPolicy(map[string]any{"Statement": st}, provider)
		if s.Status != "limited" {
			t.Fatal("opaque scope treated as complete")
		}
	}
}

func nullValue() any { return nil }

func TestProviderMetadata(t *testing.T) {
	clients := []any{"sts.amazonaws.com", "other:+%25/é", "sts.amazonaws.com"}
	thumb := strings.Repeat("Ab", 20)
	for _, u := range []string{"token.actions.githubusercontent.com", "https://token.actions.githubusercontent.com"} {
		p, complete, err := providerData(map[string]any{"Url": u, "ClientIDList": clients, "ThumbprintList": []any{thumb, thumb}, "Tags": "discarded"}, githubProvider("123456789012"), time.Unix(1, 0).UTC())
		if err != nil || !complete || !reflect.DeepEqual(*p.ClientIDs, []string{"sts.amazonaws.com", "other:+%25/é", "sts.amazonaws.com"}) || !reflect.DeepEqual(*p.Thumbprints, []string{thumb, thumb}) || *p.URL != u {
			t.Fatalf("%+v %v", p, err)
		}
	}
	p, complete, err := providerData(map[string]any{"ClientIDList": []any{}}, githubProvider("123456789012"), time.Unix(1, 0).UTC())
	if err != nil || complete || p.URL != nil || p.Thumbprints != nil || p.ClientIDs == nil || len(*p.ClientIDs) != 0 {
		t.Fatal("missing versus empty metadata")
	}
	for _, bad := range []map[string]any{{"Url": nil}, {"Url": "http://token.actions.githubusercontent.com"}, {"Url": "https://token.actions.githubusercontent.com/"}, {"Url": "elsewhere.example"}, {"ClientIDList": nil}, {"ClientIDList": []any{true}}, {"ClientIDList": []any{""}}, {"ThumbprintList": []any{strings.Repeat("z", 40)}}} {
		if _, _, err := providerData(bad, "arn", time.Unix(1, 0)); err == nil {
			t.Fatalf("bad provider accepted: %v", bad)
		}
	}
}
