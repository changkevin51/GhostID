package generate

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const provider = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func document(format string) map[string]any {
	r := map[string]any{"owner": "Octo-Org", "name": "Repo", "subjectFormat": format, "contexts": []any{map[string]any{"kind": "branch", "name": "main"}}}
	if format == "immutable" {
		r["ownerId"], r["repositoryId"] = "123456", "456789"
	}
	return map[string]any{"version": 1, "providerArn": provider, "audiences": []any{"sts.amazonaws.com"}, "repositories": []any{r}}
}

func firstRepo(m map[string]any) map[string]any { return m["repositories"].([]any)[0].(map[string]any) }
func firstContext(m map[string]any) map[string]any {
	return firstRepo(m)["contexts"].([]any)[0].(map[string]any)
}

func TestParseInventory(t *testing.T) {
	for _, format := range []string{"legacy", "immutable"} {
		m := document(format)
		firstRepo(m)["contexts"] = []any{map[string]any{"kind": "branch", "name": "main"}, map[string]any{"kind": "tag", "name": "v1"}, map[string]any{"kind": "environment", "name": "Production:V1"}, map[string]any{"kind": "pull_request"}}
		inv, err := ParseInventory([]byte("\xef\xbb\xbf" + jsonText(m) + "\n"))
		want := Inventory{ProviderArn: provider, Audiences: []string{"sts.amazonaws.com"}, Repositories: []Repository{{Owner: "Octo-Org", Name: "Repo", SubjectFormat: format, Contexts: []Context{{Kind: "branch", Name: "main"}, {Kind: "tag", Name: "v1"}, {Kind: "environment", Name: "Production:V1"}, {Kind: "pull_request"}}}}}
		if format == "immutable" {
			want.Repositories[0].OwnerID, want.Repositories[0].RepositoryID = "123456", "456789"
		}
		if err != nil || !reflect.DeepEqual(inv, want) {
			t.Fatalf("inventory = %+v, error %v, want %+v", inv, err, want)
		}
	}
	for _, value := range []string{"Prod.Main%3A", "déploiement", "de\u0301ploiement", "feature/demo", "literal*?", " main "} {
		m := document("legacy")
		firstContext(m)["name"] = value
		if inv, err := ParseInventory([]byte(jsonText(m))); err != nil || inv.Repositories[0].Contexts[0].Name != value {
			t.Errorf("literal context %q: %+v %v", value, inv, err)
		}
	}
	m := document("immutable")
	firstRepo(m)["ownerId"], firstRepo(m)["repositoryId"] = "123456789012345678901234567890", "999999999999999999999999999999"
	if inv, err := ParseInventory([]byte(jsonText(m))); err != nil || inv.Repositories[0].OwnerID != "123456789012345678901234567890" || inv.Repositories[0].RepositoryID != "999999999999999999999999999999" {
		t.Errorf("large decimal IDs: %+v %v", inv, err)
	}
}

func TestInventoryFields(t *testing.T) {
	type invalid struct {
		name, format, pointer string
		change                func(map[string]any)
	}
	tests := []invalid{
		{"root unknown", "legacy", "/extra", func(m map[string]any) { m["extra"] = 1 }},
		{"repo unknown", "legacy", "/repositories/0/extra", func(m map[string]any) { firstRepo(m)["extra"] = nil }},
		{"context unknown", "legacy", "/repositories/0/contexts/0/extra", func(m map[string]any) { firstContext(m)["extra"] = false }},
		{"escaped pointer", "legacy", "/repositories/0/contexts/0/a~1~0", func(m map[string]any) { firstContext(m)["a/~"] = true }},
		{"mode unknown", "legacy", "/repositories/0/subjectFormat", func(m map[string]any) { firstRepo(m)["subjectFormat"] = "custom" }},
		{"mode case", "legacy", "/repositories/0/subjectFormat", func(m map[string]any) { firstRepo(m)["subjectFormat"] = "Legacy" }},
		{"kind unknown", "legacy", "/repositories/0/contexts/0/kind", func(m map[string]any) { firstContext(m)["kind"] = "push" }},
		{"kind case", "legacy", "/repositories/0/contexts/0/kind", func(m map[string]any) { firstContext(m)["kind"] = "Branch" }},
		{"qualified branch", "legacy", "/repositories/0/contexts/0/name", func(m map[string]any) { firstContext(m)["name"] = "refs/heads/main" }},
		{"qualified tag", "legacy", "/repositories/0/contexts/0/name", func(m map[string]any) { firstContext(m)["kind"] = "tag"; firstContext(m)["name"] = "refs/tags/v1" }},
		{"environment plus ref", "legacy", "/repositories/0/contexts/0/ref", func(m map[string]any) { firstContext(m)["kind"] = "environment"; firstContext(m)["ref"] = "main" }},
		{"branch plus environment", "legacy", "/repositories/0/contexts/0/environment", func(m map[string]any) { firstContext(m)["environment"] = "production" }},
		{"pull request name", "legacy", "/repositories/0/contexts/0/name", func(m map[string]any) { firstContext(m)["kind"] = "pull_request" }},
		{"pull request branch", "legacy", "/repositories/0/contexts/0/branch", func(m map[string]any) {
			firstRepo(m)["contexts"] = []any{map[string]any{"kind": "pull_request", "branch": "main"}}
		}},
		{"later repo null", "legacy", "/repositories/1", func(m map[string]any) { m["repositories"] = append(m["repositories"].([]any), nil) }},
		{"later context null", "legacy", "/repositories/0/contexts/1", func(m map[string]any) { firstRepo(m)["contexts"] = append(firstRepo(m)["contexts"].([]any), nil) }},
		{"later context incomplete", "legacy", "/repositories/0/contexts/1/name", func(m map[string]any) {
			firstRepo(m)["contexts"] = append(firstRepo(m)["contexts"].([]any), map[string]any{"kind": "branch"})
		}},
	}
	for _, key := range []string{"version", "providerArn", "audiences", "repositories"} {
		tests = append(tests, invalid{"missing root " + key, "legacy", "/" + key, func(m map[string]any) { delete(m, key) }})
	}
	for _, key := range []string{"owner", "name", "subjectFormat", "contexts"} {
		tests = append(tests, invalid{"missing repo " + key, "legacy", "/repositories/0/" + key, func(m map[string]any) { delete(firstRepo(m), key) }})
	}
	for _, key := range []string{"kind", "name"} {
		tests = append(tests, invalid{"missing context " + key, "legacy", "/repositories/0/contexts/0/" + key, func(m map[string]any) { delete(firstContext(m), key) }})
	}
	for _, key := range []string{"ownerId", "repositoryId"} {
		tests = append(tests, invalid{"missing ID " + key, "immutable", "/repositories/0/" + key, func(m map[string]any) { delete(firstRepo(m), key) }})
		for _, value := range []any{"123", nil, 1} {
			tests = append(tests, invalid{"legacy ID " + key + jsonText(value), "legacy", "/repositories/0/" + key, func(m map[string]any) { firstRepo(m)[key] = value }})
		}
		for _, value := range []any{"", "0", "001", "+1", "-1", "1.0", "1e3", " 1", "1 ", "１２", 1, 1.1, true, nil, []any{}, map[string]any{}} {
			tests = append(tests, invalid{"bad ID " + key + jsonText(value), "immutable", "/repositories/0/" + key, func(m map[string]any) { firstRepo(m)[key] = value }})
		}
	}
	for _, value := range []any{"1", json.Number("1.0"), json.Number("1e0"), 0, 2, true, nil, []any{}, map[string]any{}} {
		tests = append(tests, invalid{"version " + jsonText(value), "legacy", "/version", func(m map[string]any) { m["version"] = value }})
	}
	for _, value := range []any{"", "x", "arn:aws:iam::123:oidc-provider/token.actions.githubusercontent.com", "arn:aws:iam::123456789012:oidc-provider/gitlab.com", strings.Replace(provider, "github", "GitHub", 1), true, nil, 1, []any{}} {
		tests = append(tests, invalid{"provider " + jsonText(value), "legacy", "/providerArn", func(m map[string]any) { m["providerArn"] = value }})
	}
	for _, key := range []string{"audiences", "repositories"} {
		for _, value := range []any{nil, []any{}, map[string]any{}, "x", 1, true} {
			tests = append(tests, invalid{"root array " + key + jsonText(value), "legacy", "/" + key, func(m map[string]any) { m[key] = value }})
		}
	}
	for _, value := range []any{nil, []any{}, map[string]any{}, "x", 1, true} {
		tests = append(tests, invalid{"contexts " + jsonText(value), "legacy", "/repositories/0/contexts", func(m map[string]any) { firstRepo(m)["contexts"] = value }})
	}
	for _, key := range []string{"owner", "name", "subjectFormat"} {
		for _, value := range []any{"", nil, 1, true, []any{}, map[string]any{}} {
			tests = append(tests, invalid{"repo type " + key + jsonText(value), "legacy", "/repositories/0/" + key, func(m map[string]any) { firstRepo(m)[key] = value }})
		}
	}
	for _, key := range []string{"kind", "name"} {
		for _, value := range []any{"", nil, 1, true, []any{}, map[string]any{}} {
			tests = append(tests, invalid{"context type " + key + jsonText(value), "legacy", "/repositories/0/contexts/0/" + key, func(m map[string]any) { firstContext(m)[key] = value }})
		}
	}
	for _, value := range []any{"", nil, 1, true, []any{}, map[string]any{}} {
		tests = append(tests, invalid{"audience " + jsonText(value), "legacy", "/audiences/1", func(m map[string]any) { m["audiences"] = []any{"first", value} }})
	}
	for _, key := range []string{"owner", "name"} {
		for _, value := range []string{" space", "tab\t", "line\n", "/", "colon:", "at@", "star*", "question?", "dé", "\x7f", "\x00"} {
			tests = append(tests, invalid{"component " + key + jsonText(value), "legacy", "/repositories/0/" + key, func(m map[string]any) { firstRepo(m)[key] = value }})
		}
	}
	for _, value := range []string{"\x00", "\n", "\r", "\t", "\x7f", "\u0085"} {
		tests = append(tests, invalid{"control " + jsonText(value), "legacy", "/repositories/0/contexts/0/name", func(m map[string]any) { firstContext(m)["name"] = "x" + value }})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := document(tt.format)
			tt.change(m)
			inv, err := ParseInventory([]byte(jsonText(m)))
			if err == nil || !strings.Contains(err.Error(), tt.pointer) || !reflect.DeepEqual(inv, Inventory{}) {
				t.Fatalf("inventory = %+v, error %v; want error at %q without partial model", inv, err, tt.pointer)
			}
		})
	}
}

func TestStrictInventoryJSON(t *testing.T) {
	valid := jsonText(document("legacy"))
	for _, tt := range []struct{ name, data, pointer string }{
		{"empty", "", ""}, {"truncated", valid[:25], ""}, {"root null", "null", "document root"}, {"root array", "[]", "document root"},
		{"trailing", valid + "{}", ""}, {"garbage", valid + "x", ""},
		{"duplicate version", strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1), "duplicate key"},
		{"duplicate escaped owner", strings.Replace(valid, `"owner":"Octo-Org"`, `"owner":"Octo-Org","\u006fwner":"other"`, 1), "/repositories/0"},
		{"duplicate context", strings.Replace(valid, `"kind":"branch"`, `"kind":"branch","kind":"tag"`, 1), "/repositories/0/contexts/0"},
		{"unpaired surrogate", strings.Replace(valid, `"name":"main"`, `"name":"\ud800"`, 1), "/repositories/0/contexts/0/name"},
		{"literal replacement", strings.Replace(valid, "main", "\ufffd", 1), "/repositories/0/contexts/0/name"},
		{"invalid UTF8", strings.Replace(valid, "main", "\xff", 1), "/repositories/0/contexts/0/name"},
		{"depth in unknown field", strings.Replace(valid, `"version":1`, `"version":1,"extra":`+strings.Repeat("[", 70)+strings.Repeat("]", 70), 1), "nesting exceeds"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if inv, err := ParseInventory([]byte(tt.data)); err == nil || !strings.Contains(err.Error(), tt.pointer) || !reflect.DeepEqual(inv, Inventory{}) {
				t.Fatalf("inventory %+v, error %v; want %q", inv, err, tt.pointer)
			}
		})
	}
}
