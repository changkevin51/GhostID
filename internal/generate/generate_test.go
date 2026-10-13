package generate

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
)

func rows(t *testing.T, inv Inventory) []policy.Identity {
	t.Helper()
	ids, err := Generate(inv)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestLiteralSubjects(t *testing.T) {
	for _, tt := range []struct{ format, kind, name, want string }{
		{"legacy", "branch", "main", "repo:Octo-Org/Repo:ref:refs/heads/main"},
		{"legacy", "tag", "v1", "repo:Octo-Org/Repo:ref:refs/tags/v1"},
		{"legacy", "environment", "Production:V1", "repo:Octo-Org/Repo:environment:Production%3AV1"},
		{"legacy", "pull_request", "", "repo:Octo-Org/Repo:pull_request"},
		{"immutable", "branch", "main", "repo:Octo-Org@123456/Repo@456789:ref:refs/heads/main"},
		{"immutable", "tag", "v1", "repo:Octo-Org@123456/Repo@456789:ref:refs/tags/v1"},
		{"immutable", "environment", "Production:V1", "repo:Octo-Org@123456/Repo@456789:environment:Production%3AV1"},
		{"immutable", "pull_request", "", "repo:Octo-Org@123456/Repo@456789:pull_request"},
		{"legacy", "branch", "feature/demo", "repo:Octo-Org/Repo:ref:refs/heads/feature/demo"},
		{"legacy", "branch", "Main", "repo:Octo-Org/Repo:ref:refs/heads/Main"},
		{"legacy", "tag", "main", "repo:Octo-Org/Repo:ref:refs/tags/main"},
		{"legacy", "tag", "release/demo", "repo:Octo-Org/Repo:ref:refs/tags/release/demo"},
		{"legacy", "branch", "part:two", "repo:Octo-Org/Repo:ref:refs/heads/part%3Atwo"},
		{"legacy", "environment", "Production%3AV1", "repo:Octo-Org/Repo:environment:Production%3AV1"},
		{"legacy", "environment", "%253A:%3a/Prod", "repo:Octo-Org/Repo:environment:%253A%3A%3a/Prod"},
		{"legacy", "branch", "literal*?", "repo:Octo-Org/Repo:ref:refs/heads/literal*?"},
		{"legacy", "branch", " main ", "repo:Octo-Org/Repo:ref:refs/heads/ main "},
		{"immutable", "environment", "déploiement", "repo:Octo-Org@123456/Repo@456789:environment:déploiement"},
		{"immutable", "environment", "de\u0301ploiement", "repo:Octo-Org@123456/Repo@456789:environment:de\u0301ploiement"},
	} {
		t.Run(tt.format+" "+tt.kind+" "+tt.name, func(t *testing.T) {
			inv := Inventory{ProviderArn: provider, Audiences: []string{"CustomAudience"}, Repositories: []Repository{{Owner: "Octo-Org", Name: "Repo", SubjectFormat: tt.format, Contexts: []Context{{Kind: tt.kind, Name: tt.name}}}}}
			if tt.format == "immutable" {
				inv.Repositories[0].OwnerID, inv.Repositories[0].RepositoryID = "123456", "456789"
			}
			want := []policy.Identity{{ProviderArn: provider, Aud: "CustomAudience", Sub: tt.want}}
			if got := rows(t, inv); !reflect.DeepEqual(got, want) {
				t.Fatalf("identities = %+v, want %+v", got, want)
			}
		})
	}
}

func TestOrderAndDeduplication(t *testing.T) {
	inv := Inventory{ProviderArn: provider, Audiences: []string{"aud-B", "aud-A", "aud-B"}, Repositories: []Repository{
		{Owner: "Org", Name: "One", SubjectFormat: "legacy", Contexts: []Context{{Kind: "tag", Name: "main"}, {Kind: "branch", Name: "main"}, {Kind: "tag", Name: "main"}}},
		{Owner: "Other", Name: "Two", SubjectFormat: "legacy", Contexts: []Context{{Kind: "pull_request"}}},
		{Owner: "Org", Name: "One", SubjectFormat: "legacy", Contexts: []Context{{Kind: "tag", Name: "main"}}},
	}}
	want := []policy.Identity{
		{ProviderArn: provider, Aud: "aud-B", Sub: "repo:Org/One:ref:refs/tags/main"},
		{ProviderArn: provider, Aud: "aud-A", Sub: "repo:Org/One:ref:refs/tags/main"},
		{ProviderArn: provider, Aud: "aud-B", Sub: "repo:Org/One:ref:refs/heads/main"},
		{ProviderArn: provider, Aud: "aud-A", Sub: "repo:Org/One:ref:refs/heads/main"},
		{ProviderArn: provider, Aud: "aud-B", Sub: "repo:Other/Two:pull_request"},
		{ProviderArn: provider, Aud: "aud-A", Sub: "repo:Other/Two:pull_request"},
	}
	got := rows(t, inv)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("source-order full tuples = %+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(rows(t, inv), want) {
		t.Fatal("generation changed on repeated call")
	}
	// First occurrence also wins when colon encoding creates an identical tuple.
	inv.Audiences = []string{"a"}
	inv.Repositories = []Repository{{Owner: "Org", Name: "One", SubjectFormat: "legacy", Contexts: []Context{{Kind: "environment", Name: "A:B"}, {Kind: "branch", Name: "dev"}, {Kind: "environment", Name: "A%3AB"}}}}
	want = []policy.Identity{{ProviderArn: provider, Aud: "a", Sub: "repo:Org/One:environment:A%3AB"}, {ProviderArn: provider, Aud: "a", Sub: "repo:Org/One:ref:refs/heads/dev"}}
	if got := rows(t, inv); !reflect.DeepEqual(got, want) {
		t.Errorf("encoded collision order = %+v, want %+v", got, want)
	}
}

func TestDistinctTuples(t *testing.T) {
	inv := Inventory{ProviderArn: provider, Audiences: []string{"sts.amazonaws.com", "https://github.com/ghostid-lab"}, Repositories: []Repository{
		{Owner: "Org", Name: "Repo", SubjectFormat: "immutable", OwnerID: "123", RepositoryID: "456", Contexts: []Context{{Kind: "branch", Name: "main"}}},
		{Owner: "Other", Name: "Repo", SubjectFormat: "immutable", OwnerID: "123", RepositoryID: "456", Contexts: []Context{{Kind: "branch", Name: "main"}}},
		{Owner: "Org", Name: "Other", SubjectFormat: "immutable", OwnerID: "123", RepositoryID: "456", Contexts: []Context{{Kind: "branch", Name: "main"}}},
		{Owner: "Org", Name: "Repo", SubjectFormat: "immutable", OwnerID: "999", RepositoryID: "456", Contexts: []Context{{Kind: "branch", Name: "main"}}},
		{Owner: "Org", Name: "Repo", SubjectFormat: "immutable", OwnerID: "123", RepositoryID: "999", Contexts: []Context{{Kind: "branch", Name: "main"}}},
	}}
	got := rows(t, inv)
	subjects := []string{"repo:Org@123/Repo@456:ref:refs/heads/main", "repo:Other@123/Repo@456:ref:refs/heads/main", "repo:Org@123/Other@456:ref:refs/heads/main", "repo:Org@999/Repo@456:ref:refs/heads/main", "repo:Org@123/Repo@999:ref:refs/heads/main"}
	var want []policy.Identity
	for _, sub := range subjects {
		want = append(want, policy.Identity{ProviderArn: provider, Aud: "sts.amazonaws.com", Sub: sub}, policy.Identity{ProviderArn: provider, Aud: "https://github.com/ghostid-lab", Sub: sub})
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("different tuples = %+v, want %+v", got, want)
	}
	inv.ProviderArn = "arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com"
	other := rows(t, inv)
	if other[0].ProviderArn != "arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com" || other[0] == got[0] || len(other) != 10 {
		t.Errorf("provider change collapsed identities: %+v", other)
	}
}

func TestLimit(t *testing.T) {
	makeInventory := func(audiences, contexts int, duplicate bool) Inventory {
		inv := Inventory{ProviderArn: provider, Audiences: make([]string, audiences), Repositories: []Repository{{Owner: "Org", Name: "Repo", SubjectFormat: "legacy", Contexts: make([]Context, contexts)}}}
		for i := range inv.Audiences {
			inv.Audiences[i] = "aud-" + strconv.Itoa(i)
			if duplicate {
				inv.Audiences[i] = "same"
			}
		}
		for i := range inv.Repositories[0].Contexts {
			name := "branch-" + strconv.Itoa(i)
			if duplicate {
				name = "same"
			}
			inv.Repositories[0].Contexts[i] = Context{Kind: "branch", Name: name}
		}
		return inv
	}
	inv := makeInventory(100, 100, false)
	if parsed, err := ParseInventory([]byte(inventoryText(inv))); err != nil || !reflect.DeepEqual(parsed, inv) {
		t.Fatalf("exact-cap parse: %+v %v", parsed, err)
	}
	got := rows(t, inv)
	if len(got) != 10000 || got[0] != (policy.Identity{ProviderArn: provider, Aud: "aud-0", Sub: "repo:Org/Repo:ref:refs/heads/branch-0"}) || got[9999] != (policy.Identity{ProviderArn: provider, Aud: "aud-99", Sub: "repo:Org/Repo:ref:refs/heads/branch-99"}) {
		t.Fatalf("exact-cap boundary rows = %d, first %+v, last %+v", len(got), got[0], got[len(got)-1])
	}
	if len(rows(t, makeInventory(100, 100, true))) != 1 {
		t.Fatal("exact-cap duplicates did not deduplicate")
	}
	if _, err := ParseInventory([]byte(inventoryText(makeInventory(100, 100, true)))); err != nil {
		t.Fatalf("exact-cap duplicate parse: %v", err)
	}
	for _, tt := range []struct {
		name    string
		inv     Inventory
		pointer string
	}{
		{"over cap", makeInventory(100, 101, false), "/repositories/0/contexts"},
		{"duplicates before cap", makeInventory(100, 101, true), "/repositories/0/contexts"},
		{"audiences over cap", makeInventory(10001, 1, true), "/repositories/0/contexts"},
		{"contexts over cap", makeInventory(1, 10001, true), "/repositories/0/contexts"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Generate(tt.inv); err == nil || got != nil || !strings.Contains(err.Error(), tt.pointer) {
				t.Fatalf("rows=%d error=%v; want cap error without rows", len(got), err)
			}
			if parsed, err := ParseInventory([]byte(inventoryText(tt.inv))); err == nil || !reflect.DeepEqual(parsed, Inventory{}) || !strings.Contains(err.Error(), tt.pointer) {
				t.Fatalf("parsed=%+v error=%v; want cap error", parsed, err)
			}
		})
	}
	inv = makeInventory(100, 60, true)
	inv.Repositories = append(inv.Repositories, Repository{Owner: "Other", Name: "Repo", SubjectFormat: "legacy", Contexts: makeInventory(1, 41, true).Repositories[0].Contexts})
	if got, err := Generate(inv); err == nil || got != nil || !strings.Contains(err.Error(), "/repositories/1/contexts") {
		t.Fatalf("sum over cap: rows=%d error=%v", len(got), err)
	}
}

func inventoryText(inv Inventory) string {
	var repos []any
	for _, r := range inv.Repositories {
		var contexts []any
		for _, c := range r.Contexts {
			item := map[string]any{"kind": c.Kind}
			if c.Kind != "pull_request" {
				item["name"] = c.Name
			}
			contexts = append(contexts, item)
		}
		repo := map[string]any{"owner": r.Owner, "name": r.Name, "subjectFormat": r.SubjectFormat, "contexts": contexts}
		if r.SubjectFormat == "immutable" {
			repo["ownerId"], repo["repositoryId"] = r.OwnerID, r.RepositoryID
		}
		repos = append(repos, repo)
	}
	return jsonText(map[string]any{"version": 1, "providerArn": inv.ProviderArn, "audiences": inv.Audiences, "repositories": repos})
}

func TestRoundTripUnicode(t *testing.T) {
	m := document("legacy")
	m["audiences"] = []any{"stś", "*", " audience "}
	firstRepo(m)["contexts"] = []any{map[string]any{"kind": "branch", "name": "déploiement"}, map[string]any{"kind": "branch", "name": "de\u0301ploiement"}}
	inv, err := ParseInventory([]byte(jsonText(m)))
	if err != nil {
		t.Fatal(err)
	}
	ids := rows(t, inv)
	b, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	candidates, err := check.ParseCandidates(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []policy.Identity{
		{ProviderArn: provider, Aud: "stś", Sub: "repo:Octo-Org/Repo:ref:refs/heads/déploiement"}, {ProviderArn: provider, Aud: "*", Sub: "repo:Octo-Org/Repo:ref:refs/heads/déploiement"}, {ProviderArn: provider, Aud: " audience ", Sub: "repo:Octo-Org/Repo:ref:refs/heads/déploiement"},
		{ProviderArn: provider, Aud: "stś", Sub: "repo:Octo-Org/Repo:ref:refs/heads/de\u0301ploiement"}, {ProviderArn: provider, Aud: "*", Sub: "repo:Octo-Org/Repo:ref:refs/heads/de\u0301ploiement"}, {ProviderArn: provider, Aud: " audience ", Sub: "repo:Octo-Org/Repo:ref:refs/heads/de\u0301ploiement"},
	}
	if !reflect.DeepEqual(ids, want) || len(candidates) != 6 {
		t.Fatalf("Unicode generated/parsed rows = %+v / %+v, want %+v", ids, candidates, want)
	}
	pointers := []string{"/0", "/1", "/2", "/3", "/4", "/5"}
	for i, c := range candidates {
		if c.Identity != want[i] || c.Pointer != pointers[i] {
			t.Errorf("parsed candidate %d = %+v", i, c)
		}
	}
}

func TestDeterminismAndPermutations(t *testing.T) {
	first := `{"version":1,"providerArn":"` + provider + `","audiences":["a","b"],"repositories":[{"owner":"Org","name":"One","subjectFormat":"legacy","contexts":[{"kind":"branch","name":"dev"},{"kind":"tag","name":"v1"}]},{"owner":"Other","name":"Two","subjectFormat":"legacy","contexts":[{"kind":"pull_request"}]}]}`
	second := `{"repositories":[{"contexts":[{"name":"dev","kind":"branch"},{"name":"v1","kind":"tag"}],"subjectFormat":"legacy","name":"One","owner":"Org"},{"contexts":[{"kind":"pull_request"}],"name":"Two","owner":"Other","subjectFormat":"legacy"}],"audiences":["a","b"],"providerArn":"` + provider + `","version":1}`
	var canonical []byte
	var original Inventory
	for _, data := range []string{first, second} {
		inv, err := ParseInventory([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		original = inv
		for i := 0; i < 50; i++ {
			b, err := json.Marshal(rows(t, inv))
			if err != nil {
				t.Fatal(err)
			}
			if canonical == nil {
				canonical = b
			} else if string(canonical) != string(b) {
				t.Fatal("object keys/repeated input changed output")
			}
		}
	}
	wantSet := map[policy.Identity]bool{
		{ProviderArn: provider, Aud: "a", Sub: "repo:Org/One:ref:refs/heads/dev"}: true, {ProviderArn: provider, Aud: "b", Sub: "repo:Org/One:ref:refs/heads/dev"}: true,
		{ProviderArn: provider, Aud: "a", Sub: "repo:Org/One:ref:refs/tags/v1"}: true, {ProviderArn: provider, Aud: "b", Sub: "repo:Org/One:ref:refs/tags/v1"}: true,
		{ProviderArn: provider, Aud: "a", Sub: "repo:Other/Two:pull_request"}: true, {ProviderArn: provider, Aud: "b", Sub: "repo:Other/Two:pull_request"}: true,
	}
	for mask := 0; mask < 8; mask++ {
		inv := original
		inv.Audiences = slices.Clone(original.Audiences)
		inv.Repositories = slices.Clone(original.Repositories)
		inv.Repositories[0].Contexts = slices.Clone(original.Repositories[0].Contexts)
		if mask&1 != 0 {
			slices.Reverse(inv.Audiences)
		}
		if mask&2 != 0 {
			slices.Reverse(inv.Repositories[0].Contexts)
		}
		if mask&4 != 0 {
			slices.Reverse(inv.Repositories)
		}
		got := rows(t, inv)
		set := map[policy.Identity]bool{}
		for _, v := range got {
			set[v] = true
		}
		if !reflect.DeepEqual(set, wantSet) || len(got) != 6 {
			t.Errorf("permutation %d changed tuple set: %+v", mask, got)
		}
	}
}

func TestNoFallbackOrEmptyOutput(t *testing.T) {
	for _, inv := range []Inventory{{}, {Audiences: []string{"a"}}, {Audiences: []string{"a"}, Repositories: []Repository{{}}}, {Audiences: []string{"a"}, Repositories: []Repository{{SubjectFormat: "custom", Contexts: []Context{{Kind: "branch", Name: "main"}}}}}, {Audiences: []string{"a"}, Repositories: []Repository{{SubjectFormat: "legacy", Contexts: []Context{{Kind: "unknown"}}}}}} {
		if got, err := Generate(inv); err == nil || got != nil {
			t.Errorf("generated invalid inventory: %+v %v", got, err)
		}
	}
}
