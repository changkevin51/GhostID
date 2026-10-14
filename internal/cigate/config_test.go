package cigate

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	valid := `{"version":1,"policy":"policies/a b.json","contract":"contract.json","inventory":"inventory.json","roleArn":"role"}`
	c, err := parseConfig([]byte(valid))
	if err != nil || c.Policy != "policies/a b.json" {
		t.Fatalf("spaces lost: %+v %v", c, err)
	}
	for _, p := range []string{"", "/absolute", "C:/absolute", "a\\b", "a//b", "./a", "a/../b", "a/.", "a/", "a\x00b"} {
		b, _ := json.Marshal(p)
		if _, err := parseConfig([]byte(strings.Replace(valid, `"policies/a b.json"`, string(b), 1))); err == nil {
			t.Fatalf("accepted path %q", p)
		}
	}
	for _, bad := range []string{
		strings.Replace(valid, `"version":1`, `"version":2`, 1),
		strings.Replace(valid, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(valid, `"roleArn":"role"`, `"other":"role"`, 1),
		valid + "{}",
	} {
		if _, err := parseConfig([]byte(bad)); err == nil {
			t.Fatalf("accepted invalid config %s", bad)
		}
	}
}

func TestKnownDigest(t *testing.T) {
	if digest([]byte("abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("incorrect SHA-256")
	}
}
