package cigate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTreeModesAndControls(t *testing.T) {
	root := t.TempDir()
	testCommand(t, root, "git", "init", "--quiet")
	testCommand(t, root, "git", "config", "core.autocrlf", "false")
	testWrite(t, root, "contract.json", []byte("base"))
	testWrite(t, root, "inventory.json", []byte("inventory"))
	testWrite(t, root, "a [literal] space.json", []byte("abc"))
	testWrite(t, root, "cmd/ghostid-ci/existing.go", []byte("helper"))
	baseSHA := testCommit(t, root)
	base, err := readTree(context.Background(), root, baseSHA)
	if err != nil {
		t.Fatal(err)
	}
	// A replaced working file cannot affect exact tree/blob reads.
	testWrite(t, root, "a [literal] space.json", []byte("working"))
	data, info, err := base.blob(context.Background(), "a [literal] space.json", true)
	if err != nil || string(data) != "abc" || info.Mode != "100644" ||
		info.SHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("literal tree read failed: %q %+v %v", data, info, err)
	}
	testCommand(t, root, "git", "checkout", "--", "a [literal] space.json")
	testWrite(t, root, "link-bytes", []byte("contract.json"))
	oid := strings.TrimSpace(string(testCommand(t, root, "git", "hash-object", "-w", "link-bytes")))
	// Populate modes directly in the index: no OS symlink privileges required.
	testCommand(t, root, "git", "update-index", "--add", "--cacheinfo", "120000,"+oid+",symlink.json")
	testCommand(t, root, "git", "update-index", "--add", "--cacheinfo", "160000,"+baseSHA+",submodule")
	testWrite(t, root, "lfs.json", []byte("version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 3\n"))
	testWrite(t, root, "cmd/ghostid-ci/added.go", []byte("new helper"))
	testCommand(t, root, "git", "rm", "--", "cmd/ghostid-ci/existing.go")
	testCommand(t, root, "git", "add", "--", "lfs.json", "cmd/ghostid-ci/added.go")
	testCommand(t, root, "git", "update-index", "--chmod=+x", "contract.json")
	testCommand(t, root, "git", "-c", "user.name=GhostID test", "-c", "user.email=test@example.invalid", "commit", "-m", "temporary object modes")
	headSHA := strings.TrimSpace(string(testCommand(t, root, "git", "rev-parse", "HEAD")))
	head, err := readTree(context.Background(), root, headSHA)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"symlink.json", "submodule", "lfs.json", "absent"} {
		if _, _, err := head.blob(context.Background(), p, true); err == nil {
			t.Fatalf("accepted unavailable input %s", p)
		}
	}
	changed := controlChanges(base, head, Config{Contract: "contract.json", Inventory: "inventory.json"})
	want := []string{"cmd/ghostid-ci/added.go", "cmd/ghostid-ci/existing.go", "contract.json"}
	if strings.Join(changed, "|") != strings.Join(want, "|") {
		t.Fatalf("control addition/deletion/mode lost: %v", changed)
	}
	// Git replacement objects must not reinterpret snapshots.
	newOID := strings.TrimSpace(string(testCommand(t, root, "git", "hash-object", "-w", "lfs.json")))
	testCommand(t, root, "git", "replace", "-f", oid, newOID)
	got, _, err := head.blob(context.Background(), "symlink.json", false)
	if err != nil || string(got) != "contract.json" {
		t.Fatal("replacement object changed original blob")
	}
	if _, err := readTree(context.Background(), filepath.Join(root, "cmd"), headSHA); err == nil {
		t.Fatal("subdirectory masqueraded as revision root")
	}
	if _, err := os.Stat(filepath.Join(root, "lfs.json")); err != nil {
		t.Fatal(err)
	}
}
