package lab

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func regular(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular file: %q", path)
	}
	return os.ReadFile(path)
}

func put(root, path string, b []byte) error {
	full := filepath.Join(root, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		return err
	}
	return os.WriteFile(full, b, 0600)
}

func sourceFiles(root string) ([]Hash, map[string][]byte, error) {
	data := make(map[string][]byte)
	for _, sub := range []string{"modules", "render", "offline-plan", "cloud"} {
		err := filepath.WalkDir(filepath.Join(root, sub), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if entry.Name() == ".terraform" || entry.Name() == "private" || entry.Name() == "exports" {
					return filepath.SkipDir
				}
				return nil
			}
			name := entry.Name()
			if !strings.HasSuffix(name, ".tf") && !strings.HasSuffix(name, ".tftest.hcl") && name != ".terraform.lock.hcl" {
				return nil
			}
			b, err := regular(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			data[filepath.ToSlash(rel)] = b
			return nil
		})
		if err != nil {
			return nil, nil, fmt.Errorf("lab source: %w", err)
		}
	}
	var hashes []Hash
	for path, b := range data {
		hashes = append(hashes, Hash{path, digest(b)})
	}
	sortedHashes(hashes)
	return hashes, data, nil
}

func copySources(root string, data map[string][]byte) error {
	for path, b := range data {
		if err := put(root, path, b); err != nil {
			return err
		}
	}
	return nil
}

func canonical(path string) bool {
	if path == "" || strings.ContainsAny(path, "\\:\x00") || strings.HasPrefix(path, "/") {
		return false
	}
	for _, p := range strings.Split(path, "/") {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}

func verifyArtifacts(root string, m Manifest) error {
	_, err := loadArtifacts(root, m)
	return err
}

// Return the bytes that were verified, rather than checking and later rereading
// mutable parent files after Terraform has run.
func loadArtifacts(root string, m Manifest) (map[string][]byte, error) {
	want := []string{"candidates.json", "contract.json", "input.tfvars.json", "inventory.json",
		"policy-broad.json", "policy-corrected.json", "policy-narrow.json", "resource.txt", "role.txt"}
	if len(m.Artifacts) != len(want) {
		return nil, fmt.Errorf("bundle: incomplete artifact manifest")
	}
	data := make(map[string][]byte)
	for i, h := range m.Artifacts {
		if h.Path != want[i] || !canonical(h.Path) {
			return nil, fmt.Errorf("bundle: unexpected/unsorted artifact")
		}
		b, err := regular(filepath.Join(root, h.Path))
		if err != nil || digest(b) != h.SHA256 {
			return nil, fmt.Errorf("bundle: artifact hash mismatch for %q", h.Path)
		}
		data[h.Path] = b
	}
	return data, nil
}

func verifySources(got, recorded []Hash) error {
	if !slices.Equal(got, recorded) {
		return fmt.Errorf("bundle: lab source/lock hashes changed; render again")
	}
	return nil
}
