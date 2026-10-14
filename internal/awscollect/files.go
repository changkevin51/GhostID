package awscollect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

func digest(b []byte) string   { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func safeID(arn string) string { return digest([]byte(arn)) }

func jsonBytes(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fail("output_encode", 3)
	}
	return append(b, '\n'), nil
}

func reservedName(s string) bool {
	stem := strings.ToUpper(strings.SplitN(s, ".", 2)[0])
	if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$" || stem == "CLOCK$" {
		return true
	}
	return len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9'
}

func outputPath(path string) (string, error) {
	if path == "" || strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") || strings.ContainsFunc(path, unicode.IsControl) {
		return "", fail("output_path", 3)
	}
	for _, part := range strings.Split(strings.ReplaceAll(path, `\`, "/"), "/") {
		if part == "" || part == "." || part == ".." || part == filepath.VolumeName(path) {
			continue
		}
		if reservedName(part) || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || strings.ContainsAny(part, `<>:"|?*`) {
			return "", fail("output_path", 3)
		}
	}
	p, err := filepath.Abs(path)
	if err != nil {
		return "", fail("output_path", 3)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		return "", fail("output_exists", 3)
	}
	name := filepath.Base(p)
	if reservedName(name) || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") || strings.ContainsAny(name, `<>:"|?*`) {
		return "", fail("output_path", 3)
	}
	if err := ancestors(filepath.Dir(p)); err != nil {
		return "", err
	}
	return p, nil
}

func ancestors(parent string) error {
	for {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || reparse(info) {
			return fail("output_parent", 3)
		}
		next := filepath.Dir(parent)
		if next == parent {
			return nil
		}
		parent = next
	}
}

type workspace struct {
	out, stage, scratch, lock string
	ctx                       context.Context
}

func prepare(out string) (workspace, error) {
	w := workspace{out: out, lock: out + ".ghostid-lock"}
	f, err := os.OpenFile(w.lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return workspace{}, fail("output_reserved", 3)
	}
	if f.Close() != nil {
		os.Remove(w.lock)
		return workspace{}, fail("output_reserved", 3)
	}
	parent := filepath.Dir(out)
	w.stage, err = os.MkdirTemp(parent, ".ghostid-aws-staging-")
	if err == nil {
		w.scratch, err = os.MkdirTemp(parent, ".ghostid-aws-private-")
	}
	if err != nil {
		w.close()
		return workspace{}, fail("private_workspace", 3)
	}
	return w, nil
}

func (w workspace) close() {
	if w.stage != "" {
		os.RemoveAll(w.stage)
	}
	if w.scratch != "" {
		os.RemoveAll(w.scratch)
	}
	if w.lock != "" {
		os.Remove(w.lock)
	}
}

func writeAtomic(dir, name string, b []byte) error {
	path := filepath.Join(dir, filepath.FromSlash(name))
	parent := filepath.Dir(path)
	if os.MkdirAll(parent, 0700) != nil {
		return fail("output_write", 3)
	}
	f, err := os.CreateTemp(parent, ".write-")
	if err != nil {
		return fail("output_write", 3)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		err = writeBytes(f, b)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil || os.Rename(tmp, path) != nil {
		return fail("output_write", 3)
	}
	return nil
}

func writeBytes(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func (w workspace) publish(m Manifest, files map[string][]byte) error {
	if m.ExitCode != 3 && w.ctx != nil && w.ctx.Err() != nil {
		return fail("collection_interrupted", 3)
	}
	if os.RemoveAll(w.scratch) != nil {
		return fail("private_cleanup", 3)
	}
	if err := validateManifest(m, files); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	total := 0
	for name, b := range files {
		names = append(names, name)
		total += len(b)
	}
	manifest, err := jsonBytes(m)
	if err != nil {
		return err
	}
	if total+len(manifest) > m.Limits.ArtifactBytes {
		return fail("output_limit", 3)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writeAtomic(w.stage, name, files[name]); err != nil {
			return err
		}
		b, err := os.ReadFile(filepath.Join(w.stage, filepath.FromSlash(name)))
		if err != nil || digest(b) != digest(files[name]) {
			return fail("output_hash", 3)
		}
	}
	if err := writeAtomic(w.stage, "collection.json", manifest); err != nil {
		return err
	}
	if _, err := outputPath(w.out); err != nil {
		return err
	}
	if m.ExitCode != 3 && w.ctx != nil && w.ctx.Err() != nil {
		return fail("collection_interrupted", 3)
	}
	if os.Rename(w.stage, w.out) != nil {
		return fail("output_publish", 3)
	}
	return nil
}
