package cigate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

type entry struct {
	mode, kind, oid, path string
}

type tree struct {
	root, sha string
	files     map[string]entry
}

func git(ctx context.Context, root string, args ...string) ([]byte, error) {
	a := append([]string{"--no-replace-objects", "--literal-pathspecs", "-C", root}, args...)
	r := execute(ctx, "", "git", a)
	if r.err != nil {
		return nil, r.err
	}
	if r.exit == nil || *r.exit != 0 {
		return nil, fmt.Errorf("Git acquisition failed for %q (diagnostic %q)", root, string(r.stderr))
	}
	return r.stdout, nil
}

func readTree(ctx context.Context, root, sha string) (tree, error) {
	t := tree{root: root, sha: sha, files: map[string]entry{}}
	if !shaPattern.MatchString(sha) {
		return t, fmt.Errorf("revision must be a full lowercase 40-character SHA")
	}
	for _, rev := range []string{sha + "^{commit}", "HEAD^{commit}"} {
		data, err := git(ctx, root, "rev-parse", "--verify", rev)
		if err != nil || strings.TrimSpace(string(data)) != sha {
			return t, fmt.Errorf("checkout %q does not resolve %q to requested SHA %s", root, rev, sha)
		}
	}
	top, err := git(ctx, root, "rev-parse", "--show-toplevel")
	if err != nil {
		return t, err
	}
	want, err := filepath.EvalSymlinks(root)
	if err != nil {
		return t, err
	}
	got, err := filepath.EvalSymlinks(strings.TrimSpace(string(top)))
	if err != nil || filepath.Clean(got) != filepath.Clean(want) {
		return t, fmt.Errorf("root must name the checkout's top-level directory")
	}
	data, err := git(ctx, root, "ls-tree", "-r", "-z", "--full-tree", sha)
	if err != nil {
		return t, err
	}
	for _, record := range bytes.Split(data, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		parts := bytes.SplitN(record, []byte{'\t'}, 2)
		if len(parts) != 2 {
			return t, fmt.Errorf("invalid Git tree record")
		}
		fields := strings.Fields(string(parts[0]))
		if len(fields) != 3 || !shaPattern.MatchString(fields[2]) {
			return t, fmt.Errorf("invalid Git object record")
		}
		p := string(parts[1])
		if _, dup := t.files[p]; dup {
			return t, fmt.Errorf("ambiguous Git path %q", p)
		}
		t.files[p] = entry{fields[0], fields[1], fields[2], p}
	}
	return t, nil
}

func (t tree) blob(ctx context.Context, p string, consumed bool) ([]byte, Input, error) {
	e, ok := t.files[p]
	i := Input{Revision: t.sha, Path: p, Mode: e.mode, BlobID: e.oid}
	if !ok {
		return nil, i, fmt.Errorf("missing Git path %q at %s", p, t.sha)
	}
	if e.kind != "blob" || (consumed && e.mode != "100644" && e.mode != "100755") {
		return nil, i, fmt.Errorf("path %q is not a regular Git blob (mode %s)", p, e.mode)
	}
	data, err := git(ctx, t.root, "cat-file", "blob", e.oid)
	if err != nil {
		return nil, i, err
	}
	i.SHA256 = digest(data)
	if consumed && bytes.HasPrefix(data, []byte("version https://git-lfs.github.com/spec/v1")) {
		return nil, i, fmt.Errorf("Git LFS pointer is unavailable input at %q", p)
	}
	i.Consumed = consumed
	return data, i, nil
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func controlChanges(base, head tree, c Config) []string {
	paths := map[string]bool{}
	for _, t := range []tree{base, head} {
		for p := range t.files {
			if protected(p, c) {
				paths[p] = true
			}
		}
	}
	var changed = []string{}
	for p := range paths {
		b, bok := base.files[p]
		h, hok := head.files[p]
		if bok != hok || b.mode != h.mode || b.kind != h.kind || b.oid != h.oid {
			changed = append(changed, p)
		}
	}
	sort.Strings(changed)
	return changed
}
