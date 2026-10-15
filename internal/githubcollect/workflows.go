package githubcollect

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

type treeEntry struct {
	path, mode, kind, sha string
	size                  *int
}

func (e *engine) tree(ctx context.Context, i int, sha, endpoint string) ([]treeEntry, error) {
	res, err := e.get(ctx, i, endpoint, e.base(i)+"/git/trees/"+sha, nil)
	if err != nil {
		return nil, err
	}
	m, err := object(res.value)
	if err != nil {
		return nil, err
	}
	if m["sha"] != sha {
		return nil, fail("tree_identity", 3)
	}
	truncated, ok := m["truncated"].(bool)
	if !ok {
		return nil, fail("tree_schema", 3)
	}
	if truncated {
		return nil, fail("tree_truncated", 2)
	}
	a, ok := m["tree"].([]any)
	if !ok {
		return nil, fail("tree_schema", 3)
	}
	if len(a) > e.d.limits.TreeEntries {
		return nil, fail("tree_limit", 2)
	}
	rows, seen := []treeEntry{}, map[string]bool{}
	for _, v := range a {
		x, err := object(v)
		if err != nil {
			return nil, err
		}
		var r treeEntry
		for _, field := range []struct {
			key string
			dst *string
			max int
		}{{"path", &r.path, 65536}, {"mode", &r.mode, 6}, {"type", &r.kind, 16}, {"sha", &r.sha, 40}} {
			if *field.dst, ok = text(x[field.key], field.max); !ok {
				return nil, fail("tree_schema", 3)
			}
		}
		if strings.ContainsAny(r.path, "/\x00") || r.path == "." || r.path == ".." || !shaPattern.MatchString(r.sha) || seen[r.path] {
			return nil, fail("tree_schema", 3)
		}
		seen[r.path] = true
		if v, exists := x["size"]; exists {
			n, ok := countValue(v)
			if !ok {
				return nil, fail("tree_schema", 3)
			}
			r.size = &n
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(a, b int) bool { return rows[a].path < rows[b].path })
	return rows, nil
}

func childTree(rows []treeEntry, name string) (*treeEntry, error) {
	for _, r := range rows {
		if r.path == name {
			if r.mode != "040000" || r.kind != "tree" {
				return nil, fail("workflow_directory_mode", 2)
			}
			return &r, nil
		}
	}
	return nil, nil
}

func (e *engine) snapshot(ctx context.Context, i int) {
	r := &e.m.Repositories[i]
	r.Snapshot.Status = "incomplete"
	problem := func(endpoint string, err error) { e.add(i, "workflows", endpoint, nil, err) }
	b, t := coverage(r, "branches"), coverage(r, "tags")
	if b != nil && t != nil && b.Status == "complete" && t.Status == "complete" && len(r.Branches) == 0 && len(r.Tags) == 0 {
		r.Snapshot.Status = "empty_repository"
		return
	}
	var observed *Ref
	for _, ref := range r.Branches {
		if ref.Name == r.Before.DefaultBranch {
			observed = &ref
			break
		}
	}
	if observed == nil {
		problem("default_branch_before", fail("default_branch_not_observed", 2))
		return
	}
	var err error
	r.DefaultRefBefore, err = e.branch(ctx, i, false)
	if err != nil {
		problem("default_branch_before", err)
		return
	}
	if observed.SHA != r.DefaultRefBefore.SHA {
		problem("default_branch_before", fail("default_branch_drift", 2))
		return
	}
	sha := r.DefaultRefBefore.SHA
	r.Snapshot.Commit = &sha
	res, err := e.get(ctx, i, "commit", e.base(i)+"/git/commits/"+sha, nil)
	if err != nil {
		problem("commit", err)
		return
	}
	m, err := object(res.value)
	if err != nil {
		problem("commit", err)
		return
	}
	tree, err := object(m["tree"])
	if err != nil || m["sha"] != sha {
		problem("commit", fail("commit_schema", 3))
		return
	}
	root, ok := tree["sha"].(string)
	if !ok || !shaPattern.MatchString(root) {
		problem("commit", fail("commit_schema", 3))
		return
	}
	r.Snapshot.RootTree = &root
	rows, err := e.tree(ctx, i, root, "root_tree")
	if err != nil {
		problem("root_tree", err)
		return
	}
	for _, dir := range []string{".github", "workflows"} {
		child, err := childTree(rows, dir)
		if err != nil {
			problem("workflow_tree", err)
			return
		}
		if child == nil {
			r.Snapshot.Status = "directory_absent"
			return
		}
		endpoint := "github_tree"
		if dir == "workflows" {
			endpoint = "workflow_tree"
			r.Snapshot.Tree = &child.sha
		}
		rows, err = e.tree(ctx, i, child.sha, endpoint)
		if err != nil {
			problem(endpoint, err)
			return
		}
	}
	r.Snapshot.Status = "complete"
	selected := 0
	for _, item := range rows {
		if !strings.HasSuffix(item.path, ".yml") && !strings.HasSuffix(item.path, ".yaml") {
			continue
		}
		if item.kind == "tree" {
			continue
		}
		selected++
		uncaptured := func(code string) {
			r.Snapshot.Uncaptured = append(r.Snapshot.Uncaptured, WorkflowFailure{".github/workflows/" + item.path, item.mode, item.sha, item.size, code})
		}
		if selected > e.d.limits.WorkflowFiles || e.workflowFiles >= e.d.limits.AllWorkflowFiles {
			uncaptured("workflow_file_limit")
			problem("blob", fail("workflow_file_limit", 2))
			r.Snapshot.Status = "incomplete"
			break
		}
		if item.kind != "blob" || item.mode != "100644" && item.mode != "100755" {
			uncaptured("workflow_file_mode")
			problem("blob", fail("workflow_file_mode", 2))
			r.Snapshot.Status = "incomplete"
			continue
		}
		if item.size == nil {
			uncaptured("blob_size_schema")
			problem("blob", fail("blob_size_schema", 3))
			r.Snapshot.Status = "incomplete"
			continue
		}
		if *item.size > e.d.limits.BlobBytes || *item.size > e.d.limits.WorkflowBytes-e.workflowBytes {
			uncaptured("workflow_byte_limit")
			problem("blob", fail("workflow_byte_limit", 2))
			r.Snapshot.Status = "incomplete"
			continue
		}
		data, op, err := e.blob(ctx, i, item)
		if err != nil {
			uncaptured(Code(err))
			problem("blob", err)
			r.Snapshot.Status = "incomplete"
			if e.stopped {
				break
			}
			continue
		}
		path := ".github/workflows/" + item.path
		file := "repositories/" + r.Key + "/workflows/" + digest([]byte(path)) + ".bin"
		if !e.store(i, file, data) {
			uncaptured("artifact_withheld")
			r.Snapshot.Status = "incomplete"
			continue
		}
		e.workflowFiles++
		e.workflowBytes += len(data)
		r.Snapshot.Workflows = append(r.Snapshot.Workflows, Workflow{path, item.mode, sha, *r.Snapshot.Tree, item.sha, len(data), e.d.now().UTC(), op, Artifact{file, digest(data)}})
		for j := range r.Catalog {
			if r.Catalog[j].Path == path {
				r.Catalog[j].Relationship = "source_present"
			}
		}
	}
}

func (e *engine) blob(ctx context.Context, i int, item treeEntry) ([]byte, int, error) {
	res, err := e.get(ctx, i, "blob", e.base(i)+"/git/blobs/"+item.sha, nil)
	if err != nil {
		return nil, 0, err
	}
	m, err := object(res.value)
	if err != nil {
		return nil, 0, err
	}
	size, ok := countValue(m["size"])
	if !ok || size != *item.size || m["sha"] != item.sha || m["encoding"] != "base64" {
		return nil, 0, fail("blob_schema", 3)
	}
	content, ok := m["content"].(string)
	if !ok {
		return nil, 0, fail("blob_schema", 3)
	}
	content = strings.NewReplacer("\r", "", "\n", "").Replace(content)
	if len(content) != base64.StdEncoding.EncodedLen(size) {
		return nil, 0, fail("blob_encoding", 3)
	}
	b, err := base64.StdEncoding.Strict().DecodeString(content)
	if err != nil || len(b) != size {
		return nil, 0, fail("blob_encoding", 3)
	}
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	if hex.EncodeToString(h.Sum(nil)) != item.sha {
		return nil, 0, fail("blob_identity", 3)
	}
	return b, res.op, nil
}
