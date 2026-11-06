package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`),
	regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)aws_secret_access_key\s*=\s*[A-Za-z0-9/+]{40}`),
}

var requiredPlaygroundFiles = []string{
	"README.md",
	"contract.json",
	"inventory.json",
	"policy-narrow.json",
	"policy-broad.json",
	"policy-corrected.json",
	"plan.json",
	"demo.ps1",
	"demo.sh",
	"try.ps1",
}

func stageSource(source, destination, version string) ([]string, error) {
	if err := os.MkdirAll(destination, 0o755); err != nil {
		return nil, err
	}
	files := []string{"LICENSE", "README.md", "assets/ghostid-banner.png"}
	docs, err := os.ReadDir(filepath.Join(source, "docs"))
	if err != nil {
		return nil, fmt.Errorf("read docs: %w", err)
	}
	for _, entry := range docs {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".md") {
			files = append(files, filepath.ToSlash(filepath.Join("docs", entry.Name())))
		}
	}
	files = append(files, "RELEASE-NOTES.md")
	for _, name := range requiredPlaygroundFiles {
		files = append(files, filepath.ToSlash(filepath.Join("examples", "playground", name)))
	}
	files = append(files, "examples/github/selection.json")

	releaseNotes := filepath.Join(source, "docs", "releases", version+".md")
	for _, rel := range files {
		src := filepath.Join(source, filepath.FromSlash(rel))
		if rel == "RELEASE-NOTES.md" {
			src = releaseNotes
		}
		dst := filepath.Join(destination, filepath.FromSlash(rel))
		if err := copyRegularFile(src, dst); err != nil {
			return nil, fmt.Errorf("stage %s: %w", rel, err)
		}
	}
	sort.Strings(files)
	return files, nil
}

func copyRegularFile(source, destination string) error {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	return os.WriteFile(destination, data, 0o644)
}

func validateStage(root string, expectedFiles, binaryFiles []string) error {
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("staged root is not a directory")
	}
	expected := make(map[string]struct{}, len(expectedFiles))
	directories := map[string]struct{}{}
	binaries := make(map[string]struct{}, len(binaryFiles))
	for _, rel := range expectedFiles {
		rel = filepath.ToSlash(rel)
		if err := validateRelativePath(rel); err != nil {
			return fmt.Errorf("invalid expected path %q: %w", rel, err)
		}
		if _, exists := expected[rel]; exists {
			return fmt.Errorf("duplicate expected path %q", rel)
		}
		expected[rel] = struct{}{}
		for parent := path.Dir(rel); parent != "."; parent = path.Dir(parent) {
			directories[parent] = struct{}{}
		}
	}
	for _, rel := range binaryFiles {
		rel = filepath.ToSlash(rel)
		if _, ok := expected[rel]; !ok {
			return fmt.Errorf("binary %q is not expected", rel)
		}
		binaries[rel] = struct{}{}
	}

	found := make(map[string]struct{}, len(expected))
	if err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if filepath.Clean(name) == filepath.Clean(root) {
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if deniedPath(rel) {
			return fmt.Errorf("excluded path %s", rel)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("non-regular staged path %s", rel)
		}
		if entry.IsDir() {
			if _, ok := directories[rel]; !ok {
				return fmt.Errorf("unexpected staged directory %s", rel)
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular staged path %s", rel)
		}
		if _, ok := expected[rel]; !ok {
			return fmt.Errorf("unexpected staged file %s", rel)
		}
		if _, ok := found[rel]; ok {
			return fmt.Errorf("duplicate staged file %s", rel)
		}
		found[rel] = struct{}{}
		if _, binary := binaries[rel]; binary {
			return nil
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		for _, pattern := range secretPatterns {
			if pattern.Match(data) {
				return fmt.Errorf("secret-like content in %s", rel)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for rel := range expected {
		if _, ok := found[rel]; !ok {
			return fmt.Errorf("missing staged file %s", rel)
		}
	}
	return nil
}

func deniedPath(rel string) bool {
	for _, segment := range strings.Split(rel, "/") {
		switch segment {
		case "candidates.json", "collection.json", "inventory.partial.json", ".terraform", "private", "outputs", "go-cache":
			return true
		}
		if strings.Contains(segment, ".tfstate") || strings.HasSuffix(segment, ".tfplan") || strings.HasSuffix(segment, ".bin") {
			return true
		}
	}
	return false
}

func validateRelativePath(rel string) error {
	if rel == "" || strings.Contains(rel, `\`) || strings.Contains(rel, ":") || path.IsAbs(rel) {
		return fmt.Errorf("path is not a clean relative path")
	}
	for _, segment := range strings.Split(rel, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("path contains an invalid segment")
		}
	}
	return nil
}

type archiveEntry struct {
	name string
	dir  bool
}

func archiveEntries(rootName string, files []string) ([]archiveEntry, error) {
	if err := validateRelativePath(rootName); err != nil || strings.Contains(rootName, "/") {
		return nil, fmt.Errorf("invalid archive root %q", rootName)
	}
	entries := map[string]bool{rootName + "/": true}
	for _, raw := range files {
		rel := filepath.ToSlash(raw)
		if err := validateRelativePath(rel); err != nil {
			return nil, fmt.Errorf("invalid archive file %q: %w", rel, err)
		}
		fileName := rootName + "/" + rel
		if _, ok := entries[fileName]; ok {
			return nil, fmt.Errorf("duplicate archive file %q", rel)
		}
		if _, ok := entries[fileName+"/"]; ok {
			return nil, fmt.Errorf("archive path %q is both a file and directory", rel)
		}
		entries[fileName] = false
		for parent := path.Dir(rel); parent != "."; parent = path.Dir(parent) {
			dirName := rootName + "/" + parent + "/"
			if _, ok := entries[strings.TrimSuffix(dirName, "/")]; ok {
				return nil, fmt.Errorf("archive path %q is both a file and directory", dirName)
			}
			entries[dirName] = true
		}
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]archiveEntry, 0, len(names))
	for _, name := range names {
		result = append(result, archiveEntry{name: name, dir: entries[name]})
	}
	return result, nil
}

func fileMode(rel string, binaries map[string]struct{}) fs.FileMode {
	if _, ok := binaries[filepath.ToSlash(rel)]; ok || filepath.ToSlash(rel) == "examples/playground/demo.sh" {
		return 0o755
	}
	return 0o644
}

func buildZip(root, rootName string, files, binaryFiles []string, modified time.Time) ([]byte, error) {
	entries, err := archiveEntries(rootName, files)
	if err != nil {
		return nil, err
	}
	binaries := make(map[string]struct{}, len(binaryFiles))
	for _, name := range binaryFiles {
		binaries[filepath.ToSlash(name)] = struct{}{}
	}
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Modified: modified.UTC()}
		if entry.dir {
			header.Method = zip.Store
			header.SetMode(fs.ModeDir | 0o755)
		} else {
			header.Method = zip.Deflate
			rel := strings.TrimPrefix(entry.name, rootName+"/")
			header.SetMode(fileMode(rel, binaries))
		}
		out, err := writer.CreateHeader(header)
		if err != nil {
			_ = writer.Close()
			return nil, err
		}
		if entry.dir {
			continue
		}
		rel := strings.TrimPrefix(entry.name, rootName+"/")
		content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			_ = writer.Close()
			return nil, err
		}
		if _, err := out.Write(content); err != nil {
			_ = writer.Close()
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

func buildTarGz(root, rootName string, files, binaryFiles []string, modified time.Time) ([]byte, error) {
	entries, err := archiveEntries(rootName, files)
	if err != nil {
		return nil, err
	}
	binaries := make(map[string]struct{}, len(binaryFiles))
	for _, name := range binaryFiles {
		binaries[filepath.ToSlash(name)] = struct{}{}
	}
	var data bytes.Buffer
	compressed, err := gzip.NewWriterLevel(&data, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	compressed.Header.Name = ""
	compressed.Header.ModTime = time.Time{}
	writer := tar.NewWriter(compressed)
	for _, entry := range entries {
		header := &tar.Header{
			Name:     entry.name,
			Mode:     int64(0o755),
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			ModTime:  modified.UTC(),
			Typeflag: tar.TypeReg,
		}
		if entry.dir {
			header.Typeflag = tar.TypeDir
		} else {
			rel := strings.TrimPrefix(entry.name, rootName+"/")
			header.Mode = int64(fileMode(rel, binaries).Perm())
			content, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil {
				_ = writer.Close()
				_ = compressed.Close()
				return nil, err
			}
			header.Size = int64(len(content))
			if err := writer.WriteHeader(header); err != nil {
				_ = writer.Close()
				_ = compressed.Close()
				return nil, err
			}
			if _, err := writer.Write(content); err != nil {
				_ = writer.Close()
				_ = compressed.Close()
				return nil, err
			}
			continue
		}
		if err := writer.WriteHeader(header); err != nil {
			_ = writer.Close()
			_ = compressed.Close()
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		_ = compressed.Close()
		return nil, err
	}
	if err := compressed.Close(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

func buildArchive(kind, root, rootName string, files, binaryFiles []string, modified time.Time) ([]byte, error) {
	switch kind {
	case "zip":
		return buildZip(root, rootName, files, binaryFiles, modified)
	case "tar.gz":
		return buildTarGz(root, rootName, files, binaryFiles, modified)
	default:
		return nil, fmt.Errorf("unknown archive format %q", kind)
	}
}

func extractArchive(archivePath, destination, expectedRoot string) error {
	if err := validateRelativePath(expectedRoot); err != nil || strings.Contains(expectedRoot, "/") {
		return fmt.Errorf("invalid expected archive root %q", expectedRoot)
	}
	if err := os.MkdirAll(destination, 0o755); err != nil {
		return err
	}
	info, err := os.Lstat(destination)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("extraction destination is not a directory")
	}
	entries, err := os.ReadDir(destination)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("extraction destination is not empty")
	}
	switch {
	case strings.HasSuffix(strings.ToLower(archivePath), ".zip"):
		return extractZip(archivePath, destination, expectedRoot)
	case strings.HasSuffix(strings.ToLower(archivePath), ".tar.gz"):
		return extractTarGz(archivePath, destination, expectedRoot)
	default:
		return fmt.Errorf("unsupported archive %q", archivePath)
	}
}

func extractZip(archivePath, destination, expectedRoot string) error {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer reader.Close()
	seen := map[string]struct{}{}
	for _, file := range reader.File {
		isDir := strings.HasSuffix(file.Name, "/") || file.FileInfo().IsDir()
		mode := file.Mode()
		if isDir {
			if mode&os.ModeSymlink != 0 || (mode.Type() != 0 && !mode.IsDir()) {
				return fmt.Errorf("unsupported archive entry %s", file.Name)
			}
		} else if !mode.IsRegular() {
			return fmt.Errorf("unsupported archive entry %s", file.Name)
		}
		rel, err := safeArchivePath(file.Name, isDir, expectedRoot)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("duplicate archive entry %s", file.Name)
		}
		seen[key] = struct{}{}
		stream, err := file.Open()
		if err != nil {
			return err
		}
		err = extractEntry(destination, rel, isDir, mode.Perm(), stream)
		closeErr := stream.Close()
		if err != nil {
			return fmt.Errorf("extract %s: %w", file.Name, err)
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func extractTarGz(archivePath, destination, expectedRoot string) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	seen := map[string]struct{}{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		isDir := header.Typeflag == tar.TypeDir
		if !isDir && header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return fmt.Errorf("unsupported archive entry %s", header.Name)
		}
		rel, err := safeArchivePath(header.Name, isDir, expectedRoot)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("duplicate archive entry %s", header.Name)
		}
		seen[key] = struct{}{}
		if err := extractEntry(destination, rel, isDir, fs.FileMode(header.Mode).Perm(), reader); err != nil {
			return fmt.Errorf("extract %s: %w", header.Name, err)
		}
	}
}

func safeArchivePath(name string, isDir bool, expectedRoot string) (string, error) {
	if expectedRoot == "" || strings.ContainsAny(expectedRoot, `/\:`) {
		return "", fmt.Errorf("invalid expected archive root")
	}
	if name == "" || strings.Contains(name, `\`) || strings.Contains(name, ":") || strings.HasPrefix(name, "/") || path.IsAbs(name) {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	cleanName := strings.TrimSuffix(name, "/")
	parts := strings.Split(cleanName, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("unsafe archive path %q", name)
		}
	}
	if len(parts) == 0 || parts[0] != expectedRoot || (len(parts) == 1 && !isDir) {
		return "", fmt.Errorf("archive path outside %s: %q", expectedRoot, name)
	}
	return filepath.Join(parts...), nil
}

func extractEntry(destination, rel string, isDir bool, mode fs.FileMode, source io.Reader) error {
	name := filepath.Join(destination, rel)
	if isDir {
		if rel == "" {
			name = destination
		}
		if err := os.MkdirAll(name, 0o755); err != nil {
			return err
		}
		info, err := os.Lstat(name)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("directory path is not a directory")
		}
		return os.Chmod(name, 0o755)
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	if mode == 0 {
		mode = 0o644
	}
	out, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode.Perm())
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, source)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Chmod(name, mode.Perm())
}
