package cigate

import (
	"debug/buildinfo"
	"fmt"
	"os"
)

func evaluatorProvenance(binary, base string, m *Metadata) error {
	stat, err := os.Lstat(binary)
	if err != nil || !stat.Mode().IsRegular() {
		return fmt.Errorf("evaluator must be a regular executable file")
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		return err
	}
	hash := digest(data)
	m.EvaluatorSHA256 = &hash
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		return fmt.Errorf("evaluator has no readable Go build information: %w", err)
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if rev, ok := settings["vcs.revision"]; ok {
		m.EvaluatorSHA = &rev
	}
	if modified, ok := settings["vcs.modified"]; ok && (modified == "true" || modified == "false") {
		dirty := modified == "true"
		m.EvaluatorDirty = &dirty
	}
	if info.Path != "github.com/changkevin51/ghostid/cmd/ghostid" ||
		settings["vcs"] != "git" || settings["vcs.revision"] != base || settings["vcs.modified"] != "false" {
		return fmt.Errorf("evaluator build provenance must name GhostID and the clean exact base revision")
	}
	return nil
}
