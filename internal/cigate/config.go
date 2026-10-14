package cigate

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/changkevin51/ghostid/internal/input"
)

const configPath = "examples/ci/gate.json"

var shaPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var artifactPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}$`)

func parseConfig(data []byte) (Config, error) {
	var c Config
	v, err := input.Decode(data)
	if err != nil {
		return c, err
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 5 || m["version"] != json.Number("1") {
		return c, fmt.Errorf("configuration requires exactly version 1, policy, contract, inventory and roleArn")
	}
	c.Version = 1
	for _, field := range []struct {
		key  string
		dest *string
	}{{"policy", &c.Policy}, {"contract", &c.Contract}, {"inventory", &c.Inventory}, {"roleArn", &c.RoleArn}} {
		s, ok := m[field.key].(string)
		if !ok || s == "" {
			return Config{}, fmt.Errorf("configuration %s must be a nonempty string", field.key)
		}
		*field.dest = s
	}
	for _, p := range []string{c.Policy, c.Contract, c.Inventory} {
		if !repositoryPath(p) {
			return Config{}, fmt.Errorf("noncanonical repository-relative path %q", p)
		}
	}
	if c.Policy == c.Contract || c.Policy == c.Inventory || c.Policy == configPath || protected(c.Policy, c) {
		return Config{}, fmt.Errorf("policy must be separate from protected controls")
	}
	return c, nil
}

func repositoryPath(p string) bool {
	if p == "" || strings.ContainsAny(p, "\\\x00:") || strings.HasPrefix(p, "/") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func protected(p string, c Config) bool {
	return p == c.Contract || p == c.Inventory || p == configPath ||
		p == ".github/workflows/ci.yml" || p == ".github/workflows/policy-gate.yml" ||
		strings.HasPrefix(p, "cmd/ghostid-ci/") || strings.HasPrefix(p, "internal/cigate/")
}
