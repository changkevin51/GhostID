package generate

import (
	"fmt"
	"strings"

	"github.com/changkevin51/ghostid/internal/policy"
)

// Generate expands a parsed inventory, deduplicating full tuples in source order.
func Generate(inv Inventory) ([]policy.Identity, error) {
	n, err := expansion(inv)
	if err != nil {
		return nil, err
	}
	rows := make([]policy.Identity, 0, n)
	seen := make(map[policy.Identity]bool, n)
	for _, r := range inv.Repositories {
		for _, c := range r.Contexts {
			sub, err := subject(r, c)
			if err != nil {
				return nil, err
			}
			for _, aud := range inv.Audiences {
				id := policy.Identity{ProviderArn: inv.ProviderArn, Aud: aud, Sub: sub}
				if !seen[id] {
					seen[id] = true
					rows = append(rows, id)
				}
			}
		}
	}
	return rows, nil
}

func subject(r Repository, c Context) (string, error) {
	owner, name := r.Owner, r.Name
	switch r.SubjectFormat {
	case "legacy":
	case "immutable":
		owner += "@" + r.OwnerID
		name += "@" + r.RepositoryID
	default:
		return "", fmt.Errorf("unsupported subject format %q", r.SubjectFormat)
	}
	prefix := "repo:" + owner + "/" + name
	name = strings.ReplaceAll(c.Name, ":", "%3A")
	switch c.Kind {
	case "branch":
		return prefix + ":ref:refs/heads/" + name, nil
	case "tag":
		return prefix + ":ref:refs/tags/" + name, nil
	case "environment":
		return prefix + ":environment:" + name, nil
	case "pull_request":
		return prefix + ":pull_request", nil
	default:
		return "", fmt.Errorf("unsupported context kind %q", c.Kind)
	}
}
