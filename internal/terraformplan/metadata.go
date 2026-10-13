package terraformplan

import "github.com/changkevin51/ghostid/internal/input"

type availability struct{ unknown, sensitive, opaque bool }

func (e *Extraction) markers(change map[string]any, at string) (availability, availability, error) {
	flags := map[string]availability{"assume_role_policy": {}, "arn": {}}
	for _, key := range []string{"after_sensitive", "after_unknown"} {
		value, present := change[key]
		if !present {
			continue
		}
		base := at + "/" + key
		if _, boolean := value.(bool); boolean {
			e.issue("unsupported_metadata", base, "whole-object availability metadata is outside the object-marker subset")
			for _, attr := range []string{"arn", "assume_role_policy"} {
				f := flags[attr]
				f.opaque = true
				flags[attr] = f
			}
			continue
		}
		m, err := object(value, base)
		if err != nil {
			return availability{}, availability{}, err
		}
		for _, attr := range []string{"arn", "assume_role_policy"} {
			marker, present := m[attr]
			if !present {
				continue
			}
			f := flags[attr]
			switch v := marker.(type) {
			case bool:
				if key == "after_sensitive" {
					f.sensitive = v
				} else {
					f.unknown = v
				}
			case map[string]any, []any:
				e.issue("unsupported_metadata", base+"/"+attr, "nested availability metadata is outside the scalar-marker subset")
				f.opaque = true
			default:
				return availability{}, availability{}, input.TypeError(base+"/"+attr, "boolean marker", marker)
			}
			flags[attr] = f
		}
	}
	return flags["assume_role_policy"], flags["arn"], nil
}
