package cigate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"

	"github.com/changkevin51/ghostid/internal/input"
)

func object(v any, name string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an object", name)
	}
	return m, nil
}

func count(m map[string]any, key string, n int) (int, error) {
	value, ok := m[key].(json.Number)
	if !ok {
		return 0, fmt.Errorf("missing integer count %s", key)
	}
	i, err := strconv.ParseInt(string(value), 10, 32)
	if err != nil || i < 0 || i > int64(n) {
		return 0, fmt.Errorf("invalid count %s", key)
	}
	return int(i), nil
}

func counts(m map[string]any, n int, names ...string) ([]int, error) {
	values := make([]int, len(names))
	for i, name := range names {
		v, err := count(m, name, n)
		if err != nil {
			return nil, err
		}
		values[i] = v
	}
	return values, nil
}

func side(v any, role string, n int) (string, int, error) {
	m, err := object(v, "checker")
	if err != nil {
		return "", 0, err
	}
	cm, err := object(m["counts"], "checker counts")
	if err != nil {
		return "", 0, err
	}
	c, err := counts(cm, n, "checked", "approved_access", "violations", "not_admitted", "indeterminate")
	if err != nil {
		return "", 0, err
	}
	rows, ok := m["candidates"].([]any)
	if !ok || len(rows) != n || c[0] != n || c[1]+c[2]+c[3]+c[4] != n ||
		m["scope"] != "supplied_candidates" || m["roleArn"] != role {
		return "", 0, fmt.Errorf("checker scope, role, rows or counts disagree")
	}
	status := "no_violations_found"
	if c[4] > 0 {
		status = "indeterminate"
	} else if c[2] > 0 {
		status = "violations_found"
	}
	if m["status"] != status {
		return "", 0, fmt.Errorf("checker status/count disagreement")
	}
	return status, c[2], nil
}

func validateJSON(data []byte, role string, n, exit int) (*Comparison, error) {
	v, err := input.Decode(data)
	if err != nil {
		return nil, err
	}
	m, err := object(v, "diff")
	if err != nil {
		return nil, err
	}
	if m["version"] != json.Number("1") || m["scope"] != "supplied_candidates" || m["roleArn"] != role {
		return nil, fmt.Errorf("diff version, scope or role is invalid")
	}
	cm, err := object(m["counts"], "diff counts")
	if err != nil {
		return nil, err
	}
	c, err := counts(cm, n, "compared", "access_added", "access_removed", "unchanged_admitted",
		"unchanged_not_admitted", "indeterminate", "new_violations", "resolved_violations", "persistent_violations", "no_violation")
	if err != nil {
		return nil, err
	}
	rows, ok := m["changes"].([]any)
	if !ok || len(rows) != n || c[0] != n || c[1]+c[2]+c[3]+c[4]+c[5] != n ||
		c[6]+c[7]+c[8]+c[9]+c[5] != n {
		return nil, fmt.Errorf("diff row count or count partitions disagree")
	}
	status, wanted := "no_new_violations_found", 0
	if c[5] > 0 {
		status, wanted = "indeterminate", 2
	} else if c[6] > 0 {
		status, wanted = "new_violations_found", 1
	}
	if m["status"] != status || exit != wanted {
		return nil, fmt.Errorf("diff status/count/native-exit disagreement")
	}
	before, bv, err := side(m["before"], role, n)
	if err != nil {
		return nil, err
	}
	after, av, err := side(m["after"], role, n)
	if err != nil {
		return nil, err
	}
	if (before == "indeterminate" || after == "indeterminate") != (status == "indeterminate") {
		return nil, fmt.Errorf("comparison and checker indeterminate statuses disagree")
	}
	return &Comparison{Status: status, Counts: Counts{c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9]},
		BeforeStatus: before, AfterStatus: after, BeforeViolations: bv, AfterViolations: av}, nil
}

func validateText(data []byte, status string) error {
	for _, b := range data {
		if b != '\n' && (b < 32 || b > 126) {
			return fmt.Errorf("text report must contain ASCII printable bytes and LF only")
		}
	}
	if !bytes.HasPrefix(data, []byte("GhostID diff\nstatus: "+status+"\n")) ||
		!bytes.HasSuffix(data, []byte("\noverall diff status: "+status+"\n")) {
		return fmt.Errorf("text report has missing or inconsistent status boundaries")
	}
	return nil
}

// summary uses metadata facts only. Detailed identities and raw diagnostics never
// enter the GitHub summary; every optional display value is quoted and escaped.
func summary(m Metadata) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# GhostID policy regression\n\nAnalysis status: **%s**; gate exit: **%d**.\n\n", m.Status, m.GateExit)
	fmt.Fprintf(&b, "Native exits: generate=%s, diff JSON=%s, diff text=%s.\n\n", number(m.Exits.Generate), number(m.Exits.JSON), number(m.Exits.Text))
	for _, row := range []struct {
		label string
		value *string
	}{{"Base SHA", m.BaseSHA}, {"Head SHA", m.HeadSHA}, {"Evaluator revision", m.EvaluatorSHA}, {"Evaluator SHA-256", m.EvaluatorSHA256}} {
		value := "unavailable"
		if row.value != nil {
			value = *row.value
		}
		fmt.Fprintf(&b, "%s: %s\n\n", row.label, display(value))
	}
	if m.Comparison != nil {
		c := m.Comparison
		fmt.Fprintf(&b, "Compared: %d; indeterminate: %d.\n\nNew violations: %d; persistent: %d; resolved: %d.\n\nBefore check: %s; after check: %s; after definite violations: %d.\n\n",
			c.Counts.Compared, c.Counts.Indeterminate, c.Counts.NewViolations, c.Counts.PersistentViolations,
			c.Counts.ResolvedViolations, c.BeforeStatus, c.AfterStatus, c.AfterViolations)
		if c.AfterViolations > 0 && c.Counts.NewViolations == 0 {
			b.WriteString("**Current violations remain despite no new definite violations. This gate does not establish after-policy compliance.**\n\n")
		}
	} else {
		b.WriteString("Analysis not completed; no validated comparison is available.\n\n")
	}
	if len(m.ControlsChanged) > 0 {
		fmt.Fprintf(&b, "Control change requires separate review (%d paths); base controls were retained.\n\n", len(m.ControlsChanged))
	}
	if len(m.Errors) > 0 {
		b.WriteString("Errors were recorded; see ci.json and diagnostics in the artifact.\n\n")
	}
	fmt.Fprintf(&b, "Scope: fixed base approval and finite generated candidates; no proof of AWS access or global policy safety.\n\nArtifact: %s\n\n", display(m.ArtifactName))
	if m.Config != nil {
		for _, row := range []struct{ label, value string }{{"Policy", m.Config.Policy}, {"Contract", m.Config.Contract}, {"Inventory", m.Config.Inventory}, {"Declared role", m.Config.RoleArn}} {
			line := row.label + ": " + display(row.value) + "\n\n"
			if b.Len()+len(line) < 8000 {
				b.WriteString(line)
			}
		}
	}
	b.WriteString("Full paths, provenance and diagnostics are retained in ci.json. Hosted success also requires summary publication and artifact upload.\n")
	return []byte(b.String())
}

func display(s string) string {
	q := html.EscapeString(strconv.QuoteToASCII(s))
	// HTML escaping alone leaves Markdown delimiters meaningful.
	return strings.NewReplacer("\\", "&#92;", "`", "&#96;", "*", "&#42;", "_", "&#95;",
		"[", "&#91;", "]", "&#93;", "|", "&#124;").Replace(q)
}

func number(i *int) string {
	if i == nil {
		return "not started"
	}
	return strconv.Itoa(*i)
}
