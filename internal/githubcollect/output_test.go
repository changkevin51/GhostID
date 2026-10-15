package githubcollect

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
)

type identityOutput struct {
	Provider string `json:"providerArn"`
	Audience string `json:"aud"`
	Subject  string `json:"sub"`
}
type policyOutput struct {
	Decision    string          `json:"decision"`
	Scope       string          `json:"scope"`
	Statement   string          `json:"statement"`
	Reason      string          `json:"reason"`
	Checks      json.RawMessage `json:"checks"`
	Statements  json.RawMessage `json:"statements"`
	Unsupported json.RawMessage `json:"unsupported"`
	Resolution  string          `json:"resolution"`
	Effect      string          `json:"effect"`
	DeniedBy    []string        `json:"denied_by"`
}
type candidateOutput struct {
	Pointer    string          `json:"pointer"`
	Identity   identityOutput  `json:"identity"`
	Approved   bool            `json:"approved"`
	Status     string          `json:"status"`
	Evaluation policyOutput    `json:"evaluation"`
	Violation  json.RawMessage `json:"violation"`
}
type checkCounts struct {
	Checked       int `json:"checked"`
	Approved      int `json:"approved_access"`
	Violations    int `json:"violations"`
	NotAdmitted   int `json:"not_admitted"`
	Indeterminate int `json:"indeterminate"`
}
type checkOutput struct {
	Status     string            `json:"status"`
	Scope      string            `json:"scope"`
	Role       string            `json:"roleArn"`
	Counts     checkCounts       `json:"counts"`
	Candidates []candidateOutput `json:"candidates"`
}
type diffCounts struct {
	Compared      int `json:"compared"`
	Added         int `json:"access_added"`
	Removed       int `json:"access_removed"`
	Admitted      int `json:"unchanged_admitted"`
	NotAdmitted   int `json:"unchanged_not_admitted"`
	Indeterminate int `json:"indeterminate"`
	New           int `json:"new_violations"`
	Resolved      int `json:"resolved_violations"`
	Persistent    int `json:"persistent_violations"`
	NoViolation   int `json:"no_violation"`
}
type changeOutput struct {
	Pointer   string         `json:"pointer"`
	Identity  identityOutput `json:"identity"`
	Approved  bool           `json:"approved"`
	Access    string         `json:"access_change"`
	Violation string         `json:"violation_change"`
}
type diffOutput struct {
	Version int             `json:"version"`
	Status  string          `json:"status"`
	Scope   string          `json:"scope"`
	Role    string          `json:"roleArn"`
	Sources json.RawMessage `json:"sources"`
	Counts  diffCounts      `json:"counts"`
	Before  checkOutput     `json:"before"`
	After   checkOutput     `json:"after"`
	Changes []changeOutput  `json:"changes"`
}

func decode(t *testing.T, b []byte, v any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Fatal(err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		t.Fatal("more than one JSON document")
	}
}
