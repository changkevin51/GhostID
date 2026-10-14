// Package cigate collects a fixed-input regression analysis using a base-built CLI.
// It does not evaluate IAM policies or classify identity transitions.
package cigate

type Options struct {
	BaseRoot, HeadRoot, BaseSHA, HeadSHA, Binary, Out, ArtifactName string
}

type Config struct {
	Version   int    `json:"version"`
	Policy    string `json:"policy"`
	Contract  string `json:"contract"`
	Inventory string `json:"inventory"`
	RoleArn   string `json:"roleArn"`
}

type Input struct {
	Revision string `json:"revision"`
	Path     string `json:"path"`
	Mode     string `json:"mode"`
	BlobID   string `json:"blob_id"`
	SHA256   string `json:"sha256"`
	Consumed bool   `json:"consumed"`
}

type Exits struct {
	Generate *int `json:"generate"`
	JSON     *int `json:"diff_json"`
	Text     *int `json:"diff_text"`
}

type Failure struct {
	Stage   string `json:"stage"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Counts is a projection of the existing diff report, not a new classifier.
type Counts struct {
	Compared             int `json:"compared"`
	AccessAdded          int `json:"access_added"`
	AccessRemoved        int `json:"access_removed"`
	UnchangedAdmitted    int `json:"unchanged_admitted"`
	UnchangedNotAdmitted int `json:"unchanged_not_admitted"`
	Indeterminate        int `json:"indeterminate"`
	NewViolations        int `json:"new_violations"`
	ResolvedViolations   int `json:"resolved_violations"`
	PersistentViolations int `json:"persistent_violations"`
	NoViolation          int `json:"no_violation"`
}

type Comparison struct {
	Status           string `json:"status"`
	Counts           Counts `json:"counts"`
	BeforeStatus     string `json:"before_status"`
	AfterStatus      string `json:"after_status"`
	BeforeViolations int    `json:"before_violations"`
	AfterViolations  int    `json:"after_violations"`
}

type Metadata struct {
	Version         int         `json:"version"`
	Status          string      `json:"status"`
	Stage           string      `json:"stage"`
	BaseSHA         *string     `json:"base_sha"`
	HeadSHA         *string     `json:"head_sha"`
	EvaluatorSHA    *string     `json:"evaluator_sha"`
	EvaluatorSHA256 *string     `json:"evaluator_sha256"`
	EvaluatorDirty  *bool       `json:"evaluator_dirty"`
	Config          *Config     `json:"config"`
	Inputs          []Input     `json:"inputs"`
	ControlsChanged []string    `json:"controls_changed"`
	CandidateSHA256 *string     `json:"candidate_sha256"`
	CandidateCount  *int        `json:"candidate_count"`
	Exits           Exits       `json:"exits"`
	Comparison      *Comparison `json:"comparison"`
	Errors          []Failure   `json:"errors"`
	GateExit        int         `json:"gate_exit"`
	ArtifactName    string      `json:"artifact_name"`
}
