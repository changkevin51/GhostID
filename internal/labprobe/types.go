// Package labprobe records bounded lab observations. Authorization stays in GhostID.
package labprobe

import (
	"time"

	"github.com/changkevin51/ghostid/internal/check"
)

const AWSVersion = "2.37.12"
const issuer = "https://token.actions.githubusercontent.com"
const audience = "sts.amazonaws.com"
const resource = "module.lab.aws_iam_role.this"

type Target struct {
	Account      string `json:"account"`
	RoleArn      string `json:"role_arn"`
	ProviderArn  string `json:"provider_arn"`
	Resource     string `json:"resource_address"`
	ProviderMode string `json:"provider_mode"`
}

type Repository struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	OwnerID string `json:"owner_id"`
	Ref     string `json:"ref"`
}

type FixedInputs struct {
	Contract   string `json:"contract"`
	Inventory  string `json:"inventory"`
	Candidates string `json:"candidates"`
}

type CleanupPlan struct {
	Method string `json:"method"`
	Policy string `json:"policy_sha256"`
}

type Experiment struct {
	Version      int                   `json:"version"`
	ID           string                `json:"experiment_id"`
	BundleHash   string                `json:"bundle_manifest_sha256"`
	Revision     string                `json:"source_revision"`
	Region       string                `json:"region"`
	Target       Target                `json:"target"`
	Repositories map[string]Repository `json:"repositories"`
	Inputs       FixedInputs           `json:"fixed_inputs"`
	Cleanup      CleanupPlan           `json:"cleanup"`
}

type Role struct {
	Arn      string            `json:"arn"`
	Name     string            `json:"name"`
	Path     string            `json:"path"`
	ID       string            `json:"id"`
	Duration int               `json:"max_session_duration"`
	Tags     map[string]string `json:"tags"`
}

type Provider struct {
	Arn         string   `json:"arn"`
	URL         string   `json:"url"`
	Clients     []string `json:"client_ids"`
	Thumbprints []string `json:"thumbprints"`
}

type Hash struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type Readback struct {
	Captured        time.Time `json:"captured_at"`
	RoleID          string    `json:"role_id"`
	PolicyCanonical string    `json:"policy_canonical_sha256"`
	ProviderHash    string    `json:"provider_sha256"`
}

type Snapshot struct {
	Version                 int         `json:"version"`
	Kind                    string      `json:"kind"`
	Experiment              string      `json:"experiment_id"`
	ExperimentHash          string      `json:"experiment_sha256"`
	Phase                   string      `json:"phase"`
	Capture                 string      `json:"capture"`
	Started                 time.Time   `json:"started_at"`
	Captured                time.Time   `json:"captured_at"`
	Account                 string      `json:"account"`
	Role                    Role        `json:"role"`
	Provider                Provider    `json:"provider"`
	PolicyEncoding          string      `json:"policy_encoding"`
	PolicyHash              string      `json:"policy_sha256"`
	PolicyCanonical         string      `json:"policy_canonical_sha256"`
	ExpectedPolicyCanonical string      `json:"expected_policy_canonical_sha256"`
	Inputs                  FixedInputs `json:"fixed_inputs"`
	AWSVersion              string      `json:"aws_version"`
	AWSDigest               string      `json:"aws_sha256"`
	Artifacts               []Hash      `json:"artifacts"`
	Readbacks               []Readback  `json:"readbacks"`
}

type RunInfo struct {
	Repository  string    `json:"repository"`
	Commit      string    `json:"commit"`
	WorkflowRef string    `json:"workflow_ref"`
	WorkflowSHA string    `json:"workflow_sha"`
	ID          string    `json:"run_id"`
	Attempt     string    `json:"run_attempt"`
	Started     time.Time `json:"started_at"`
	Finished    time.Time `json:"finished_at"`
}

type Claims struct {
	Issuer       string `json:"iss"`
	Audience     string `json:"aud"`
	Subject      string `json:"sub"`
	Repository   string `json:"repository"`
	RepositoryID string `json:"repository_id"`
	Owner        string `json:"repository_owner"`
	OwnerID      string `json:"repository_owner_id"`
	Ref          string `json:"ref"`
	Event        string `json:"event_name"`
	Issued       int64  `json:"iat"`
	NotBefore    int64  `json:"nbf"`
	Expires      int64  `json:"exp"`
	RunID        string `json:"run_id"`
	RunAttempt   string `json:"run_attempt"`
	SHA          string `json:"sha"`
	WorkflowRef  string `json:"workflow_ref"`
	WorkflowSHA  string `json:"workflow_sha"`
}

type Provenance struct {
	SnapshotHash   string      `json:"snapshot_sha256"`
	ExperimentHash string      `json:"experiment_sha256"`
	SourceRevision string      `json:"source_revision"`
	GhostIDDigest  string      `json:"ghostid_sha256"`
	ProbeDigest    string      `json:"probe_sha256"`
	AWSDigest      string      `json:"aws_sha256"`
	AWSVersion     string      `json:"aws_version"`
	GoVersion      string      `json:"go_version"`
	Inputs         FixedInputs `json:"fixed_inputs"`
	ControlHash    *string     `json:"control_sha256"`
}

type Static struct {
	CheckStatus check.Status          `json:"check_status"`
	Exit        int                   `json:"check_exit"`
	Row         check.CandidateResult `json:"candidate"`
	JSONHash    string                `json:"json_sha256"`
	TextHash    string                `json:"text_sha256"`
}

type Identity struct {
	Account    string    `json:"account"`
	Arn        string    `json:"arn"`
	UserID     string    `json:"user_id"`
	Expiration time.Time `json:"expiration"`
}

type Attempt struct {
	Number               int        `json:"number"`
	Started              time.Time  `json:"started_at"`
	Finished             time.Time  `json:"finished_at"`
	Endpoint             string     `json:"endpoint"`
	Session              string     `json:"session_name"`
	TokenIssued          *int64     `json:"token_issued_at"`
	TokenExpires         *int64     `json:"token_expires_at"`
	AssumeExit           *int       `json:"assume_exit"`
	IdentityExit         *int       `json:"identity_exit"`
	Observation          string     `json:"observation"`
	ServiceCode          *string    `json:"service_code"`
	RequestID            *string    `json:"request_id"`
	CredentialsIssued    bool       `json:"credentials_issued"`
	CredentialExpiration *time.Time `json:"credential_expiration"`
	Identity             *Identity  `json:"identity"`
	Reason               string     `json:"reason"`
}

type Comparison struct {
	Status          string   `json:"status"`
	ControlsValid   bool     `json:"controls_valid"`
	ProvenanceValid bool     `json:"provenance_valid"`
	Reasons         []string `json:"reasons"`
}

type PrivateCleanup struct {
	Removed bool `json:"private_files_removed"`
}

type Probe struct {
	Version      int            `json:"version"`
	Kind         string         `json:"kind"`
	Experiment   string         `json:"experiment_id"`
	Phase        string         `json:"phase"`
	Case         string         `json:"case"`
	Run          RunInfo        `json:"run"`
	Target       Target         `json:"target"`
	RoleID       string         `json:"role_id"`
	Provenance   Provenance     `json:"provenance"`
	ClaimedToken *Claims        `json:"claimed_token"`
	Static       *Static        `json:"static"`
	Attempts     []Attempt      `json:"attempts"`
	Comparison   Comparison     `json:"comparison"`
	Cleanup      PrivateCleanup `json:"cleanup"`
	Errors       []string       `json:"errors"`
	Exit         int            `json:"exit"`
}

type CaseResult struct {
	Phase           string     `json:"phase"`
	Case            string     `json:"case"`
	Reports         []Hash     `json:"reports"`
	Comparison      Comparison `json:"comparison"`
	OutsideContract bool       `json:"confirmed_outside_contract_assumption"`
}

type Counts struct {
	Required        int `json:"required_cases"`
	Observed        int `json:"observed_cases"`
	Agreements      int `json:"agreements"`
	Discrepancies   int `json:"discrepancies"`
	Inconclusive    int `json:"inconclusive"`
	NotRun          int `json:"not_run"`
	OutsideContract int `json:"confirmed_outside_contract_assumptions"`
}

type Suite struct {
	Version        int          `json:"version"`
	Kind           string       `json:"kind"`
	Experiment     string       `json:"experiment_id"`
	Status         string       `json:"status"`
	Completion     string       `json:"completion_level"`
	Counts         Counts       `json:"counts"`
	Cases          []CaseResult `json:"cases"`
	Snapshots      []Hash       `json:"snapshots"`
	Cleanup        string       `json:"cleanup"`
	SessionsExpire *time.Time   `json:"sessions_expire_at"`
	Errors         []string     `json:"errors"`
	Exit           int          `json:"exit"`
}

type Options struct {
	Experiment, Bundle, Phase, Capture, AWS, Profile, Out      string
	Snapshot, Case, GhostID, Control, Runs, Snapshots, Cleanup string
}
