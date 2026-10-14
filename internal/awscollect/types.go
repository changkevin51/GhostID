package awscollect

import "time"

const AWSVersion = "2.37.12"

type Options struct {
	AWS, Profile, AccountID, Region, Out string
	Roles                                []string
	PathPrefix                           string
}

type Limits struct {
	Roles          int   `json:"roles"`
	Windows        int   `json:"windows"`
	PageSize       int   `json:"page_size"`
	StdoutBytes    int   `json:"stdout_bytes"`
	StderrBytes    int   `json:"stderr_bytes"`
	PolicyBytes    int   `json:"policy_bytes"`
	ResponseBytes  int   `json:"response_bytes"`
	ArtifactBytes  int   `json:"artifact_bytes"`
	ChildSeconds   int   `json:"child_seconds"`
	OverallSeconds int   `json:"overall_seconds"`
	ClosingSeconds int   `json:"closing_seconds"`
	ConnectSeconds int   `json:"connect_seconds"`
	ReadSeconds    int   `json:"read_seconds"`
	Attempts       int   `json:"attempts"`
	RetrySeconds   []int `json:"retry_seconds"`
}

func defaultLimits() Limits {
	return Limits{1000, 100, 25, 4 << 20, 1 << 20, 1 << 20, 64 << 20, 64 << 20, 45, 900, 45, 10, 20, 3, []int{1, 2}}
}

type Account struct {
	Declared string  `json:"declared"`
	Before   *string `json:"observed_before"`
	After    *string `json:"observed_after"`
}

type Caller struct {
	Account    string    `json:"account"`
	ARN        string    `json:"arn"`
	UserID     string    `json:"user_id"`
	CapturedAt time.Time `json:"captured_at"`
}

type Authentication struct {
	Source        string  `json:"source"`
	Before        *Caller `json:"before"`
	After         *Caller `json:"after"`
	FinalVerified bool    `json:"final_verified"`
}

type Collector struct {
	Name      string  `json:"name"`
	Version   string  `json:"version"`
	GoVersion string  `json:"go_version"`
	Revision  *string `json:"revision"`
	Modified  *bool   `json:"modified"`
}

type Tool struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type Tools struct {
	Collector Collector `json:"collector"`
	AWSCLI    Tool      `json:"aws_cli"`
}

type Selection struct {
	Mode       string   `json:"mode"`
	RoleARNs   []string `json:"role_arns"`
	PathPrefix *string  `json:"path_prefix"`
}

type Enumeration struct {
	Required         bool    `json:"required"`
	Complete         *bool   `json:"complete"`
	KnownRoles       int     `json:"known_roles"`
	ScopeTotal       *int    `json:"scope_total"`
	MayHaveUnseen    bool    `json:"may_have_unseen"`
	WindowsAttempted int     `json:"windows_attempted"`
	WindowsCompleted int     `json:"windows_completed"`
	StopCode         *string `json:"stop_code"`
}

type Counts struct {
	RolesKnown             int `json:"roles_known"`
	RolesCollected         int `json:"roles_collected"`
	RolesFailed            int `json:"roles_failed"`
	RolesNotAttempted      int `json:"roles_not_attempted"`
	RoleReadsAttempted     int `json:"role_reads_attempted"`
	ProvidersKnown         int `json:"providers_known"`
	ProvidersComplete      int `json:"providers_complete"`
	ProvidersPartial       int `json:"providers_partial"`
	ProvidersFailed        int `json:"providers_failed"`
	ProvidersNotAttempted  int `json:"providers_not_attempted"`
	ProviderReadsAttempted int `json:"provider_reads_attempted"`
	CLIAttempts            int `json:"cli_attempts"`
	CLIStarts              int `json:"cli_starts"`
	ResponseBytes          int `json:"response_bytes"`
}

type Identity struct {
	ARN    string `json:"arn"`
	Name   string `json:"name"`
	Path   string `json:"path"`
	RoleID string `json:"role_id"`
}

type Artifact struct {
	File           string    `json:"file"`
	SHA256         string    `json:"sha256"`
	Representation string    `json:"representation"`
	CapturedAt     time.Time `json:"captured_at"`
}

type Scan struct {
	Status             string   `json:"status"`
	ProviderARNs       []string `json:"provider_arns"`
	UnfollowedPointers []string `json:"unfollowed_pointers"`
	OpaquePointers     []string `json:"opaque_pointers"`
}

type Role struct {
	ARN          string    `json:"arn"`
	RequestedARN *string   `json:"requested_arn"`
	Listed       *Identity `json:"listed"`
	Observed     *Identity `json:"observed"`
	Status       string    `json:"status"`
	Policy       *Artifact `json:"policy"`
	ProviderScan Scan      `json:"provider_scan"`
}

type Reference struct {
	RoleARN       string `json:"role_arn"`
	PolicyPointer string `json:"policy_pointer"`
}

type Provider struct {
	ARN          string      `json:"arn"`
	ReferencedBy []Reference `json:"referenced_by"`
	Status       string      `json:"status"`
	Artifact     *Artifact   `json:"artifact"`
}

type URLComparison struct {
	Normalized    string `json:"normalized"`
	Normalization string `json:"normalization"`
}

type ProviderData struct {
	Version       int            `json:"version"`
	ARN           string         `json:"arn"`
	URL           *string        `json:"url"`
	URLComparison *URLComparison `json:"url_comparison"`
	ClientIDs     *[]string      `json:"client_ids"`
	Thumbprints   *[]string      `json:"thumbprints"`
	CapturedAt    time.Time      `json:"captured_at"`
}

type Operation struct {
	Stage       string    `json:"stage"`
	Operation   string    `json:"operation"`
	EntityARN   *string   `json:"entity_arn"`
	Window      *int      `json:"window"`
	Attempt     int       `json:"attempt"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	Started     bool      `json:"started"`
	NativeExit  *int      `json:"native_exit"`
	Outcome     string    `json:"outcome"`
	Code        *string   `json:"code"`
	ServiceCode *string   `json:"service_code"`
	RequestID   *string   `json:"request_id"`
}

type Issue struct {
	Stage       string  `json:"stage"`
	Operation   string  `json:"operation"`
	EntityARN   *string `json:"entity_arn"`
	Window      *int    `json:"window"`
	Attempt     *int    `json:"attempt"`
	Code        string  `json:"code"`
	Severity    string  `json:"severity"`
	ServiceCode *string `json:"service_code"`
	RequestID   *string `json:"request_id"`
}

type Manifest struct {
	Version           int            `json:"version"`
	Status            string         `json:"status"`
	ExitCode          int            `json:"exit_code"`
	AnalysisPerformed bool           `json:"analysis_performed"`
	Account           Account        `json:"account"`
	Region            string         `json:"region"`
	Authentication    Authentication `json:"authentication"`
	Tools             Tools          `json:"tools"`
	Selection         Selection      `json:"selection"`
	ProviderScope     string         `json:"provider_scope"`
	StartedAt         time.Time      `json:"started_at"`
	FinishedAt        time.Time      `json:"finished_at"`
	Limits            Limits         `json:"limits"`
	Enumeration       Enumeration    `json:"enumeration"`
	Counts            *Counts        `json:"counts"`
	Roles             []Role         `json:"roles"`
	Providers         []Provider     `json:"providers"`
	Operations        []Operation    `json:"operations"`
	Issues            []Issue        `json:"issues"`
}
