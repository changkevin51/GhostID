package githubcollect

import "time"

const apiOrigin = "https://api.github.com"
const apiVersion = "2026-03-10"

type Options struct {
	Request  string
	Out      string
	TokenEnv string
}

type Selection struct {
	Repository              string  `json:"repository"`
	SubjectFormat           string  `json:"subjectFormat"`
	IncludePullRequestProbe bool    `json:"includePullRequestProbe"`
	ExpectedOwnerID         *string `json:"expectedOwnerId,omitempty"`
	ExpectedRepositoryID    *string `json:"expectedRepositoryId,omitempty"`
}

type Request struct {
	Version      int         `json:"version"`
	ProviderArn  string      `json:"providerArn"`
	Audiences    []string    `json:"audiences"`
	Repositories []Selection `json:"repositories"`
}

type Limits struct {
	RequestBytes       int `json:"request_bytes"`
	Repositories       int `json:"repositories"`
	Audiences          int `json:"audiences"`
	PageSize           int `json:"page_size"`
	Pages              int `json:"pages_per_list"`
	ListRows           int `json:"context_rows_per_list"`
	Contexts           int `json:"contexts"`
	CatalogRows        int `json:"catalog_rows_per_repository"`
	WorkflowFiles      int `json:"workflow_files_per_repository"`
	AllWorkflowFiles   int `json:"workflow_files"`
	TreeEntries        int `json:"tree_entries"`
	BlobBytes          int `json:"blob_bytes"`
	WorkflowBytes      int `json:"workflow_bytes"`
	ResponseBytes      int `json:"response_bytes"`
	AllResponseBytes   int `json:"all_response_bytes"`
	ArtifactBytes      int `json:"artifact_bytes"`
	RequestSeconds     int `json:"request_seconds"`
	OverallSeconds     int `json:"overall_seconds"`
	HTTPAttempts       int `json:"http_attempts"`
	Attempts           int `json:"attempts_per_operation"`
	PaceSeconds        int `json:"pace_seconds"`
	MaximumWaitSeconds int `json:"maximum_wait_seconds"`
}

func defaultLimits() Limits {
	return Limits{512 << 10, 50, 32, 100, 100, 5000, 10000, 1000, 200, 1000, 10000, 1 << 20, 32 << 20, 8 << 20, 128 << 20, 64 << 20, 30, 15 * 60, 2000, 3, 1, 120}
}

type Artifact struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

type Identity struct {
	ID            string `json:"id"`
	OwnerID       string `json:"owner_id"`
	FullName      string `json:"full_name"`
	Owner         string `json:"owner"`
	OwnerType     string `json:"owner_type"`
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch"`
	Archived      bool   `json:"archived"`
	Disabled      bool   `json:"disabled"`
}

type OIDC struct {
	UseDefault          *bool     `json:"use_default"`
	IncludeClaimKeys    *[]string `json:"include_claim_keys"`
	UseImmutableSubject *bool     `json:"use_immutable_subject"`
	SubClaimPrefix      *string   `json:"sub_claim_prefix"`
}

type Mode struct {
	Requested string  `json:"requested"`
	Resolved  *string `json:"resolved"`
	Source    string  `json:"source"`
	Code      *string `json:"code"`
}

type Ref struct {
	Name      string `json:"name"`
	SHA       string `json:"sha"`
	Operation int    `json:"operation"`
	Page      int    `json:"page"`
}

type Environment struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	Operation int    `json:"operation"`
	Page      int    `json:"page"`
}

type CatalogEntry struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Path         string `json:"path"`
	State        string `json:"state"`
	Relationship string `json:"relationship"`
	Operation    int    `json:"operation"`
	Page         int    `json:"page"`
}

type Coverage struct {
	Endpoint         string  `json:"endpoint"`
	Status           string  `json:"status"`
	Known            int     `json:"known_count"`
	Total            *int    `json:"total_count"`
	MayHaveUnseen    bool    `json:"may_have_unseen"`
	PagesAttempted   int     `json:"pages_attempted"`
	PagesCompleted   int     `json:"pages_completed"`
	StopCode         *string `json:"stop_code"`
	AdvertisedTotals []int   `json:"advertised_totals"`
}

type Workflow struct {
	Path       string    `json:"path"`
	Mode       string    `json:"mode"`
	Commit     string    `json:"commit"`
	Tree       string    `json:"tree"`
	Blob       string    `json:"blob"`
	Size       int       `json:"size"`
	CapturedAt time.Time `json:"captured_at"`
	Operation  int       `json:"operation"`
	Artifact   Artifact  `json:"artifact"`
}

type Snapshot struct {
	Status     string            `json:"status"`
	Commit     *string           `json:"commit"`
	RootTree   *string           `json:"root_tree"`
	Tree       *string           `json:"workflow_tree"`
	Workflows  []Workflow        `json:"workflows"`
	Uncaptured []WorkflowFailure `json:"uncaptured"`
}

type WorkflowFailure struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Blob string `json:"blob"`
	Size *int   `json:"size"`
	Code string `json:"code"`
}

type Repository struct {
	Key              string         `json:"key"`
	SelectionPointer string         `json:"selection_pointer"`
	Requested        Selection      `json:"requested"`
	Status           string         `json:"status"`
	Before           *Identity      `json:"identity_before"`
	After            *Identity      `json:"identity_after"`
	BindingVerified  bool           `json:"binding_verified"`
	Stable           bool           `json:"stable"`
	DefaultRefBefore *Ref           `json:"default_ref_before"`
	DefaultRefAfter  *Ref           `json:"default_ref_after"`
	OIDCBefore       *OIDC          `json:"oidc_before"`
	OIDCAfter        *OIDC          `json:"oidc_after"`
	SubjectMode      Mode           `json:"subject_mode"`
	Coverage         []Coverage     `json:"coverage"`
	Snapshot         Snapshot       `json:"snapshot"`
	Metadata         *Artifact      `json:"metadata"`
	InventoryPointer *string        `json:"inventory_pointer"`
	ExclusionCode    *string        `json:"exclusion_code"`
	Branches         []Ref          `json:"branches"`
	Tags             []Ref          `json:"tags"`
	Environments     []Environment  `json:"environments"`
	Catalog          []CatalogEntry `json:"workflow_catalog"`
	ExcludedContexts []string       `json:"excluded_contexts"`
}

type Provenance struct {
	Pointer          string  `json:"pointer"`
	SelectionPointer string  `json:"selection_pointer"`
	Kind             string  `json:"kind"`
	Operation        *int    `json:"operation"`
	Page             *int    `json:"page"`
	MetadataPointer  *string `json:"metadata_pointer"`
	ObservedSHA      *string `json:"observed_sha"`
	ObservedID       *string `json:"observed_id"`
	ModeSource       string  `json:"mode_source"`
}

type Inventory struct {
	Readiness            string       `json:"readiness"`
	Artifact             *Artifact    `json:"artifact"`
	ExpandedRows         *int         `json:"expanded_rows"`
	IncludedRepositories []string     `json:"included_repositories"`
	ExcludedRepositories []string     `json:"excluded_repositories"`
	Provenance           []Provenance `json:"provenance"`
}

type Operation struct {
	ID         int       `json:"id"`
	Repository string    `json:"repository"`
	Endpoint   string    `json:"endpoint"`
	Page       *int      `json:"page"`
	Attempt    int       `json:"attempt"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	HTTPStatus *int      `json:"http_status"`
	Outcome    string    `json:"outcome"`
	Code       *string   `json:"code"`
	RequestID  *string   `json:"request_id"`
	Remaining  *int64    `json:"rate_remaining"`
	Reset      *int64    `json:"rate_reset"`
	Wait       int       `json:"wait_seconds"`
}

type Issue struct {
	Stage            string  `json:"stage"`
	Repository       *string `json:"repository"`
	SelectionPointer *string `json:"selection_pointer"`
	Endpoint         string  `json:"endpoint"`
	Page             *int    `json:"page"`
	Attempt          *int    `json:"attempt"`
	Code             string  `json:"code"`
	Severity         string  `json:"severity"`
	HTTPStatus       *int    `json:"http_status"`
	RequestID        *string `json:"request_id"`
}

type Qualification struct {
	Code       string  `json:"code"`
	Repository *string `json:"repository"`
}

type Counts struct {
	RepositoriesSelected     int `json:"repositories_selected"`
	RepositoriesComplete     int `json:"repositories_complete"`
	RepositoriesPartial      int `json:"repositories_partial"`
	RepositoriesError        int `json:"repositories_error"`
	RepositoriesNotAttempted int `json:"repositories_not_attempted"`
	RepositoriesIncluded     int `json:"inventory_repositories_included"`
	RepositoriesExcluded     int `json:"inventory_repositories_excluded"`
	ObservedContexts         int `json:"observed_contexts"`
	PRProbes                 int `json:"declared_pr_probes"`
	KnownContexts            int `json:"known_contexts"`
	ContextsIncluded         int `json:"inventory_contexts_included"`
	ContextsExcluded         int `json:"inventory_known_contexts_excluded"`
	WorkflowFiles            int `json:"workflow_files"`
	PagesAttempted           int `json:"pages_attempted"`
	PagesCompleted           int `json:"pages_completed"`
	HTTPAttempts             int `json:"http_attempts"`
	ResponseBytes            int `json:"response_bytes"`
	WorkflowBytes            int `json:"workflow_bytes"`
}

type RequestInfo struct {
	SHA256 string `json:"sha256"`
	Request
}

type API struct {
	Origin  string `json:"origin"`
	Version string `json:"version"`
}

type Collector struct {
	Name      string  `json:"name"`
	Version   string  `json:"version"`
	GoVersion string  `json:"go_version"`
	Revision  *string `json:"revision"`
	Modified  *bool   `json:"modified"`
}

type Manifest struct {
	Version           int             `json:"version"`
	Status            string          `json:"status"`
	ExitCode          int             `json:"exit_code"`
	AnalysisPerformed bool            `json:"analysis_performed"`
	Scope             string          `json:"scope"`
	Request           RequestInfo     `json:"request"`
	Authentication    string          `json:"authentication"`
	API               API             `json:"api"`
	Collector         Collector       `json:"collector"`
	StartedAt         time.Time       `json:"started_at"`
	FinishedAt        time.Time       `json:"finished_at"`
	Limits            Limits          `json:"limits"`
	Counts            Counts          `json:"counts"`
	Repositories      []Repository    `json:"repositories"`
	Inventory         Inventory       `json:"inventory"`
	Operations        []Operation     `json:"operations"`
	Issues            []Issue         `json:"issues"`
	Qualifications    []Qualification `json:"qualifications"`
}
