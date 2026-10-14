package labprobe

import (
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/generate"
	"github.com/changkevin51/ghostid/internal/lab"
	"github.com/changkevin51/ghostid/internal/policy"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var sha40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
var decimal = regexp.MustCompile(`^[1-9][0-9]{0,39}$`)
var label = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,47}$`)
var regionName = regexp.MustCompile(`^(us|eu|ap|ca|sa|me|af|il|mx)-[a-z]+-[1-9]$`)
var repoName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var roleID = regexp.MustCompile(`^AROA[A-Z0-9]{12,64}$`)

func phaseOK(s string) bool { return s == "narrow" || s == "broad" || s == "corrected" }
func caseOK(s string) bool  { return s == "approved" || s == "experimental" }

func loadExperiment(path string) (Experiment, []byte, error) {
	b, err := read(path)
	if err != nil {
		return Experiment{}, nil, err
	}
	var e Experiment
	if err := strict(b, &e); err != nil {
		return e, nil, err
	}
	if err := validateExperiment(e); err != nil {
		return e, nil, err
	}
	return e, b, nil
}

func validateExperiment(e Experiment) error {
	if e.Version != 1 || !label.MatchString(e.ID) || !sha40.MatchString(e.Revision) || !hex64.MatchString(e.BundleHash) || !regionName.MatchString(e.Region) {
		return fail("experiment_configuration", 3)
	}
	t := e.Target
	if !regexp.MustCompile(`^[0-9]{12}$`).MatchString(t.Account) || t.Resource != resource ||
		(t.ProviderMode != "reuse" && t.ProviderMode != "create") ||
		t.ProviderArn != "arn:aws:iam::"+t.Account+":oidc-provider/token.actions.githubusercontent.com" {
		return fail("target_configuration", 3)
	}
	prefix := "arn:aws:iam::" + t.Account + ":role/ghostid-lab/"
	if !strings.HasPrefix(t.RoleArn, prefix) || !regexp.MustCompile(`^ghostid-lab-[A-Za-z0-9_+=,.@-]{1,52}$`).MatchString(roleName(t.RoleArn)) {
		return fail("target_configuration", 3)
	}
	if len(e.Repositories) != 2 {
		return fail("repository_configuration", 3)
	}
	for _, which := range []string{"approved", "experimental"} {
		r, ok := e.Repositories[which]
		if !ok || !repoName.MatchString(r.Name) || !decimal.MatchString(r.ID) || !decimal.MatchString(r.OwnerID) ||
			!strings.HasPrefix(r.Ref, "refs/heads/") || strings.ContainsAny(r.Ref, "*?\n\r\x00") {
			return fail("repository_configuration", 3)
		}
	}
	a, x := e.Repositories["approved"], e.Repositories["experimental"]
	if strings.EqualFold(a.Name, x.Name) || a.ID == x.ID || a.OwnerID != x.OwnerID || a.Ref != x.Ref || strings.Split(a.Name, "/")[0] != strings.Split(x.Name, "/")[0] {
		return fail("repository_configuration", 3)
	}
	for _, s := range []string{e.Inputs.Contract, e.Inputs.Inventory, e.Inputs.Candidates, e.Cleanup.Policy} {
		if !hex64.MatchString(s) {
			return fail("input_hash_configuration", 3)
		}
	}
	if e.Cleanup.Method != "restore_narrow" {
		return fail("cleanup_configuration", 3)
	}
	return nil
}

func roleName(arn string) string { return arn[strings.LastIndex(arn, "/")+1:] }

type frozen struct {
	experiment      Experiment
	experimentBytes []byte
	files           map[string][]byte
	parameters      map[string]string
	policies        map[string]string
	candidates      []check.Candidate
}

func loadBundle(e Experiment, eb []byte, root string) (frozen, error) {
	f := frozen{experiment: e, experimentBytes: eb, files: map[string][]byte{}, policies: map[string]string{}}
	mb, err := read(filepath.Join(root, "manifest.json"))
	if err != nil || digest(mb) != e.BundleHash {
		return f, fail("bundle_manifest_hash", 3)
	}
	var m lab.Manifest
	if err = strict(mb, &m); err != nil {
		return f, err
	}
	if m.Version != 1 || m.SourceKind != "configuration_render" || m.TerraformVersion != lab.TerraformVersion || m.RoleArn != e.Target.RoleArn || m.ResourceAddress != resource || m.GuardConnections != 0 || !hex64.MatchString(m.GhostIDSHA256) {
		return f, fail("bundle_provenance", 3)
	}
	want := []string{"candidates.json", "contract.json", "input.tfvars.json", "inventory.json", "policy-broad.json", "policy-corrected.json", "policy-narrow.json", "resource.txt", "role.txt"}
	if len(m.Artifacts) != len(want) {
		return f, fail("bundle_artifacts", 3)
	}
	for i, h := range m.Artifacts {
		if h.Path != want[i] || !hex64.MatchString(h.SHA256) {
			return f, fail("bundle_artifacts", 3)
		}
		b, err := read(filepath.Join(root, h.Path))
		if err != nil || digest(b) != h.SHA256 {
			return f, fail("bundle_artifact_hash", 3)
		}
		f.files[h.Path] = b
	}
	if err := validateInputs(e, f.files); err != nil {
		return f, err
	}
	f.parameters = m.Parameters
	p := m.Parameters
	if p["account_id"] != e.Target.Account || p["region"] != e.Region || p["provider_mode"] != e.Target.ProviderMode ||
		"arn:aws:iam::"+p["account_id"]+":role"+p["role_path"]+p["role_name"] != e.Target.RoleArn ||
		p["github_owner"]+"/"+p["approved_repo"] != e.Repositories["approved"].Name ||
		p["github_owner"]+"/"+p["experimental_repo"] != e.Repositories["experimental"].Name ||
		"refs/heads/"+p["main_branch"] != e.Repositories["approved"].Ref {
		return f, fail("bundle_parameters", 3)
	}
	if p["subject_format"] == "immutable" {
		if p["owner_id"] != e.Repositories["approved"].OwnerID || p["approved_repo_id"] != e.Repositories["approved"].ID || p["experimental_repo_id"] != e.Repositories["experimental"].ID {
			return f, fail("bundle_ids", 3)
		}
	} else if p["subject_format"] != "legacy" {
		return f, fail("bundle_subject_format", 3)
	}
	for _, mode := range []string{"narrow", "broad", "corrected"} {
		b := f.files["policy-"+mode+".json"]
		p, err := policy.ParsePolicy(b)
		if err != nil || len(p.Unsupported) != 0 {
			return f, fail("bundle_policy", 3)
		}
		h, err := canonical(b)
		if err != nil {
			return f, err
		}
		f.policies[mode] = h
	}
	if digest(f.files["policy-narrow.json"]) != e.Cleanup.Policy {
		return f, fail("cleanup_policy_hash", 3)
	}
	f.candidates, _ = check.ParseCandidates(f.files["candidates.json"])
	return f, nil
}

func validateInputs(e Experiment, files map[string][]byte) error {
	if digest(files["contract.json"]) != e.Inputs.Contract || digest(files["inventory.json"]) != e.Inputs.Inventory || digest(files["candidates.json"]) != e.Inputs.Candidates {
		return fail("fixed_input_hash", 3)
	}
	c, err := check.ParseContract(files["contract.json"])
	if err != nil || check.BindRole(c, e.Target.RoleArn) != nil {
		return fail("contract_input", 3)
	}
	ids, err := check.ParseCandidates(files["candidates.json"])
	if err != nil || len(ids) != 6 {
		return fail("candidate_input", 3)
	}
	if _, err := generate.ParseInventory(files["inventory.json"]); err != nil {
		return fail("inventory_input", 3)
	}
	if len(c.Approved) != 1 || c.Approved[0] != ids[0].Identity {
		return fail("fixed_approval", 3)
	}
	for _, id := range ids {
		if id.Identity.ProviderArn != e.Target.ProviderArn || id.Identity.Aud != audience {
			return fail("candidate_provider_audience", 3)
		}
	}
	return nil
}

func loadSnapshot(e Experiment, eb []byte, root string) (Snapshot, map[string][]byte, []byte, error) {
	b, err := read(filepath.Join(root, "snapshot.json"))
	if err != nil {
		return Snapshot{}, nil, nil, err
	}
	var s Snapshot
	if err := strict(b, &s); err != nil {
		return s, nil, nil, err
	}
	if err := validateSnapshot(e, eb, s); err != nil {
		return s, nil, nil, err
	}
	if err := validateReadbacks(s); err != nil {
		return s, nil, nil, err
	}
	files := map[string][]byte{}
	want := []string{"candidates.json", "contract.json", "inventory.json", "policy.json"}
	if len(s.Artifacts) != len(want) {
		return s, nil, nil, fail("snapshot_artifacts", 3)
	}
	for i, h := range s.Artifacts {
		if h.Path != want[i] {
			return s, nil, nil, fail("snapshot_artifacts", 3)
		}
		data, err := read(filepath.Join(root, h.Path))
		if err != nil || digest(data) != h.SHA256 {
			return s, nil, nil, fail("snapshot_artifact_hash", 3)
		}
		files[h.Path] = data
	}
	if err := validateInputs(e, files); err != nil {
		return s, nil, nil, err
	}
	h, err := canonical(files["policy.json"])
	if err != nil || h != s.PolicyCanonical || digest(files["policy.json"]) != s.PolicyHash {
		return s, nil, nil, fail("snapshot_policy_hash", 3)
	}
	if _, err := policy.ParsePolicy(files["policy.json"]); err != nil {
		return s, nil, nil, fail("snapshot_policy", 3)
	}
	return s, files, b, nil
}

func validateSnapshot(e Experiment, eb []byte, s Snapshot) error {
	for _, h := range s.Provider.Thumbprints {
		if !regexp.MustCompile(`^[a-fA-F0-9]{40}$`).MatchString(h) {
			return fail("provider_thumbprint_schema", 3)
		}
	}
	if s.Version != 1 || s.Kind != "snapshot" || s.Experiment != e.ID || s.ExperimentHash != digest(eb) || !phaseOK(s.Phase) ||
		(s.Capture != "before" && s.Capture != "after" && s.Capture != "cleanup") ||
		s.Account != e.Target.Account || s.Role.Arn != e.Target.RoleArn || s.Role.Name != roleName(e.Target.RoleArn) || !roleID.MatchString(s.Role.ID) ||
		s.Role.Duration != 3600 || "arn:aws:iam::"+s.Account+":role"+s.Role.Path+s.Role.Name != s.Role.Arn ||
		s.Provider.Arn != e.Target.ProviderArn || s.Provider.URL != "token.actions.githubusercontent.com" ||
		len(s.Provider.Clients) != 1 || s.Provider.Clients[0] != audience || s.Inputs != e.Inputs ||
		s.Role.Tags["Project"] != "GhostID" || s.Role.Tags["ManagedBy"] != "Terraform" || s.Role.Tags["Purpose"] != "oidc-trust-lab" ||
		s.Role.Tags["GitHubOwner"] != strings.Split(e.Repositories["approved"].Name, "/")[0] ||
		s.AWSVersion != AWSVersion || !hex64.MatchString(s.AWSDigest) || s.Captured.Before(s.Started) || s.Started.IsZero() ||
		!hex64.MatchString(s.PolicyHash) || !hex64.MatchString(s.PolicyCanonical) || !hex64.MatchString(s.ExpectedPolicyCanonical) ||
		(s.PolicyEncoding != "decoded_object" && s.PolicyEncoding != "url_encoded_string") {
		return fail("snapshot_configuration", 2)
	}
	if s.Capture == "cleanup" && s.Phase != "narrow" {
		return fail("cleanup_configuration", 2)
	}
	return nil
}

func validateReadbacks(s Snapshot) error {
	n := 1
	if s.Capture == "before" {
		n = 2
	}
	if len(s.Readbacks) != n {
		return fail("readback_settle_missing", 2)
	}
	b, _ := jsonBytes(s.Provider)
	h := digest(b)
	for _, r := range s.Readbacks {
		if r.Captured.Before(s.Started) || r.Captured.After(s.Captured) || !roleID.MatchString(r.RoleID) || !hex64.MatchString(r.PolicyCanonical) || !hex64.MatchString(r.ProviderHash) {
			return fail("readback_settle_schema", 3)
		}
	}
	last := s.Readbacks[n-1]
	if last.RoleID != s.Role.ID || last.PolicyCanonical != s.PolicyCanonical || last.ProviderHash != h || !last.Captured.Equal(s.Captured) {
		return fail("readback_settle_alignment", 3)
	}
	if n == 2 && (s.Readbacks[1].Captured.Sub(s.Readbacks[0].Captured) < 15*time.Second || s.Readbacks[1].Captured.Sub(s.Readbacks[0].Captured) > 5*time.Minute) {
		return fail("readback_settle_window", 2)
	}
	return nil
}
