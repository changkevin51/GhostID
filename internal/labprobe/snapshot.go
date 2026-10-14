package labprobe

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/changkevin51/ghostid/internal/input"
	"github.com/changkevin51/ghostid/internal/policy"
)

func operatorEnv() []string {
	env := []string{}
	for _, entry := range os.Environ() {
		k, _, _ := strings.Cut(entry, "=")
		k = strings.ToUpper(k)
		if strings.HasPrefix(k, "AWS_ENDPOINT") || k == "AWS_ACCESS_KEY_ID" || k == "AWS_SECRET_ACCESS_KEY" || k == "AWS_SESSION_TOKEN" ||
			k == "AWS_PROFILE" || k == "AWS_DEFAULT_PROFILE" || k == "AWS_ROLE_ARN" || k == "AWS_WEB_IDENTITY_TOKEN_FILE" ||
			k == "AWS_CA_BUNDLE" || k == "AWS_PAGER" || k == "AWS_MAX_ATTEMPTS" || k == "AWS_CLI_AUTO_PROMPT" || k == "AWS_CLI_ERROR_FORMAT" ||
			k == "HTTP_PROXY" || k == "HTTPS_PROXY" || k == "ALL_PROXY" {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=1", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off", "AWS_CLI_ERROR_FORMAT=json")
}

func extractPolicy(v any) ([]byte, string, error) {
	encoding := "decoded_object"
	var b []byte
	switch x := v.(type) {
	case map[string]any:
		b, _ = json.Marshal(x)
	case string:
		if !strings.HasPrefix(strings.ToUpper(x), "%7B") {
			return nil, "", fail("policy_string_encoding", 3)
		}
		s, err := url.PathUnescape(x)
		if err != nil {
			return nil, "", fail("policy_string_encoding", 3)
		}
		b = []byte(s)
		encoding = "url_encoded_string"
	default:
		return nil, "", fail("policy_representation", 3)
	}
	if _, err := input.Decode(b); err != nil {
		return nil, "", fail("readback_policy_json", 3)
	}
	if _, err := policy.ParsePolicy(b); err != nil {
		return nil, "", fail("readback_policy_input", 3)
	}
	return append(b, '\n'), encoding, nil
}

func captureSnapshot(ctx context.Context, o Options, f frozen, run runner, now func() time.Time) (Snapshot, map[string][]byte, error) {
	e := f.experiment
	s := Snapshot{Version: 1, Kind: "snapshot", Experiment: e.ID, ExperimentHash: digest(f.experimentBytes), Phase: o.Phase, Capture: o.Capture, Started: now().UTC(), Account: e.Target.Account, Inputs: e.Inputs, AWSVersion: AWSVersion, Artifacts: []Hash{}, Readbacks: []Readback{}}
	if !phaseOK(o.Phase) || (o.Capture != "before" && o.Capture != "after" && o.Capture != "cleanup") || (o.Capture == "cleanup" && o.Phase != "narrow") || o.Profile == "" {
		return s, nil, fail("snapshot_arguments", 3)
	}
	binary, hash, err := executable(o.AWS)
	if err != nil {
		return s, nil, err
	}
	s.AWSDigest = hash
	env := operatorEnv()
	if err := verifyAWS(ctx, run, binary, env); err != nil {
		return s, nil, err
	}
	call := func(service, operation string, extra ...string) (map[string]any, error) {
		endpoint := "https://iam.amazonaws.com"
		if service == "sts" {
			endpoint = stsEndpoint(e)
		}
		args := []string{service, operation, "--profile", o.Profile, "--endpoint-url", endpoint}
		args = append(args, extra...)
		args = append(args, commonAWS(e.Region)...)
		c := run(ctx, binary, args, env)
		defer clear(c.out)
		defer clear(c.errs)
		if c.err != nil {
			return nil, c.err
		}
		if c.exit == nil || *c.exit != 0 || len(c.errs) != 0 {
			return nil, fail("readback_failed", 2)
		}
		return object(c.out)
	}
	caller, err := call("sts", "get-caller-identity")
	if err != nil {
		return s, nil, err
	}
	if text(caller, "Account") != e.Target.Account {
		return s, nil, fail("operator_account_mismatch", 2)
	}
	outer, err := call("iam", "get-role", "--role-name", roleName(e.Target.RoleArn))
	if err != nil {
		return s, nil, err
	}
	r, ok := outer["Role"].(map[string]any)
	if !ok {
		return s, nil, fail("role_readback_schema", 3)
	}
	s.Role = Role{Arn: text(r, "Arn"), Name: text(r, "RoleName"), Path: text(r, "Path"), ID: text(r, "RoleId"), Tags: map[string]string{}}
	n, ok := r["MaxSessionDuration"].(json.Number)
	if !ok {
		return s, nil, fail("role_readback_schema", 3)
	}
	if _, err := n.Int64(); err != nil {
		return s, nil, fail("role_readback_schema", 3)
	}
	v, _ := n.Int64()
	s.Role.Duration = int(v)
	tags, ok := r["Tags"].([]any)
	if !ok {
		return s, nil, fail("role_tags_missing", 2)
	}
	for _, v := range tags {
		m, ok := v.(map[string]any)
		if !ok {
			return s, nil, fail("role_tags_schema", 3)
		}
		k, value := text(m, "Key"), text(m, "Value")
		if k == "Project" || k == "ManagedBy" || k == "Purpose" || k == "GitHubOwner" {
			if _, dup := s.Role.Tags[k]; dup {
				return s, nil, fail("role_tags_schema", 3)
			}
			s.Role.Tags[k] = value
		}
	}
	if r["PermissionsBoundary"] != nil {
		return s, nil, fail("unexpected_role_boundary", 2)
	}
	for _, item := range []struct{ op, key string }{{"list-role-policies", "PolicyNames"}, {"list-attached-role-policies", "AttachedPolicies"}} {
		m, err := call("iam", item.op, "--role-name", s.Role.Name)
		if err != nil {
			return s, nil, err
		}
		a, ok := m[item.key].([]any)
		if !ok || len(a) != 0 || m["IsTruncated"] == true {
			return s, nil, fail("unexpected_role_permissions", 2)
		}
	}
	provider, err := call("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", e.Target.ProviderArn)
	if err != nil {
		return s, nil, err
	}
	s.Provider = Provider{Arn: e.Target.ProviderArn, URL: text(provider, "Url"), Clients: []string{}, Thumbprints: []string{}}
	for _, item := range []struct {
		key string
		dst *[]string
	}{{"ClientIDList", &s.Provider.Clients}, {"ThumbprintList", &s.Provider.Thumbprints}} {
		a, ok := provider[item.key].([]any)
		if !ok {
			return s, nil, fail("provider_readback_schema", 3)
		}
		for _, v := range a {
			str, ok := v.(string)
			if !ok {
				return s, nil, fail("provider_readback_schema", 3)
			}
			*item.dst = append(*item.dst, str)
		}
		sort.Strings(*item.dst)
	}
	b, encoding, err := extractPolicy(r["AssumeRolePolicyDocument"])
	if err != nil {
		return s, nil, err
	}
	s.PolicyEncoding = encoding
	s.PolicyHash = digest(b)
	s.PolicyCanonical, err = canonical(b)
	if err != nil {
		return s, nil, err
	}
	s.ExpectedPolicyCanonical = f.policies[o.Phase]
	s.Captured = now().UTC()
	providerBytes, _ := jsonBytes(s.Provider)
	s.Readbacks = append(s.Readbacks, Readback{s.Captured, s.Role.ID, s.PolicyCanonical, digest(providerBytes)})
	if err := validateSnapshot(e, f.experimentBytes, s); err != nil {
		return s, nil, err
	}
	files := map[string][]byte{"policy.json": b, "contract.json": f.files["contract.json"], "inventory.json": f.files["inventory.json"], "candidates.json": f.files["candidates.json"]}
	for _, name := range []string{"candidates.json", "contract.json", "inventory.json", "policy.json"} {
		s.Artifacts = append(s.Artifacts, Hash{name, digest(files[name])})
	}
	return s, files, nil
}
