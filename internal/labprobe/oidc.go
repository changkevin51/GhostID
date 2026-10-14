package labprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/input"
	"github.com/changkevin51/ghostid/internal/policy"
)

type tokenSource func(context.Context) (string, error)

func requestToken(ctx context.Context, endpoint, bearer string) (string, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	return fetchToken(ctx, endpoint, bearer, client)
}

func fetchToken(ctx context.Context, endpoint, bearer string, client *http.Client) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") ||
		!strings.HasSuffix(strings.ToLower(u.Hostname()), ".actions.githubusercontent.com") || bearer == "" {
		return "", fail("oidc_endpoint_configuration", 2)
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", fail("oidc_request", 3)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "", fail("oidc_transport", 2)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(b) > 65536 || resp.StatusCode != 200 {
		return "", fail("oidc_response", 2)
	}
	v, err := input.Decode(b)
	if err != nil {
		return "", fail("oidc_response_schema", 3)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return "", fail("oidc_response_schema", 3)
	}
	s, ok := m["value"].(string)
	if !ok || s == "" || len(s) > 32768 {
		return "", fail("oidc_response_schema", 3)
	}
	return s, nil
}

func tokenClaims(token string, e Experiment, which string, r RunInfo, ids []check.Candidate, now time.Time) (Claims, error) {
	var c Claims
	p := strings.Split(token, ".")
	if len(p) != 3 || p[0] == "" || p[1] == "" || p[2] == "" || len(token) > 32768 {
		return c, fail("token_structure", 2)
	}
	h, err := base64.RawURLEncoding.DecodeString(p[0])
	if err != nil {
		return c, fail("token_structure", 2)
	}
	v, err := input.Decode(h)
	if err != nil {
		return c, fail("token_structure", 2)
	}
	header, ok := v.(map[string]any)
	if !ok || header["alg"] != "RS256" {
		return c, fail("token_structure", 2)
	}
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		return c, fail("token_structure", 2)
	}
	v, err = input.Decode(b)
	if err != nil {
		return c, fail("token_claim_schema", 2)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return c, fail("token_claim_schema", 2)
	}
	// GitHub can add claims. Project only the needed fields before typed decoding.
	fields := []string{"iss", "aud", "sub", "repository", "repository_id", "repository_owner", "repository_owner_id", "ref", "event_name", "iat", "nbf", "exp", "run_id", "run_attempt", "sha", "workflow_ref", "workflow_sha"}
	projection := map[string]any{}
	for _, k := range fields {
		x, ok := m[k]
		if !ok {
			return c, fail("token_claim_schema", 2)
		}
		projection[k] = x
	}
	data, _ := json.Marshal(projection)
	if strict(data, &c) != nil {
		return Claims{}, fail("token_claim_schema", 2)
	}
	want := e.Repositories[which]
	if c.Issuer != issuer || c.Audience != audience || c.Repository != want.Name || c.RepositoryID != want.ID || c.OwnerID != want.OwnerID ||
		c.Owner != strings.Split(want.Name, "/")[0] || c.Ref != want.Ref || c.Event != "workflow_dispatch" ||
		c.RunID != r.ID || c.RunAttempt != r.Attempt || c.SHA != r.Commit || c.WorkflowRef != r.WorkflowRef || c.WorkflowSHA != r.WorkflowSHA ||
		m["environment"] != nil || m["runner_environment"] != "github-hosted" {
		return Claims{}, fail("token_context", 2)
	}
	if !validLifetime(c, now) {
		return Claims{}, fail("token_lifetime", 2)
	}
	id := policy.Identity{ProviderArn: e.Target.ProviderArn, Aud: c.Audience, Sub: c.Subject}
	index := 0
	if which == "experimental" {
		index = 5
	}
	if len(ids) != 6 || ids[index].Identity != id {
		return Claims{}, fail("candidate_coverage", 2)
	}
	return c, nil
}

func validLifetime(c Claims, now time.Time) bool {
	n := now.Unix()
	return c.Issued > 0 && c.NotBefore > 0 && c.Expires > c.Issued && c.Expires > c.NotBefore && c.Issued <= n+60 && c.Issued >= n-120 && c.NotBefore <= n+60 && c.Expires >= n+30
}
