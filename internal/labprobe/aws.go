package labprobe

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/changkevin51/ghostid/internal/input"
)

var requestIDPattern = regexp.MustCompile(`^[0-9a-fA-F-]{32,64}$`)

func object(b []byte) (map[string]any, error) {
	v, err := input.Decode(b)
	if err != nil {
		return nil, fail("aws_response_schema", 3)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail("aws_response_schema", 3)
	}
	return m, nil
}
func text(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func errorObservation(c capture) (string, *string, *string, error) {
	if c.err != nil {
		if Exit(c.err) == 2 {
			return "transient_error", nil, nil, c.err
		}
		return "protocol_error", nil, nil, c.err
	}
	if c.exit == nil || *c.exit == 0 || len(c.out) != 0 {
		return "protocol_error", nil, nil, fail("aws_error_protocol", 3)
	}
	m, err := object(c.errs)
	if err != nil {
		return "protocol_error", nil, nil, fail("aws_error_schema", 3)
	}
	code := text(m, "Code")
	if _, ok := m["Message"].(string); !ok {
		return "protocol_error", nil, nil, fail("aws_error_schema", 3)
	}
	kind := ""
	switch code {
	case "AccessDenied":
		kind = "authorization_denied"
	case "InvalidIdentityToken", "ExpiredToken", "ExpiredTokenException", "IDPRejectedClaim", "IDPCommunicationError":
		kind = "token_provider_error"
	case "Throttling", "ThrottlingException", "RequestLimitExceeded", "ServiceUnavailable", "InternalFailure", "ServiceFailure", "EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError":
		kind = "transient_error"
	case "NoRegion", "NoCredentials", "NoCredentialsError", "RegionDisabledException", "InvalidClientTokenId", "NoSuchEntity", "AccessDeniedException":
		kind = "configuration_error"
	default:
		return "protocol_error", nil, nil, fail("aws_error_code_unsupported", 3)
	}
	var id *string
	if s := text(m, "RequestId"); regexp.MustCompile(`^[0-9a-fA-F-]{32,64}$`).MatchString(s) {
		id = &s
	}
	return kind, &code, id, nil
}

type credentials struct {
	access, secret, token string
	expiration            time.Time
	arn, id               string
}

func issued(c capture, e Experiment, s Snapshot, session string, claims Claims, now time.Time) (credentials, error) {
	var creds credentials
	if c.err != nil || c.exit == nil || *c.exit != 0 || len(c.errs) != 0 {
		return creds, fail("aws_success_protocol", 3)
	}
	m, err := object(c.out)
	if err != nil {
		return creds, err
	}
	values, ok := m["Credentials"].(map[string]any)
	if !ok {
		return creds, fail("aws_credentials_schema", 3)
	}
	user, ok := m["AssumedRoleUser"].(map[string]any)
	if !ok {
		return creds, fail("aws_identity_schema", 3)
	}
	creds.access = text(values, "AccessKeyId")
	creds.secret = text(values, "SecretAccessKey")
	creds.token = text(values, "SessionToken")
	creds.expiration, err = time.Parse(time.RFC3339, text(values, "Expiration"))
	if err != nil || creds.access == "" || creds.secret == "" || creds.token == "" ||
		creds.expiration.Before(now.Add(30*time.Second)) || creds.expiration.After(now.Add(960*time.Second)) {
		return credentials{}, fail("aws_credentials_schema", 3)
	}
	creds.arn = text(user, "Arn")
	creds.id = text(user, "AssumedRoleId")
	if creds.arn != sessionARN(e, session) || creds.id != s.Role.ID+":"+session ||
		text(m, "SubjectFromWebIdentityToken") != claims.Subject || text(m, "Audience") != claims.Audience {
		return creds, fail("issued_session_mismatch", 2)
	}
	return creds, nil
}

func sessionARN(e Experiment, session string) string {
	return "arn:aws:sts::" + e.Target.Account + ":assumed-role/" + roleName(e.Target.RoleArn) + "/" + session
}

func confirmed(c capture, e Experiment, s Snapshot, session string, creds credentials) (*Identity, error) {
	if c.err != nil || c.exit == nil || *c.exit != 0 || len(c.errs) != 0 {
		return nil, fail("identity_confirmation_failed", 2)
	}
	m, err := object(c.out)
	if err != nil {
		return nil, err
	}
	if text(m, "Account") != e.Target.Account || text(m, "Arn") != sessionARN(e, session) || text(m, "UserId") != s.Role.ID+":"+session || text(m, "Arn") != creds.arn || text(m, "UserId") != creds.id {
		return nil, fail("confirmed_session_mismatch", 2)
	}
	return &Identity{e.Target.Account, creds.arn, creds.id, creds.expiration}, nil
}

func assume(ctx context.Context, run runner, binary, home string, e Experiment, s Snapshot, session, token string, claims Claims, now func() time.Time) (a Attempt) {
	a = Attempt{Started: now().UTC(), Endpoint: stsEndpoint(e), Session: session, TokenIssued: &claims.Issued, TokenExpires: &claims.Expires, Observation: "protocol_error", Reason: "assume_not_completed"}
	defer func() { a.Finished = now().UTC() }()
	path := filepath.Join(home, "token")
	if err := os.WriteFile(path, []byte(token), 0600); err != nil {
		a.Reason = "token_file_write"
		return
	}
	defer func() {
		if os.Remove(path) != nil {
			a.Reason = "token_file_cleanup"
		}
	}()
	args := []string{"sts", "assume-role-with-web-identity", "--role-arn", e.Target.RoleArn, "--role-session-name", session, "--duration-seconds", "900", "--web-identity-token", "file://" + path, "--no-sign-request", "--endpoint-url", stsEndpoint(e)}
	args = append(args, commonAWS(e.Region)...)
	c := run(ctx, binary, args, isolatedEnv(home))
	defer clear(c.out)
	defer clear(c.errs)
	a.AssumeExit = c.exit
	if c.err != nil || c.exit == nil || *c.exit != 0 {
		kind, code, id, err := errorObservation(c)
		a.Observation, a.ServiceCode, a.RequestID = kind, code, id
		a.Reason = "aws_service_error"
		if err != nil {
			a.Reason = Code(err)
		}
		return
	}
	creds, err := issued(c, e, s, session, claims, now())
	a.CredentialsIssued = creds.access != ""
	if a.CredentialsIssued && !creds.expiration.IsZero() {
		v := creds.expiration
		a.CredentialExpiration = &v
	}
	if err != nil {
		a.Observation = "credentials_unconfirmed"
		a.Reason = Code(err)
		if !a.CredentialsIssued {
			a.Observation = "protocol_error"
		}
		return
	}
	// Only these newly issued credentials enter this child's private environment.
	env := append(isolatedEnv(home), "AWS_ACCESS_KEY_ID="+creds.access, "AWS_SECRET_ACCESS_KEY="+creds.secret, "AWS_SESSION_TOKEN="+creds.token)
	args = []string{"sts", "get-caller-identity", "--endpoint-url", stsEndpoint(e)}
	args = append(args, commonAWS(e.Region)...)
	c = run(ctx, binary, args, env)
	defer clear(c.out)
	defer clear(c.errs)
	a.IdentityExit = c.exit
	identity, err := confirmed(c, e, s, session, creds)
	if err != nil {
		a.Observation = "credentials_unconfirmed"
		a.Reason = Code(err)
		return
	}
	a.Identity = identity
	a.Observation = "session_confirmed"
	a.Reason = "target_session_confirmed"
	return
}
