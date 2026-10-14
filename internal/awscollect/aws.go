package awscollect

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

func faultOf(err error) fault {
	f := fail("collection_failed", 3)
	errors.As(err, &f)
	return f
}

func errorFault(c capture) fault {
	if c.err != nil {
		return faultOf(c.err)
	}
	if c.exit == nil || *c.exit == 0 || len(c.out) != 0 {
		return fail("error_protocol", 3)
	}
	m, err := object(c.errs)
	if err != nil {
		return fail("error_json", 3)
	}
	code := text(m, "Code")
	if _, ok := m["Message"].(string); !ok {
		return fail("error_schema", 3)
	}
	f := fail("service_error", 2)
	switch code {
	case "AccessDenied", "AccessDeniedException", "NoSuchEntity":
	case "Throttling", "ThrottlingException", "RequestLimitExceeded", "ServiceUnavailable", "ServiceUnavailableException", "InternalFailure", "ServiceFailure", "InternalError", "EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError":
		f.transient = true
	case "ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "UnrecognizedClientException", "SignatureDoesNotMatch", "NoCredentials", "NoCredentialsError", "PartialCredentialsError", "ProfileNotFound", "UnauthorizedSSOTokenError", "SSOTokenLoadError", "TokenRetrievalError", "CredentialRetrievalError", "InvalidConfigError", "NoRegion", "RegionDisabledException":
		f.exit, f.auth = 3, true
	case "InvalidInput", "ValidationError":
		f.exit = 3
	default:
		return fail("error_code_unknown", 3)
	}
	f.service = ptr(code)
	if id := text(m, "RequestId"); requestPattern.MatchString(id) {
		f.request = ptr(id)
	}
	return f
}

func (e *engine) call(ctx context.Context, stage, service, operation string, entity *string, window *int, extra ...string) (map[string]any, error) {
	endpoint := "https://iam.amazonaws.com"
	if service == "sts" {
		endpoint = "https://sts." + e.o.Region + ".amazonaws.com"
	}
	args := []string{service, operation, "--profile", e.o.Profile, "--region", e.o.Region, "--endpoint-url", endpoint, "--output", "json", "--cli-error-format", "json", "--no-cli-pager", "--no-cli-auto-prompt", "--color", "off", "--cli-connect-timeout", strconv.Itoa(e.m.Limits.ConnectSeconds), "--cli-read-timeout", strconv.Itoa(e.m.Limits.ReadSeconds)}
	args = append(args, extra...)
	var last fault
	for attempt := 1; attempt <= e.m.Limits.Attempts; attempt++ {
		if ctx.Err() != nil {
			return nil, fail("collection_stopped", 2)
		}
		reserve := e.m.Limits.StdoutBytes + e.m.Limits.StderrBytes
		ceiling := e.m.Limits.ResponseBytes - reserve
		if stage == "auth_after" {
			ceiling = e.m.Limits.ResponseBytes
		}
		if e.responseBytes >= ceiling {
			return nil, fail("response_limit", 2)
		}
		op := Operation{Stage: stage, Operation: operation, EntityARN: entity, Window: window, Attempt: attempt, StartedAt: e.d.now().UTC()}
		limits := e.m.Limits
		remaining := ceiling - e.responseBytes
		limits.StdoutBytes = min(limits.StdoutBytes, remaining)
		limits.StderrBytes = min(limits.StderrBytes, remaining-limits.StdoutBytes)
		c := e.d.run(ctx, e.binary, args, e.env, limits)
		op.FinishedAt, op.Started, op.NativeExit = e.d.now().UTC(), c.started, c.exit
		e.responseBytes += len(c.out) + len(c.errs)
		var m map[string]any
		var err error
		switch {
		case e.responseBytes > e.m.Limits.ResponseBytes:
			err = fail("response_limit", 2)
		case c.err != nil || c.exit == nil || *c.exit != 0:
			err = errorFault(c)
		case len(c.errs) != 0:
			err = fail("success_stderr", 3)
		default:
			m, err = object(c.out)
		}
		clear(c.out)
		clear(c.errs)
		if err == nil {
			op.Outcome = "success"
			e.m.Operations = append(e.m.Operations, op)
			return m, nil
		}
		last = faultOf(err)
		op.Outcome, op.Code, op.ServiceCode, op.RequestID = "error", ptr(last.code), last.service, last.request
		if last.transient {
			op.Outcome = "transient_error"
		}
		e.m.Operations = append(e.m.Operations, op)
		if !last.transient || attempt == e.m.Limits.Attempts {
			return nil, last
		}
		if e.d.sleep(ctx, time.Duration(e.m.Limits.RetrySeconds[attempt-1])*time.Second) != nil {
			return nil, fail("collection_stopped", 2)
		}
	}
	return nil, last
}

func bindingFault(code string) fault { f := fail(code, 3); f.binding = true; return f }

func caller(m map[string]any, account string, at time.Time) (*Caller, error) {
	a, arn, user := text(m, "Account"), text(m, "Arn"), text(m, "UserId")
	p := strings.SplitN(arn, ":", 6)
	if !accountPattern.MatchString(a) || len(p) != 6 || p[0] != "arn" || p[3] != "" || p[5] == "" || len(arn) > 2048 || user == "" || len(user) > 1024 || strings.ContainsAny(arn+user, "\x00\r\n") {
		return nil, fail("caller_schema", 3)
	}
	c := &Caller{a, arn, user, at}
	if a != account || p[1] != "aws" || p[4] != account || (p[2] != "iam" && p[2] != "sts") {
		return c, bindingFault("caller_binding")
	}
	return c, nil
}

func identity(v any, account string) (*Identity, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail("role_schema", 3)
	}
	arn, name, path, id := text(m, "Arn"), text(m, "RoleName"), text(m, "Path"), text(m, "RoleId")
	p := strings.SplitN(arn, ":", 6)
	if len(p) == 6 && p[0] == "arn" && (p[1] != "aws" || p[4] != account) {
		return nil, bindingFault("role_account_binding")
	}
	parsed, err := roleARN(arn, account)
	if err != nil || !namePattern.MatchString(name) || !rolePath(path) || !idPattern.MatchString(id) {
		return nil, fail("role_schema", 3)
	}
	if parsed.Name != name || parsed.Path != path {
		return nil, bindingFault("role_identity_binding")
	}
	return &Identity{arn, name, path, id}, nil
}
