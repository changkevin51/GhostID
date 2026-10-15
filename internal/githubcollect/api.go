package githubcollect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/changkevin51/ghostid/internal/input"
)

type reply struct {
	value  any
	header http.Header
	op     int
}

func newClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	t.MaxResponseHeaderBytes = 64 << 10
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func nonnegative(s string) *int64 {
	if s == "" {
		return nil
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func (e *engine) base(i int) string {
	r := &e.m.Repositories[i]
	name := r.Requested.Repository
	if r.Before != nil {
		name = r.Before.FullName
	}
	return "/repos/" + name
}

func (e *engine) get(ctx context.Context, i int, endpoint, path string, page *int) (reply, error) {
	bad := func(code string, exit int, stop bool) (reply, error) { return reply{}, fault{code, exit, stop} }
	for attempt := 1; attempt <= e.d.limits.Attempts; attempt++ {
		if e.stopped || ctx.Err() != nil {
			return bad("collection_interrupted", 3, true)
		}
		if len(e.m.Operations) >= e.d.limits.HTTPAttempts || e.responseBytes >= e.d.limits.AllResponseBytes {
			return bad("collection_limit", 2, true)
		}
		if delay := e.lastStart.Add(time.Duration(e.d.limits.PaceSeconds) * time.Second).Sub(e.d.now()); !e.lastStart.IsZero() && delay > 0 {
			if e.d.sleep(ctx, delay) != nil {
				return bad("collection_interrupted", 3, true)
			}
		}
		u, err := url.Parse(apiOrigin + path)
		if err != nil || u.Scheme != "https" || u.Host != "api.github.com" || u.User != nil || u.Fragment != "" {
			return bad("request_scope", 3, true)
		}
		child, cancel := context.WithTimeout(ctx, time.Duration(e.d.limits.RequestSeconds)*time.Second)
		req, err := http.NewRequestWithContext(child, http.MethodGet, u.String(), nil)
		if err != nil {
			cancel()
			return bad("request_scope", 3, true)
		}
		req.Header.Set("Authorization", "Bearer "+e.token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", apiVersion)
		req.Header.Set("User-Agent", "ghostid-github/1")
		e.lastStart = e.d.now().UTC()
		op := Operation{ID: len(e.m.Operations) + 1, Repository: e.m.Repositories[i].Key, Endpoint: endpoint, Page: page, Attempt: attempt, StartedAt: e.lastStart, Outcome: "error"}
		resp, callErr := e.d.do(req)
		var b []byte
		var h http.Header
		var f fault
		transient, rate := false, false
		if callErr != nil {
			f = fail("transport_failure", 2)
			var unknown x509.UnknownAuthorityError
			var invalid x509.CertificateInvalidError
			var hostname x509.HostnameError
			var verification *tls.CertificateVerificationError
			if errors.As(callErr, &unknown) || errors.As(callErr, &invalid) || errors.As(callErr, &hostname) || errors.As(callErr, &verification) {
				f = fault{"tls_failure", 3, true}
			} else {
				var n net.Error
				transient = errors.As(callErr, &n) && n.Timeout() || errors.Is(callErr, io.EOF) || errors.Is(callErr, io.ErrUnexpectedEOF) || errors.Is(callErr, net.ErrClosed)
			}
		} else if resp == nil || resp.Body == nil {
			f = fail("response_protocol", 3)
		} else {
			op.HTTPStatus = ptr(resp.StatusCode)
			h = resp.Header
			if id := h.Get("X-GitHub-Request-Id"); requestIDPattern.MatchString(id) {
				op.RequestID = ptr(id)
			}
			op.Remaining, op.Reset = nonnegative(h.Get("X-RateLimit-Remaining")), nonnegative(h.Get("X-RateLimit-Reset"))
			limit := min(e.d.limits.ResponseBytes, e.d.limits.AllResponseBytes-e.responseBytes)
			b, err = io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
			closeErr := resp.Body.Close()
			e.responseBytes += min(len(b), limit)
			if len(b) > limit {
				f = fault{"response_limit", 2, true}
			} else if err != nil || closeErr != nil {
				f = fail("response_truncated", 3)
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					f, transient = fail("transport_failure", 2), true
				}
			} else {
				switch resp.StatusCode {
				case 200:
				case 401:
					f = fault{"authentication_failed", 3, true}
				case 403:
					f = fail("access_unavailable", 2)
					rate = h.Get("Retry-After") != "" || op.Remaining != nil && *op.Remaining == 0
				case 404, 409, 451:
					f = fail("resource_unavailable", 2)
				case 429:
					f, rate = fail("rate_limited", 2), true
				case 500, 502, 503, 504:
					f, transient = fail("service_unavailable", 2), true
				case 301, 302, 303, 307, 308:
					f = fault{"redirect_refused", 3, true}
				case 410:
					f = fault{"api_version_unavailable", 3, true}
				default:
					f = fail("http_protocol", 3)
				}
			}
		}
		cancel()
		op.FinishedAt = e.d.now().UTC()
		if ctx.Err() != nil {
			f = fault{"collection_interrupted", 3, true}
			transient, rate = false, false
		}
		if f.code == "" {
			v, err := input.Decode(b)
			if err != nil {
				f = fail("response_json", 3)
			} else {
				op.Outcome = "success"
				e.m.Operations = append(e.m.Operations, op)
				return reply{v, h, op.ID}, nil
			}
		}
		if rate {
			f.code = "rate_limited"
		}
		op.Code = ptr(f.code)
		if (transient || rate) && attempt < e.d.limits.Attempts {
			delay := time.Duration(attempt) * time.Second
			if rate {
				delay = rateDelay(h, e.d.now(), attempt)
				if delay > time.Duration(e.d.limits.MaximumWaitSeconds)*time.Second {
					f.stop = true
				}
			}
			if deadline, ok := ctx.Deadline(); ok && e.d.now().Add(delay).After(deadline) {
				f.stop = true
			}
			if !f.stop {
				op.Outcome, op.Wait = "retry", int((delay+time.Second-1)/time.Second)
				e.m.Operations = append(e.m.Operations, op)
				if e.d.sleep(ctx, delay) != nil {
					return bad("collection_interrupted", 3, true)
				}
				continue
			}
		}
		if rate {
			f.stop = true
		}
		e.m.Operations = append(e.m.Operations, op)
		return reply{}, f
	}
	return bad("attempt_limit", 2, true)
}

func rateDelay(h http.Header, now time.Time, attempt int) time.Duration {
	delay, supplied := time.Duration(0), false
	if s := h.Get("Retry-After"); s != "" {
		if n := nonnegative(s); n != nil {
			if *n > 86400 {
				return 24 * time.Hour
			}
			delay, supplied = time.Duration(*n)*time.Second, true
		} else if t, err := http.ParseTime(s); err == nil {
			delay, supplied = max(time.Duration(0), t.Sub(now)), true
		} else {
			return 24 * time.Hour
		}
	}
	if n := nonnegative(h.Get("X-RateLimit-Reset")); n != nil {
		delay, supplied = max(delay, time.Unix(*n, 0).Sub(now)), true
	}
	if !supplied {
		return time.Duration(attempt) * time.Minute
	}
	return max(time.Second, delay)
}

func nextPage(h http.Header, base, id, endpoint string, page int) (string, error) {
	links := h.Values("Link")
	next := ""
	for _, line := range links {
		for _, item := range strings.Split(line, ",") {
			parts := strings.Split(strings.TrimSpace(item), ";")
			if len(parts) < 2 || !strings.HasPrefix(parts[0], "<") || !strings.HasSuffix(parts[0], ">") {
				return "", fault{"pagination_link", 3, true}
			}
			isNext := false
			for _, attr := range parts[1:] {
				p := strings.SplitN(strings.TrimSpace(attr), "=", 2)
				if len(p) != 2 {
					return "", fault{"pagination_link", 3, true}
				}
				if p[0] == "rel" {
					for _, rel := range strings.Fields(strings.Trim(p[1], `"`)) {
						if rel == "next" {
							isNext = true
						}
					}
				}
			}
			if !isNext {
				continue
			}
			if next != "" {
				return "", fault{"pagination_link", 3, true}
			}
			u, err := url.Parse(strings.TrimSuffix(strings.TrimPrefix(parts[0], "<"), ">"))
			if err != nil || u.Scheme != "https" || u.Host != "api.github.com" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
				return "", fault{"pagination_scope", 3, true}
			}
			if u.Path != base+"/"+endpoint && u.Path != "/repositories/"+id+"/"+endpoint {
				return "", fault{"pagination_scope", 3, true}
			}
			q, err := url.ParseQuery(u.RawQuery)
			if err != nil || len(q) != 2 || len(q["page"]) != 1 || len(q["per_page"]) != 1 || q.Get("per_page") != "100" || q.Get("page") != strconv.Itoa(page+1) {
				return "", fault{"pagination_scope", 3, true}
			}
			next = u.RequestURI()
		}
	}
	return next, nil
}
