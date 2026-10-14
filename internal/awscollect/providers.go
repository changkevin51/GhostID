package awscollect

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"
)

func providerData(m map[string]any, arn string, at time.Time) (ProviderData, bool, error) {
	p := ProviderData{Version: 1, ARN: arn, CapturedAt: at}
	complete := true
	if value, present := m["Url"]; present {
		s, ok := value.(string)
		if !ok || s == "" || utf8.RuneCountInString(s) > 255 {
			return p, false, fail("provider_url_schema", 3)
		}
		normalized, normalization := s, "none"
		if strings.HasPrefix(s, "https://") {
			normalized, normalization = strings.TrimPrefix(s, "https://"), "removed_https_prefix"
		}
		if normalized != "token.actions.githubusercontent.com" {
			return p, false, fail("provider_url_binding", 3)
		}
		p.URL, p.URLComparison = ptr(s), &URLComparison{normalized, normalization}
	} else {
		complete = false
	}
	for _, field := range []struct {
		key string
		dst **[]string
	}{{"ClientIDList", &p.ClientIDs}, {"ThumbprintList", &p.Thumbprints}} {
		value, present := m[field.key]
		if !present {
			complete = false
			continue
		}
		rows, ok := value.([]any)
		if !ok {
			return p, false, fail("provider_list_schema", 3)
		}
		values := []string{}
		for _, value := range rows {
			s, ok := value.(string)
			if !ok || (field.key == "ClientIDList" && (s == "" || utf8.RuneCountInString(s) > 255)) || (field.key == "ThumbprintList" && !thumbPattern.MatchString(s)) {
				return p, false, fail("provider_value_schema", 3)
			}
			values = append(values, s)
		}
		*field.dst = ptr(values)
	}
	return p, complete, nil
}

func (e *engine) readProvider(ctx context.Context, index int) {
	p := &e.m.Providers[index]
	p.Status = "failed"
	m, err := e.call(ctx, "providers", "iam", "get-open-id-connect-provider", ptr(p.ARN), nil, "--open-id-connect-provider-arn", p.ARN)
	if err != nil {
		e.add("providers", "get-open-id-connect-provider", ptr(p.ARN), nil, err)
		return
	}
	data, complete, err := providerData(m, p.ARN, e.d.now().UTC())
	if err != nil {
		e.add("providers", "get-open-id-connect-provider", ptr(p.ARN), nil, err)
		return
	}
	b, err := jsonBytes(data)
	if err != nil {
		e.add("providers", "get-open-id-connect-provider", ptr(p.ARN), nil, err)
		return
	}
	file := "providers/" + safeID(p.ARN) + ".json"
	if !e.store(file, b) {
		e.add("providers", "get-open-id-connect-provider", ptr(p.ARN), nil, fail("artifact_limit", 2))
		e.stopped = true
		return
	}
	p.Artifact = &Artifact{file, digest(b), "metadata_projection", data.CapturedAt}
	p.Status = "complete"
	if !complete {
		p.Status = "partial"
		e.add("providers", "get-open-id-connect-provider", ptr(p.ARN), nil, fail("provider_fields_unavailable", 2))
	}
}
