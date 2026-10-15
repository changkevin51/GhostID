package githubcollect

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestMalformedPageBeforeDrift(t *testing.T) {
	s := &simulation{override: func(req *http.Request, _ int) (*http.Response, error, bool) {
		if !strings.HasSuffix(req.URL.Path, "/environments") {
			return nil, nil, false
		}
		if req.URL.Query().Get("page") == "1" {
			return response(200, map[string]any{"total_count": 0, "environments": []any{}}, "Link", "<https://api.github.com"+req.URL.Path+"?page=2&per_page=100>; rel=\"next\""), nil, true
		}
		return response(200, map[string]any{"total_count": 1, "environments": []any{map[string]any{"name": "bad", "id": nil}}}), nil, true
	}}
	o, d := setup(t, s)
	if code, err := runWith(context.Background(), o, d); code != 3 {
		t.Fatal(code, err)
	}
	m := readManifest(t, o.Out)
	for _, r := range m.Repositories {
		c := coverage(&r, "environments")
		if c == nil || c.Status != "error" || len(c.AdvertisedTotals) != 2 || c.AdvertisedTotals[0] != 0 || c.AdvertisedTotals[1] != 1 {
			t.Fatal(c)
		}
	}
}
