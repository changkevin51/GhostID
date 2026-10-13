package input

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestDecode(t *testing.T) {
	for _, tt := range []struct {
		data string
		want any
	}{
		{"\xef\xbb\xbf{\"a\":[1,true,null,\"dé\"]}\n", map[string]any{"a": []any{json.Number("1"), true, nil, "dé"}}},
		{"[]", []any{}}, {"{}", map[string]any{}}, {"null", nil}, {"1.0", json.Number("1.0")},
	} {
		v, err := Decode([]byte(tt.data))
		if err != nil || !reflect.DeepEqual(v, tt.want) {
			t.Errorf("Decode(%q) = %#v, %v; want %#v", tt.data, v, err, tt.want)
		}
	}
}

func TestStrictErrors(t *testing.T) {
	for _, tt := range []struct{ data, fragment string }{
		{"", "unexpected end"}, {"[", "unexpected end"}, {"{}[]", "after the JSON"}, {"{} x", "after the JSON"},
		{`{"sub":"x","\u0073ub":"y"}`, "duplicate key"},
		{`{"a/b~":{"x":1,"x":2}}`, "/a~1b~0"},
		{`["\ud800"]`, "/0"}, {`["\udfff"]`, "/0"}, {"[\"\xff\"]", "/0"}, {`["\ufffd"]`, "/0"},
		{`{"\ufffd":0}`, "U+FFFD"},
		{strings.Repeat("[", 65) + strings.Repeat("]", 65), "nesting exceeds"},
		{"\xef\xbb\xbf\xef\xbb\xbf{}", "invalid JSON"},
	} {
		v, err := Decode([]byte(tt.data))
		if err == nil || !strings.Contains(err.Error(), tt.fragment) {
			t.Errorf("Decode(%q) = %#v, %v; want %q", tt.data, v, err, tt.fragment)
		}
	}
	if _, err := Decode([]byte(strings.Repeat("[", 64) + strings.Repeat("]", 64))); err != nil {
		t.Fatalf("depth 64 rejected: %v", err)
	}
}
