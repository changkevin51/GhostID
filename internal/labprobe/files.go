package labprobe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/changkevin51/ghostid/internal/input"
)

const maxBytes = 4 << 20

// Faults deliberately contain codes only, never subprocess/HTTP diagnostics.
type fault struct {
	code string
	exit int
}

func (f fault) Error() string          { return f.code }
func fail(code string, exit int) error { return fault{code, exit} }
func Exit(err error) int {
	var f fault
	if errors.As(err, &f) {
		return f.exit
	}
	return 3
}
func Code(err error) string {
	var f fault
	if errors.As(err, &f) {
		return f.code
	}
	return "operation_failed"
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func read(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fail("input_unavailable", 3)
	}
	defer f.Close()
	info, err := f.Stat()
	link, e := os.Lstat(path)
	if err != nil || e != nil || !info.Mode().IsRegular() || !link.Mode().IsRegular() {
		return nil, fail("input_not_regular", 3)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || len(b) > maxBytes {
		return nil, fail("input_size", 3)
	}
	return b, nil
}

func strict(b []byte, dst any) error {
	v, err := input.Decode(b)
	if err != nil {
		return fail("invalid_json", 3)
	}
	if !required(v, reflect.TypeOf(dst).Elem()) {
		return fail("missing_or_null_field", 3)
	}
	d := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return fail("invalid_schema", 3)
	}
	return nil
}

func required(v any, t reflect.Type) bool {
	if t.Kind() == reflect.Pointer {
		return v == nil || required(v, t.Elem())
	}
	if t == reflect.TypeOf(time.Time{}) {
		_, ok := v.(string)
		return ok
	}
	if v == nil {
		return false
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			return false
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tag := strings.Split(f.Tag.Get("json"), ",")
			if tag[0] == "-" {
				continue
			}
			name := tag[0]
			if name == "" {
				name = f.Name
			}
			x, found := m[name]
			if !found && len(tag) > 1 && tag[1] == "omitempty" {
				continue
			}
			if !found || !required(x, f.Type) {
				return false
			}
		}
	case reflect.Slice:
		a, ok := v.([]any)
		if !ok {
			return false
		}
		for _, x := range a {
			if !required(x, t.Elem()) {
				return false
			}
		}
	case reflect.Map:
		m, ok := v.(map[string]any)
		if !ok {
			return false
		}
		for _, x := range m {
			if !required(x, t.Elem()) {
				return false
			}
		}
	}
	return true
}

func jsonBytes(v any) ([]byte, error) {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return nil, fail("report_encode", 3)
	}
	return append(b, '\n'), nil
}

func canonical(b []byte) (string, error) {
	v, err := input.Decode(b)
	if err != nil {
		return "", fail("invalid_policy_json", 3)
	}
	b, err = json.Marshal(v)
	if err != nil {
		return "", fail("invalid_policy_json", 3)
	}
	return digest(b), nil
}

func put(dir, name string, b []byte) error {
	if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
		return fail("output_write", 3)
	}
	return nil
}

func publish(out string, files map[string][]byte) error {
	if out == "" {
		return fail("output_required", 3)
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return fail("output_exists", 3)
	}
	parent := filepath.Dir(out)
	if os.MkdirAll(parent, 0700) != nil {
		return fail("output_parent", 3)
	}
	dir, err := os.MkdirTemp(parent, ".ghostid-probe-")
	if err != nil {
		return fail("output_temp", 3)
	}
	defer os.RemoveAll(dir)
	for name, b := range files {
		if strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
			return fail("output_name", 3)
		}
		if err := put(dir, name, b); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		return fail("output_exists", 3)
	}
	if os.Rename(dir, out) != nil {
		return fail("output_publish", 3)
	}
	return nil
}
