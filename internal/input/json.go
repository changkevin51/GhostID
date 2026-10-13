package input

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxDepth = 64

// Decode parses exactly one JSON value into map[string]any, []any, string,
// json.Number, bool or nil. Unlike encoding/json alone, it rejects duplicate
// keys, trailing data, and strings altered by lossy UTF-8 replacement.
func Decode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	dec.UseNumber()
	v, err := readValue(dec, "", 1)
	if err == nil {
		if _, err := dec.Token(); err != io.EOF {
			return nil, errors.New("unexpected data after the JSON value")
		}
		return v, nil
	}
	var se *json.SyntaxError
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return nil, errors.New("unexpected end of JSON input")
	case errors.As(err, &se):
		return nil, fmt.Errorf("invalid JSON at byte offset %d: %v", se.Offset, err)
	}
	return nil, err
}

func readValue(dec *json.Decoder, at string, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth > maxDepth {
			return nil, fmt.Errorf("%s: nesting exceeds %d levels", where(at), maxDepth)
		}
		var v any
		switch t {
		case '{':
			v, err = readObject(dec, at, depth)
		case '[':
			v, err = readArray(dec, at, depth)
		default:
			return nil, fmt.Errorf("%s: unexpected %q", where(at), t)
		}
		if err != nil {
			return nil, err
		}
		_, err = dec.Token()
		return v, err
	case string:
		return t, checkString(t, at)
	}
	return tok, nil
}

func readObject(dec *json.Decoder, at string, depth int) (map[string]any, error) {
	m := map[string]any{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("%s: object key is not a string", where(at))
		}
		kat := Pointer(at, k)
		if err := checkString(k, kat); err != nil {
			return nil, err
		}
		if _, dup := m[k]; dup {
			return nil, fmt.Errorf("%s: duplicate key %q", where(at), k)
		}
		v, err := readValue(dec, kat, depth+1)
		if err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, nil
}

func readArray(dec *json.Decoder, at string, depth int) ([]any, error) {
	a := []any{}
	for dec.More() {
		v, err := readValue(dec, Pointer(at, strconv.Itoa(len(a))), depth+1)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
	}
	return a, nil
}

func checkString(s, at string) error {
	if strings.ContainsRune(s, utf8.RuneError) {
		return fmt.Errorf("%s: string contains U+FFFD (invalid UTF-8, unpaired surrogate escape, or literal replacement character)", where(at))
	}
	return nil
}

var pointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

// Pointer appends one RFC 6901 reference token to a JSON pointer.
func Pointer(base, token string) string {
	return base + "/" + pointerEscaper.Replace(token)
}

func where(at string) string {
	if at == "" {
		return "document root"
	}
	return at
}

func Kind(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case json.Number:
		return "number"
	case bool:
		return "boolean"
	case nil:
		return "null"
	}
	return fmt.Sprintf("%T", v)
}

func TypeError(at, want string, v any) error {
	return fmt.Errorf("%s: expected %s, got %s", where(at), want, Kind(v))
}
