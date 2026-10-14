package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		exit int
	}{{nil, 3}, {[]string{"--help"}, 0}, {[]string{"run", "--help"}, 0}, {[]string{"snapshot", "--help"}, 0}, {[]string{"collect", "--help"}, 0}, {[]string{"run", "--token=SECRET_SENTINEL"}, 3}, {[]string{"run", "--experiment"}, 3}, {[]string{"run", "extra"}, 3}, {[]string{"apply"}, 3}, {[]string{"collect"}, 3}} {
		var errs bytes.Buffer
		if got := run(context.Background(), tc.args, &errs); got != tc.exit {
			t.Fatalf("%v: %d", tc.args, got)
		}
		if strings.Contains(errs.String(), "SECRET_SENTINEL") {
			t.Fatal("argument echoed")
		}
	}
}
