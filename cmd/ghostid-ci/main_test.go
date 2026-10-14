package main

import (
	"bytes"
	"testing"
)

func TestArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"--unknown"}, {"--base-root"}, {"--base-root", "base"}, {"extra"}} {
		var stderr bytes.Buffer
		if got := run(args, &stderr); got != 3 || stderr.Len() == 0 {
			t.Fatalf("%v: exit %d diagnostic %q", args, got, stderr.String())
		}
	}
	var stderr bytes.Buffer
	if got := run([]string{"--help"}, &stderr); got != 0 || stderr.String() != usage {
		t.Fatal("help conventions changed")
	}
}
