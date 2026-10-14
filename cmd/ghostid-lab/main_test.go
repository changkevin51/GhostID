package main

import (
	"bytes"
	"testing"
)

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"apply"}, {"render"}, {"render", "--unknown"}, {"render", "extra"}, {"plan-sample", "--mode", "broad"}, {"export-plan", "--plan"}, {"render", "--aws-profile", "real"}} {
		var errs bytes.Buffer
		if code := run(args, &errs); code != 3 || errs.Len() == 0 {
			t.Fatalf("%v code=%d stderr=%q", args, code, errs.String())
		}
	}
	for _, args := range [][]string{{"--help"}, {"render", "--help"}, {"plan-sample", "--help"}, {"export-plan", "--help"}} {
		var errs bytes.Buffer
		if code := run(args, &errs); code != 0 || errs.Len() == 0 {
			t.Fatalf("%v code=%d", args, code)
		}
	}
}
