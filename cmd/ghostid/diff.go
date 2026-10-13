package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/diff"
	"github.com/changkevin51/ghostid/internal/policy"
	"github.com/changkevin51/ghostid/internal/report"
)

const diffUsage = `usage: ghostid diff --before-policy <path> --after-policy <path> --contract <path> --identities <path> --role <role-arn> [--format json|text]

Compares trust-policy outcomes under one fixed contract and supplied candidate set.
Output format: json (default) or text.
Exit codes: 0 no new violations, 1 new violations found,
2 indeterminate (known findings retained), 3 input or execution error.
Persistent violations remain visible but do not trigger exit 1.
`

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, diffUsage) }
	beforePath := fs.String("before-policy", "", "path to the before trust policy JSON file")
	afterPath := fs.String("after-policy", "", "path to the after trust policy JSON file")
	contractPath := fs.String("contract", "", "path to the fixed approval contract JSON file")
	identitiesPath := fs.String("identities", "", "path to the fixed supplied candidates JSON file")
	role := fs.String("role", "", "declared target IAM role ARN")
	format := fs.String("format", "json", "output format: json or text")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if *format != "json" && *format != "text" {
		fmt.Fprintf(stderr, "ghostid: unknown diff format %+q (expected json or text)\n%s", *format, diffUsage)
		return exitError
	}
	if *beforePath == "" || *afterPath == "" || *contractPath == "" || *identitiesPath == "" || *role == "" || fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ghostid: diff requires --before-policy, --after-policy, --contract, --identities, --role and no other arguments\n%s", diffUsage)
		return exitError
	}
	before, err := load(*beforePath, policy.ParsePolicy)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: before policy %+q: %v\n", *beforePath, err)
		return exitError
	}
	after, err := load(*afterPath, policy.ParsePolicy)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: after policy %+q: %v\n", *afterPath, err)
		return exitError
	}
	c, err := load(*contractPath, check.ParseContract)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: contract %+q: %v\n", *contractPath, err)
		return exitError
	}
	if err := check.BindRole(c, *role); err != nil {
		fmt.Fprintf(stderr, "ghostid: %v\n", err)
		return exitError
	}
	candidates, err := load(*identitiesPath, check.ParseCandidates)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: identities %+q: %v\n", *identitiesPath, err)
		return exitError
	}
	r, err := diff.Evaluate(before, after, c, candidates, diff.Sources{BeforePolicy: *beforePath, AfterPolicy: *afterPath, Contract: *contractPath, Identities: *identitiesPath})
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: diff: %v\n", err)
		return exitError
	}
	if !writeDiff(before, after, r, *format, stdout, stderr) {
		return exitError
	}
	switch r.Status {
	case diff.Indeterminate:
		return exitIndeterminate
	case diff.NewViolationsFound:
		return exitViolation
	default:
		return exitOK
	}
}

func writeDiff(before, after policy.Policy, r diff.Result, format string, stdout, stderr io.Writer) bool {
	if err := diff.Validate(r); err != nil {
		fmt.Fprintf(stderr, "ghostid: report: %v\n", err)
		return false
	}
	if format == "json" {
		return writeResult(r, diffWriter{stdout}, stderr)
	}
	data, err := report.DiffText(before, after, r)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: report: %v\n", err)
		return false
	}
	if _, err := (diffWriter{stdout}).Write(data); err != nil {
		fmt.Fprintf(stderr, "ghostid: write result: %v\n", err)
		return false
	}
	return true
}

type diffWriter struct{ io.Writer }

func (w diffWriter) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
}
