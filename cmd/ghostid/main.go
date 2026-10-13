package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/generate"
	"github.com/changkevin51/ghostid/internal/policy"
	"github.com/changkevin51/ghostid/internal/report"
)

const (
	exitOK            = 0
	exitViolation     = 1
	exitIndeterminate = 2
	exitError         = 3
)

const usage = `usage: ghostid eval --policy <path> --identity <path>

Checks one supplied identity context against one AWS IAM role trust policy.
Exit codes: 0 supported evaluation (match or non-match), 2 indeterminate,
3 input or execution error.
`

const checkUsage = `usage: ghostid check --policy <path> --contract <path> --identities <path> --role <role-arn> [--format json|text]

Checks supplied candidates against an exact approval contract for one role.
Output format: json (default) or text.
Exit codes: 0 no violations among supplied candidates, 1 violations found,
2 indeterminate (known violations retained), 3 input or execution error.
`

const generateUsage = `usage: ghostid generate --inventory <path>

Generates a finite identity array from an explicit offline GitHub context inventory.
Exit codes: 0 generation completed or help displayed, 3 input or execution error.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage+"\n"+checkUsage+"\n"+generateUsage+"\n"+checkPlanUsage+"\n"+diffUsage)
		return exitError
	}
	switch args[0] {
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "check-plan":
		return runCheckPlan(args[1:], stdout, stderr)
	case "generate":
		return runGenerate(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "eval":
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stderr, usage+"\n"+checkUsage+"\n"+generateUsage+"\n"+checkPlanUsage+"\n"+diffUsage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "ghostid: unknown command %q\n%s", args[0], usage+"\n"+checkUsage+"\n"+generateUsage+"\n"+checkPlanUsage+"\n"+diffUsage)
		return exitError
	}

	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	policyPath := fs.String("policy", "", "path to the trust policy JSON file")
	identityPath := fs.String("identity", "", "path to the identity context JSON file")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if *policyPath == "" || *identityPath == "" || fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ghostid: eval requires --policy and --identity and no other arguments\n%s", usage)
		return exitError
	}

	p, err := load(*policyPath, policy.ParsePolicy)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: policy %q: %v\n", *policyPath, err)
		return exitError
	}
	id, err := load(*identityPath, policy.ParseIdentity)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: identity %q: %v\n", *identityPath, err)
		return exitError
	}

	res := policy.Evaluate(p, id)
	if !writeResult(res, stdout, stderr) {
		return exitError
	}
	if res.Decision == policy.Indeterminate {
		return exitIndeterminate
	}
	return exitOK
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, checkUsage) }
	policyPath := fs.String("policy", "", "path to the trust policy JSON file")
	contractPath := fs.String("contract", "", "path to the approval contract JSON file")
	identitiesPath := fs.String("identities", "", "path to the supplied candidates JSON file")
	role := fs.String("role", "", "declared target IAM role ARN")
	format := fs.String("format", "json", "output format: json or text")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if *format != "json" && *format != "text" {
		fmt.Fprintf(stderr, "ghostid: unknown check format %+q (expected json or text)\n%s", *format, checkUsage)
		return exitError
	}
	if *policyPath == "" || *contractPath == "" || *identitiesPath == "" || *role == "" || fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ghostid: check requires --policy, --contract, --identities, --role and no other arguments\n%s", checkUsage)
		return exitError
	}
	p, err := load(*policyPath, policy.ParsePolicy)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: policy %q: %v\n", *policyPath, err)
		return exitError
	}
	c, err := load(*contractPath, check.ParseContract)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: contract %q: %v\n", *contractPath, err)
		return exitError
	}
	if err := check.BindRole(c, *role); err != nil {
		fmt.Fprintf(stderr, "ghostid: %v\n", err)
		return exitError
	}
	candidates, err := load(*identitiesPath, check.ParseCandidates)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: identities %q: %v\n", *identitiesPath, err)
		return exitError
	}
	res := check.Evaluate(p, c, candidates)
	if !writeCheck(p, res, report.Sources{Policy: *policyPath, Contract: *contractPath, Identities: *identitiesPath}, *format, stdout, stderr) {
		return exitError
	}
	switch res.Status {
	case check.Indeterminate:
		return exitIndeterminate
	case check.ViolationsFound:
		return exitViolation
	default:
		return exitOK
	}
}

func writeCheck(p policy.Policy, r check.Result, sources report.Sources, format string, stdout, stderr io.Writer) bool {
	if format == "json" {
		return writeResult(r, stdout, stderr)
	}
	data, err := report.CheckText(p, r, sources)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: report: %v\n", err)
		return false
	}
	n, err := stdout.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: write result: %v\n", err)
		return false
	}
	return true
}

func runGenerate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, generateUsage) }
	path := fs.String("inventory", "", "path to the GitHub context inventory JSON file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if *path == "" || fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ghostid: generate requires --inventory and no other arguments\n%s", generateUsage)
		return exitError
	}
	inv, err := load(*path, generate.ParseInventory)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: inventory %q: %v\n", *path, err)
		return exitError
	}
	rows, err := generate.Generate(inv)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: generate: %v\n", err)
		return exitError
	}
	if !writeResult(rows, stdout, stderr) {
		return exitError
	}
	return exitOK
}

func writeResult(res any, stdout, stderr io.Writer) bool {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintf(stderr, "ghostid: encode result: %v\n", err)
		return false
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		fmt.Fprintf(stderr, "ghostid: write result: %v\n", err)
		return false
	}
	return true
}

func load[T any](path string, parse func([]byte) (T, error)) (T, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		var zero T
		return zero, err
	}
	return parse(data)
}
