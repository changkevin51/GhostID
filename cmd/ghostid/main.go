package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/changkevin51/ghostid/internal/policy"
)

const (
	exitOK            = 0
	exitIndeterminate = 2
	exitError         = 3
)

const usage = `usage: ghostid eval --policy <path> --identity <path>

Checks one supplied identity context against one AWS IAM role trust policy.
Exit codes: 0 supported evaluation (match or non-match), 2 indeterminate,
3 input or execution error.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	switch args[0] {
	case "eval":
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stderr, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "ghostid: unknown command %q\n%s", args[0], usage)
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
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintf(stderr, "ghostid: encode result: %v\n", err)
		return exitError
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		fmt.Fprintf(stderr, "ghostid: write result: %v\n", err)
		return exitError
	}
	if res.Decision == policy.Indeterminate {
		return exitIndeterminate
	}
	return exitOK
}

func load[T any](path string, parse func([]byte) (T, error)) (T, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		var zero T
		return zero, err
	}
	return parse(data)
}
