package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/changkevin51/ghostid/internal/check"
	"github.com/changkevin51/ghostid/internal/policy"
	"github.com/changkevin51/ghostid/internal/report"
	"github.com/changkevin51/ghostid/internal/terraformplan"
)

const checkPlanUsage = `usage: ghostid check-plan --plan <path> --resource <exact-address> --contract <path> --identities <path> --role <role-arn> [--format json|text]

Checks one selected proposed IAM role from an exported Terraform saved plan.
Output format: json (default) or text. No Terraform or cloud commands are run.
Exit codes: 0 no violations among supplied candidates, 1 violations found,
2 indeterminate (known findings retained), 3 input, selection or execution error.
`

func runCheckPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, checkPlanUsage) }
	planPath := fs.String("plan", "", "path to an exported saved Terraform plan JSON file")
	resource := fs.String("resource", "", "exact current resource address")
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
		fmt.Fprintf(stderr, "ghostid: unknown check-plan format %+q (expected json or text)\n%s", *format, checkPlanUsage)
		return exitError
	}
	if *planPath == "" || *resource == "" || *contractPath == "" || *identitiesPath == "" || *role == "" || fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ghostid: check-plan requires --plan, --resource, --contract, --identities, --role and no other arguments\n%s", checkPlanUsage)
		return exitError
	}
	e, err := load(*planPath, func(data []byte) (terraformplan.Extraction, error) { return terraformplan.Parse(data, *resource) })
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: plan %+q: %v\n", *planPath, err)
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
	r, err := terraformplan.Evaluate(e, c, candidates, *planPath)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid: plan: %v\n", err)
		return exitError
	}
	var p policy.Policy
	if e.Policy != nil {
		p = *e.Policy
	}
	if !writePlan(p, r, report.Sources{Contract: *contractPath, Identities: *identitiesPath}, *format, stdout, stderr) {
		return exitError
	}
	switch r.Status {
	case check.Indeterminate:
		return exitIndeterminate
	case check.ViolationsFound:
		return exitViolation
	default:
		return exitOK
	}
}

func writePlan(p policy.Policy, r terraformplan.Result, sources report.Sources, format string, stdout, stderr io.Writer) bool {
	if format == "json" {
		return writeResult(r, planWriter{stdout}, stderr)
	}
	data, err := report.PlanText(p, r, sources)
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

type planWriter struct{ io.Writer }

func (w planWriter) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
}
