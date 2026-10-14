// ghostid-lab prepares local artifacts; it never applies infrastructure.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/changkevin51/ghostid/internal/lab"
)

const usage = "usage: ghostid-lab <render|plan-sample|export-plan> [flags]\n"

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 3
	}
	if args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stderr, usage)
		return 0
	}
	cmd := args[0]
	var o lab.Options
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.Terraform, "terraform", "terraform", "Terraform 1.16.5 executable")
	fs.StringVar(&o.Out, "out", "", "fresh output directory")
	switch cmd {
	case "render":
		fs.StringVar(&o.Vars, "vars", "", "explicit tfvars JSON")
		fs.StringVar(&o.GhostID, "ghostid", "", "GhostID executable")
	case "plan-sample":
		fs.StringVar(&o.Bundle, "bundle", "", "validated render directory")
		fs.StringVar(&o.Mode, "mode", "", "narrow, broad or corrected")
		fs.StringVar(&o.ProviderMirror, "provider-mirror", "", "filesystem mirror without registry fallback")
	case "export-plan":
		fs.StringVar(&o.Plan, "plan", "", "existing saved plan")
	default:
		fmt.Fprint(stderr, usage)
		return 3
	}
	if cmd != "export-plan" {
		fs.StringVar(&o.LabRoot, "lab-root", "lab/terraform", "lab source directory")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 3
	}
	if err := lab.Run(context.Background(), cmd, o); err != nil {
		fmt.Fprintf(stderr, "ghostid-lab: %q\n", err.Error())
		return 3
	}
	return 0
}
