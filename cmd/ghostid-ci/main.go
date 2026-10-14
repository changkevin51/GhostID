// ghostid-ci is developer CI orchestration, not a public GhostID command.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/changkevin51/ghostid/internal/cigate"
)

const usage = "usage: ghostid-ci --base-root <checkout> --head-root <checkout> --base-sha <sha> --head-sha <sha> --binary <base-built-ghostid> --out <reports> [--artifact-name <safe-name>]\n"

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	var o cigate.Options
	fs := flag.NewFlagSet("ghostid-ci", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&o.BaseRoot, "base-root", "", "exact base checkout")
	fs.StringVar(&o.HeadRoot, "head-root", "", "exact proposed checkout")
	fs.StringVar(&o.BaseSHA, "base-sha", "", "full base commit SHA")
	fs.StringVar(&o.HeadSHA, "head-sha", "", "full proposed commit SHA")
	fs.StringVar(&o.Binary, "binary", "", "clean base-built GhostID executable")
	fs.StringVar(&o.Out, "out", "", "fresh dedicated report directory")
	fs.StringVar(&o.ArtifactName, "artifact-name", "local-ci-reports", "artifact display label")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if fs.NArg() != 0 || o.BaseRoot == "" || o.HeadRoot == "" || o.BaseSHA == "" || o.HeadSHA == "" || o.Binary == "" || o.Out == "" {
		fmt.Fprint(stderr, usage)
		return 3
	}
	m, e := cigate.Run(context.Background(), o)
	if e != nil {
		fmt.Fprintf(stderr, "ghostid-ci: collection failed: %q\n", e.Error())
		return 3
	}
	return m.GateExit
}
