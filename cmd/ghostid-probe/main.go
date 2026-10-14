// ghostid-probe observes the explicitly configured controlled lab only.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/changkevin51/ghostid/internal/labprobe"
)

const usage = "usage: ghostid-probe <snapshot|run|collect> [flags]\n"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 3
	}
	if args[0] == "--help" || args[0] == "-h" {
		fmt.Fprint(stderr, usage)
		return 0
	}
	command := args[0]
	var o labprobe.Options
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.Usage = func() { fmt.Fprint(stderr, usage) }
	f.StringVar(&o.Experiment, "experiment", "", "strict version-1 experiment configuration")
	f.StringVar(&o.Out, "out", "", "fresh output directory")
	switch command {
	case "snapshot":
		f.StringVar(&o.Bundle, "bundle", "", "frozen Block 11 render")
		f.StringVar(&o.Phase, "phase", "", "narrow, broad or corrected")
		f.StringVar(&o.Capture, "capture", "", "before, after or cleanup")
		f.StringVar(&o.AWS, "aws", "aws", "verified AWS CLI 2.37.12 executable")
		f.StringVar(&o.Profile, "profile", "", "explicit operator profile; never supplied to probe jobs")
	case "run":
		f.StringVar(&o.Snapshot, "snapshot", "", "before snapshot directory")
		f.StringVar(&o.Case, "case", "", "approved or experimental")
		f.StringVar(&o.GhostID, "ghostid", "", "clean source-pinned GhostID executable")
		f.StringVar(&o.AWS, "aws", "aws", "verified AWS CLI 2.37.12 executable")
		f.StringVar(&o.Control, "control", "", "same-phase approved probe directory")
	case "collect":
		f.StringVar(&o.Runs, "runs", "", "downloaded sanitized probe directories")
		f.StringVar(&o.Snapshots, "snapshots", "", "phase/before and phase/after directories")
		f.StringVar(&o.Cleanup, "cleanup", "", "verified narrow restoration snapshot")
	default:
		fmt.Fprint(stderr, usage)
		return 3
	}
	if err := f.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprint(stderr, "ghostid-probe: invalid arguments\n")
		return 3
	}
	if f.NArg() != 0 {
		f.Usage()
		return 3
	}
	code, err := labprobe.Run(ctx, command, o)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid-probe: %s\n", labprobe.Code(err))
	}
	return code
}
