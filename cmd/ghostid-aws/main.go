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

	"github.com/changkevin51/ghostid/internal/awscollect"
)

const usage = "usage: ghostid-aws collect --profile PROFILE --account-id ACCOUNT --region REGION (--role ARN [--role ARN ...] | --path-prefix PREFIX) --out FRESH_DIRECTORY [--aws BINARY]\nAWS CLI 2.37.12; read-only collection, no security verdict.\n"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(stderr, usage)
		return 0
	}
	if len(args) == 0 || args[0] != "collect" {
		fmt.Fprint(stderr, usage)
		return 3
	}
	var o awscollect.Options
	o.AWS = "aws"
	f := flag.NewFlagSet("collect", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.Usage = func() { fmt.Fprint(stderr, usage) }
	seen := map[string]bool{}
	for _, field := range []struct {
		name string
		dst  *string
	}{{"aws", &o.AWS}, {"profile", &o.Profile}, {"account-id", &o.AccountID}, {"region", &o.Region}, {"out", &o.Out}, {"path-prefix", &o.PathPrefix}} {
		f.Func(field.name, "required nonempty value", func(v string) error {
			if seen[field.name] || v == "" {
				return errors.New("invalid")
			}
			seen[field.name], *field.dst = true, v
			return nil
		})
	}
	f.Func("role", "exact role ARN; repeatable", func(v string) error {
		if v == "" {
			return errors.New("invalid")
		}
		o.Roles = append(o.Roles, v)
		return nil
	})
	if err := f.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprint(stderr, "ghostid-aws: invalid_arguments\n")
		return 3
	}
	if f.NArg() != 0 {
		fmt.Fprint(stderr, "ghostid-aws: invalid_arguments\n")
		return 3
	}
	code, err := awscollect.Run(ctx, o)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid-aws: %s\n", awscollect.Code(err))
	}
	return code
}
