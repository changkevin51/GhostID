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

	"github.com/changkevin51/ghostid/internal/githubcollect"
)

const usage = "usage: ghostid-github collect --request FILE --out FRESH_DIRECTORY [--token-env GH_TOKEN]\nRead-only selected-repository collection; no security verdict.\n"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr, githubcollect.Run)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer, collect func(context.Context, githubcollect.Options) (int, error)) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(stderr, usage)
		return 0
	}
	if len(args) == 0 || args[0] != "collect" {
		fmt.Fprint(stderr, usage)
		return 3
	}
	o := githubcollect.Options{TokenEnv: "GH_TOKEN"}
	f := flag.NewFlagSet("collect", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.Usage = func() {}
	seen := map[string]bool{}
	for _, field := range []struct {
		name string
		dst  *string
	}{{"request", &o.Request}, {"out", &o.Out}, {"token-env", &o.TokenEnv}} {
		f.Func(field.name, "nonempty value", func(v string) error {
			if seen[field.name] || v == "" {
				return errors.New("invalid")
			}
			seen[field.name], *field.dst = true, v
			return nil
		})
	}
	if err := f.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stderr, usage)
			return 0
		}
		fmt.Fprint(stderr, "ghostid-github: invalid_arguments\n")
		return 3
	}
	if f.NArg() != 0 || o.Request == "" || o.Out == "" {
		fmt.Fprint(stderr, "ghostid-github: invalid_arguments\n")
		return 3
	}
	code, err := collect(ctx, o)
	if err != nil {
		fmt.Fprintf(stderr, "ghostid-github: %s\n", githubcollect.Code(err))
	}
	return code
}
