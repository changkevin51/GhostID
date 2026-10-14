package cigate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
)

type capture struct {
	stdout, stderr []byte
	exit           *int
	err            error
}

type runner func(context.Context, string, string, []string) capture

func execute(ctx context.Context, dir, binary string, args []string) capture {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = dir
	// Ambient Git variables must not redirect tree reads to another repository.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "GIT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	r := capture{stdout: stdout.Bytes(), stderr: stderr.Bytes()}
	if ctx.Err() != nil {
		r.err = ctx.Err()
		return r
	}
	if err == nil {
		code := 0
		r.exit = &code
	} else {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() >= 0 {
			code := ee.ExitCode()
			r.exit = &code
		} else {
			r.err = err
		}
	}
	return r
}
