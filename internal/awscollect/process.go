package awscollect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type capture struct {
	out, errs []byte
	exit      *int
	started   bool
	err       error
}
type runner func(context.Context, string, []string, []string, Limits) capture

type bounded struct {
	data     []byte
	limit    int
	overflow bool
	cancel   context.CancelFunc
}

func (b *bounded) Write(p []byte) (int, error) {
	if len(p) > b.limit-len(b.data) {
		b.overflow = true
		b.cancel()
		return 0, io.ErrShortWrite
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func execute(ctx context.Context, binary string, args, env []string, limits Limits) capture {
	child, cancel := context.WithTimeout(ctx, time.Duration(limits.ChildSeconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(child, binary, args...)
	cmd.Env, cmd.WaitDelay = env, 2*time.Second
	out := bounded{limit: limits.StdoutBytes, cancel: cancel}
	errs := bounded{limit: limits.StderrBytes, cancel: cancel}
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := cmd.Run()
	r := capture{out: out.data, errs: errs.data, started: cmd.Process != nil}
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() >= 0 {
		r.exit = ptr(cmd.ProcessState.ExitCode())
	}
	switch {
	case out.overflow || errs.overflow:
		r.err = fail("process_output_limit", 2)
	case ctx.Err() != nil:
		r.err = fail("collection_stopped", 2)
	case child.Err() != nil:
		f := fail("child_timeout", 2)
		f.transient = true
		r.err = f
	case err != nil:
		var native *exec.ExitError
		if !errors.As(err, &native) || native.ExitCode() < 0 {
			r.err = fail("process_start_or_signal", 3)
		}
	}
	return r
}

func executable(name string) (string, string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", "", fail("tool_unavailable", 3)
	}
	p, err = filepath.Abs(p)
	if err != nil {
		return "", "", fail("tool_path", 3)
	}
	info, err := os.Stat(p)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<20 {
		return "", "", fail("tool_unavailable", 3)
	}
	f, err := os.Open(p)
	if err != nil {
		return "", "", fail("tool_unavailable", 3)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (256<<20)+1))
	if err != nil || n > 256<<20 {
		return "", "", fail("tool_digest", 3)
	}
	return p, hex.EncodeToString(h.Sum(nil)), nil
}

func profileEnv(source []string, scratch string) []string {
	env := []string{}
	for _, entry := range source {
		key, value, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(key)
		if upper == "AWS_CONFIG_FILE" || upper == "AWS_SHARED_CREDENTIALS_FILE" {
			if value != "" {
				if absolute, err := filepath.Abs(value); err == nil {
					env = append(env, upper+"="+absolute)
				}
			}
			continue
		}
		if strings.HasPrefix(upper, "AWS_") || strings.HasPrefix(upper, "PYTHON") || strings.HasPrefix(upper, "ACTIONS_") || strings.HasPrefix(upper, "GITHUB_") || upper == "HTTP_PROXY" || upper == "HTTPS_PROXY" || upper == "ALL_PROXY" || upper == "NO_PROXY" || upper == "SSL_CERT_FILE" || upper == "SSL_CERT_DIR" || upper == "BASH_ENV" || upper == "ENV" {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "AWS_EC2_METADATA_DISABLED=true", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_MAX_ATTEMPTS=1", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off", "AWS_CLI_ERROR_FORMAT=json", "AWS_CLI_HISTORY_FILE="+filepath.Join(scratch, "history.db"), "PYTHONIOENCODING=utf-8", "PYTHONUTF8=1")
}

func wait(ctx context.Context, duration time.Duration) error {
	t := time.NewTimer(duration)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
