package labprobe

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type capture struct {
	out, errs []byte
	exit      *int
	err       error
}
type runner func(context.Context, string, []string, []string) capture

type bounded struct {
	mu       sync.Mutex
	b        []byte
	overflow bool
}

func (b *bounded) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.b)+len(p) > maxBytes {
		b.overflow = true
		return 0, errors.New("limit")
	}
	b.b = append(b.b, p...)
	return len(p), nil
}

func execute(ctx context.Context, binary string, args, env []string) capture {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second
	for _, entry := range env {
		if strings.HasPrefix(entry, "HOME=") {
			cmd.Dir = strings.TrimPrefix(entry, "HOME=")
			break
		}
	}
	var out, errs bounded
	cmd.Stdout = &out
	cmd.Stderr = &errs
	err := cmd.Run()
	r := capture{out: out.b, errs: errs.b}
	switch {
	case out.overflow || errs.overflow:
		r.err = fail("process_output_limit", 3)
	case ctx.Err() != nil:
		r.err = fail("process_timeout", 2)
	case err == nil:
		n := 0
		r.exit = &n
	default:
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() >= 0 {
			n := ee.ExitCode()
			r.exit = &n
		} else {
			r.err = fail("process_start_or_signal", 3)
		}
	}
	return r
}

func executable(path string) (string, string, error) {
	p, err := exec.LookPath(path)
	if err != nil {
		return "", "", fail("tool_unavailable", 2)
	}
	p, err = filepath.Abs(p)
	if err != nil {
		return "", "", fail("tool_path", 3)
	}
	f, err := os.Open(p)
	if err != nil {
		return "", "", fail("tool_unavailable", 2)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 256<<20))
	if err != nil || n >= 256<<20 {
		return "", "", fail("tool_digest", 3)
	}
	return p, hex.EncodeToString(h.Sum(nil)), nil
}

func buildRevision(binary, pkg, revision string) error {
	b, err := buildinfo.ReadFile(binary)
	if err != nil || b.Path != "github.com/changkevin51/ghostid/cmd/"+pkg {
		return fail("binary_provenance", 3)
	}
	vcs, rev, dirty := "", "", ""
	for _, s := range b.Settings {
		switch s.Key {
		case "vcs":
			vcs = s.Value
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value
		}
	}
	if vcs != "git" || rev != revision || dirty != "false" {
		return fail("binary_provenance", 3)
	}
	return nil
}

func isolatedEnv(home string) []string {
	env := []string{}
	for _, entry := range os.Environ() {
		k, _, _ := strings.Cut(entry, "=")
		k = strings.ToUpper(k)
		if strings.HasPrefix(k, "AWS_") || strings.HasPrefix(k, "ACTIONS_") || strings.HasPrefix(k, "GITHUB_") ||
			strings.HasPrefix(k, "TF_") || strings.HasPrefix(k, "PYTHON") || k == "HOME" || k == "USERPROFILE" ||
			k == "HTTP_PROXY" || k == "HTTPS_PROXY" || k == "ALL_PROXY" || k == "NO_PROXY" || k == "SSL_CERT_FILE" || k == "SSL_CERT_DIR" || k == "BASH_ENV" || k == "ENV" {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "HOME="+home, "USERPROFILE="+home, "AWS_CONFIG_FILE="+filepath.Join(home, "empty-config"),
		"AWS_SHARED_CREDENTIALS_FILE="+filepath.Join(home, "empty-credentials"), "AWS_EC2_METADATA_DISABLED=true",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_MAX_ATTEMPTS=1", "AWS_CLI_AUTO_PROMPT=off", "AWS_PAGER=",
		"AWS_CLI_ERROR_FORMAT=json", "AWS_CLI_HISTORY=disabled", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off")
}

func privateDir() (string, error) {
	d, err := os.MkdirTemp("", "ghostid-probe-private-")
	if err != nil {
		return "", fail("private_workspace", 3)
	}
	for _, name := range []string{"empty-config", "empty-credentials"} {
		if put(d, name, nil) != nil {
			os.RemoveAll(d)
			return "", fail("private_workspace", 3)
		}
	}
	return d, nil
}

func commonAWS(region string) []string {
	return []string{"--region", region, "--output", "json", "--cli-error-format", "json", "--no-cli-pager", "--no-cli-auto-prompt", "--cli-connect-timeout", "10", "--cli-read-timeout", "20"}
}

func stsEndpoint(e Experiment) string { return "https://sts." + e.Region + ".amazonaws.com" }

func verifyAWS(ctx context.Context, run runner, binary string, env []string) error {
	c := run(ctx, binary, []string{"--version"}, env)
	if c.err != nil {
		return c.err
	}
	if c.exit == nil || *c.exit != 0 || !strings.HasPrefix(strings.TrimSpace(string(c.out)), "aws-cli/"+AWSVersion+" ") || len(c.errs) != 0 {
		return fail("aws_version", 3)
	}
	return nil
}
