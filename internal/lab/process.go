package lab

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
)

type capture struct {
	stdout, stderr []byte
	exit           *int
	err            error
}

type runner func(context.Context, string, string, []string, []string) capture

func execute(ctx context.Context, dir, binary string, args, env []string) capture {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir, cmd.Env = dir, env
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := cmd.Run()
	r := capture{stdout: out.Bytes(), stderr: errs.Bytes()}
	if ctx.Err() != nil {
		r.err = ctx.Err()
	} else if err == nil {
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

func isolatedEnv(home, config, endpoint string) []string {
	var env []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		key = strings.ToUpper(key)
		if strings.HasPrefix(key, "AWS_") || strings.HasPrefix(key, "TF_") ||
			strings.HasPrefix(key, "TERRAFORM_") || key == "HOME" || key == "USERPROFILE" ||
			key == "HTTP_PROXY" || key == "HTTPS_PROXY" || key == "ALL_PROXY" || key == "NO_PROXY" ||
			key == "CHECKPOINT_DISABLE" || key == "CHECKPOINT_SIGNATURE" {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "HOME="+home, "USERPROFILE="+home, "TF_CLI_CONFIG_FILE="+config,
		"TF_IN_AUTOMATION=1", "TF_INPUT=0", "CHECKPOINT_DISABLE=1",
		"AWS_EC2_METADATA_DISABLED=true", "AWS_SDK_LOAD_CONFIG=0",
		"HTTP_PROXY="+endpoint, "HTTPS_PROXY="+endpoint, "ALL_PROXY="+endpoint,
		"NO_PROXY=127.0.0.1,localhost")
}

// Only loopback is opened. Counts include TCP connections, including rejected
// proxy CONNECT/TLS requests; a count above zero makes collection fail.
type guard struct {
	net.Listener
	count  atomic.Int64
	server *http.Server
}

func (g *guard) Accept() (net.Conn, error) {
	c, err := g.Listener.Accept()
	if err == nil {
		g.count.Add(1)
	}
	return c, err
}

func startGuard() (*guard, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	g := &guard{Listener: l}
	g.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "GhostID offline guard: request rejected", http.StatusServiceUnavailable)
	})}
	go func() { _ = g.server.Serve(g) }()
	return g, nil
}

func (g *guard) endpoint() string { return "http://" + g.Addr().String() }
func (g *guard) close()           { _ = g.server.Close() }
