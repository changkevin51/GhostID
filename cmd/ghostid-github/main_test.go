package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/changkevin51/ghostid/internal/githubcollect"
)

func TestArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"eval"}, {"collect"}, {"collect", "--request", "r"}, {"collect", "--out", "o"}, {"collect", "--request=", "--out=o"}, {"collect", "--request=r", "--out=o", "--token-env="}, {"collect", "--request=r", "--out=o", "--token=SECRET"}, {"collect", "--request=r", "--request=r", "--out=o"}, {"collect", "--request=r", "--out=o", "extra"}, {"collect", "--request=r", "--out=o", "--token-env"}} {
		var stderr bytes.Buffer
		called := false
		code := run(context.Background(), args, &stderr, func(context.Context, githubcollect.Options) (int, error) { called = true; return 0, nil })
		if code != 3 || called || bytes.Contains(stderr.Bytes(), []byte("SECRET")) {
			t.Fatal(args, code, called, stderr.String())
		}
	}
	for _, args := range [][]string{{"--help"}, {"-h"}, {"collect", "--help"}, {"collect", "-h"}} {
		var stderr bytes.Buffer
		code := run(context.Background(), args, &stderr, func(context.Context, githubcollect.Options) (int, error) { t.Fatal("help collected"); return 3, nil })
		if code != 0 || stderr.String() != usage {
			t.Fatal(code, stderr.String())
		}
	}
}

func TestVerdicts(t *testing.T) {
	for _, want := range []int{0, 2, 3} {
		var stderr bytes.Buffer
		code := run(context.Background(), []string{"collect", "--request=r", "--out=o", "--token-env=SELECTED"}, &stderr, func(_ context.Context, o githubcollect.Options) (int, error) {
			if o.Request != "r" || o.Out != "o" || o.TokenEnv != "SELECTED" {
				t.Fatal(o)
			}
			if want == 0 {
				return 0, nil
			}
			return want, errors.New("secret sentinel")
		})
		if code != want || want == 0 && stderr.Len() != 0 || want != 0 && stderr.String() != "ghostid-github: collection_failed\n" {
			t.Fatal(code, stderr.String())
		}
	}
}

func TestNativeCommand(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "ghostid-github")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, ".")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	for _, tc := range []struct {
		args       []string
		exit       int
		diagnostic string
	}{{[]string{"collect", "--help"}, 0, usage}, {[]string{"collect", "--request=missing", "--out=new"}, 3, "ghostid-github: request_read\n"}, {[]string{"collect", "--request=missing", "--out=new", "--token=PRIVATE"}, 3, "ghostid-github: invalid_arguments\n"}} {
		cmd := exec.Command(binary, tc.args...)
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if ex, ok := err.(*exec.ExitError); ok {
				code = ex.ExitCode()
			} else {
				t.Fatal(err)
			}
		}
		if code != tc.exit || out.Len() != 0 || stderr.String() != tc.diagnostic {
			t.Fatal(code, out.String(), stderr.String())
		}
	}
	request := filepath.Join(t.TempDir(), "invalid.json")
	os.WriteFile(request, []byte(`{"version":1,"version":1}`), 0600)
	cmd := exec.Command(binary, "collect", "--request", request, "--out", filepath.Join(t.TempDir(), "output"))
	b, err := cmd.CombinedOutput()
	if err == nil || strings.TrimSpace(string(b)) != "ghostid-github: invalid_request" {
		t.Fatal(err, string(b))
	}
}
