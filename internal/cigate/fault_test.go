package cigate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectionFaults(t *testing.T) {
	base := cleanBase(t, "prod-main", "six-contexts")
	for _, name := range []string{"generation exit", "generation empty", "generation partial", "generation stderr", "start",
		"timeout", "unexpected exit", "disagreement", "truncated JSON", "missing count", "contradictory JSON", "text failure", "report write"} {
		t.Run(name, func(t *testing.T) {
			o := base.proposed(t, func(h string) {})
			calls := 0
			var candidateInputs [][]byte
			child := func(ctx context.Context, dir, bin string, args []string) capture {
				calls++
				r := execute(ctx, dir, bin, args)
				if args[0] == "generate" {
					switch name {
					case "generation exit":
						code := 3
						return capture{stderr: []byte("raw ::error:: <failure>"), exit: &code}
					case "generation empty":
						r.stdout = []byte("[]")
					case "generation partial":
						r.stdout = []byte("[")
					case "generation stderr":
						r.stderr = []byte("unexpected stderr")
					case "start":
						return capture{err: fmt.Errorf("cannot start")}
					case "timeout":
						return capture{err: context.DeadlineExceeded}
					case "report write":
						// Force a real report publication error after valid collection.
						if err := os.Mkdir(filepath.Join(o.Out, "diff.json"), 0700); err != nil {
							t.Fatal(err)
						}
					}
					return r
				}
				var candidatePath string
				for i, arg := range args {
					if arg == "--identities" {
						candidatePath = args[i+1]
					}
				}
				data, err := os.ReadFile(candidatePath)
				if err != nil {
					t.Fatal(err)
				}
				candidateInputs = append(candidateInputs, data)
				format := args[len(args)-1]
				if format == "json" {
					switch name {
					case "unexpected exit":
						code := 7
						r.exit = &code
					case "truncated JSON":
						r.stdout = []byte("{")
					case "missing count", "contradictory JSON":
						var m map[string]any
						if err := json.Unmarshal(r.stdout, &m); err != nil {
							t.Fatal(err)
						}
						c := m["counts"].(map[string]any)
						if name == "missing count" {
							delete(c, "new_violations")
						} else {
							c["new_violations"] = 1
						}
						r.stdout, _ = json.Marshal(m)
					}
				} else {
					switch name {
					case "disagreement":
						code := 1
						r.exit = &code
					case "text failure":
						r.stdout = []byte("partial")
					}
				}
				return r
			}
			m, err := run(context.Background(), o, child)
			if err != nil || m.GateExit != 3 || m.Status != "orchestration_error" || len(m.Errors) == 0 {
				t.Fatalf("fault %s became clean: %+v %v", name, m, err)
			}
			if len(candidateInputs) == 2 && !bytes.Equal(candidateInputs[0], candidateInputs[1]) {
				t.Fatal("formats used different candidate bytes")
			}
			if strings.HasPrefix(name, "generation") || name == "start" || name == "timeout" {
				if calls != 1 || m.Comparison != nil {
					t.Fatal("failed generation continued to diff")
				}
			} else if calls != 3 {
				t.Fatal("one format failure prevented the other invocation")
			}
			if name == "text failure" || name == "disagreement" {
				if _, e := os.Stat(filepath.Join(o.Out, "diff.json")); e != nil || m.Comparison == nil {
					t.Fatal("genuine partial JSON success was lost")
				}
			}
		})
	}
	t.Run("stale outputs", func(t *testing.T) {
		o := base.proposed(t, func(h string) {})
		testWrite(t, o.Out, "candidates.json", []byte("stale"))
		if _, err := Run(context.Background(), o); err == nil {
			t.Fatal("stale candidates reused")
		}
	})
	t.Run("real timeout and start", func(t *testing.T) {
		r := execute(context.Background(), "", filepath.Join(t.TempDir(), "missing"), nil)
		if r.err == nil || r.exit != nil {
			t.Fatal("start failure has native exit")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
		defer cancel()
		time.Sleep(time.Millisecond)
		r = execute(ctx, "", base.binary, []string{"--help"})
		if r.err == nil || r.exit != nil {
			t.Fatal("timeout became successful execution")
		}
	})
	t.Run("metadata write failure", func(t *testing.T) {
		o := base.proposed(t, func(h string) {})
		child := func(ctx context.Context, dir, bin string, args []string) capture {
			r := execute(ctx, dir, bin, args)
			if args[len(args)-1] == "text" {
				if err := os.Mkdir(filepath.Join(o.Out, "ci.json"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			return r
		}
		m, err := run(context.Background(), o, child)
		if err == nil || m.GateExit != 3 {
			t.Fatal("metadata output failure became pass")
		}
	})
	t.Run("summary write failure", func(t *testing.T) {
		o := base.proposed(t, func(h string) {})
		child := func(ctx context.Context, dir, bin string, args []string) capture {
			r := execute(ctx, dir, bin, args)
			if args[len(args)-1] == "text" {
				if err := os.Mkdir(filepath.Join(o.Out, "summary.md"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			return r
		}
		m, err := run(context.Background(), o, child)
		data, readError := os.ReadFile(filepath.Join(o.Out, "ci.json"))
		var recorded Metadata
		jsonError := json.Unmarshal(data, &recorded)
		if err == nil || m.GateExit != 3 || readError != nil || jsonError != nil || recorded.GateExit != 3 ||
			recorded.Status != "orchestration_error" {
			t.Fatal("summary failure left clean metadata")
		}
	})
}

func TestProvenanceAndRevisions(t *testing.T) {
	base := cleanBase(t, "prod-main", "six-contexts")
	for _, kind := range []string{"HEAD", "missing commit", "moving ref", "wrong stamp", "no stamp", "dirty stamp", "initialization"} {
		t.Run(kind, func(t *testing.T) {
			o := base.proposed(t, func(h string) {})
			switch kind {
			case "HEAD":
				o.HeadSHA = base.sha
			case "missing commit":
				o.HeadSHA = strings.Repeat("1", 40)
			case "moving ref":
				o.HeadSHA = "main"
			case "wrong stamp":
				o.BaseRoot, o.BaseSHA = o.HeadRoot, o.HeadSHA
			case "no stamp", "dirty stamp":
				binary := filepath.Join(t.TempDir(), filepath.Base(base.binary))
				flag := "-buildvcs=false"
				if kind == "dirty stamp" {
					flag = "-buildvcs=true"
					testWrite(t, base.root, "untracked.txt", []byte("dirty base"))
					defer os.Remove(filepath.Join(base.root, "untracked.txt"))
				}
				testCommand(t, base.root, "go", "build", flag, "-o", binary, "./cmd/ghostid")
				o.Binary = binary
			case "initialization":
				testCommand(t, o.HeadRoot, "git", "rm", "--", configPath)
				o.HeadSHA = testCommit(t, o.HeadRoot)
				o.BaseRoot, o.BaseSHA = o.HeadRoot, o.HeadSHA
			}
			m := collect(t, o)
			if m.GateExit != 3 || m.Exits.Generate != nil || m.Comparison != nil {
				t.Fatalf("invalid provenance/revision ran analysis: %+v", m)
			}
			if kind == "initialization" && m.Status != "initialization_unavailable" {
				t.Fatal("missing base initialized from head")
			}
		})
	}
}
