package awscollect

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func fakeBinary(t *testing.T) string {
	t.Helper()
	name := "aws fixture"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(t.TempDir(), name)
	if b, err := exec.Command("go", "build", "-o", p, "testdata/cli.go").CombinedOutput(); err != nil {
		t.Fatalf("fake build: %v %s", err, b)
	}
	return p
}

func TestExternalProcess(t *testing.T) {
	binary := fakeBinary(t)
	l := defaultLimits()
	l.ChildSeconds = 1
	l.StdoutBytes = 1024
	for _, tc := range []struct{ mode, code string }{{"overflow", "process_output_limit"}, {"sleep", "child_timeout"}, {"error", ""}} {
		c := execute(context.Background(), binary, nil, append(os.Environ(), "GHOSTID_AWS_PROCESS_FAULT="+tc.mode), l)
		if !c.started || (tc.code != "" && Code(c.err) != tc.code) || (tc.code == "" && (c.err != nil || c.exit == nil || *c.exit != 254)) {
			t.Fatalf("%s: %+v", tc.mode, c)
		}
		if len(c.out) > 1024 {
			t.Fatal("unbounded output")
		}
	}
	c := execute(context.Background(), filepath.Join(t.TempDir(), "missing"), nil, os.Environ(), l)
	if c.started || Code(c.err) != "process_start_or_signal" || c.exit != nil {
		t.Fatal("start failure called a native exit")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c = execute(ctx, binary, nil, os.Environ(), l)
	if Code(c.err) != "collection_stopped" {
		t.Fatal("cancellation")
	}
}

func TestProfileEnvironment(t *testing.T) {
	config := filepath.Join(t.TempDir(), "config with spaces")
	source := []string{"PATH=preserved", "HOME=profile-home", "USERPROFILE=profile-user", "AWS_CONFIG_FILE=" + config, "AWS_SHARED_CREDENTIALS_FILE=" + config, "AWS_ACCESS_KEY_ID=SECRET_SENTINEL", "aws_session_token=SECRET_SENTINEL", "AWS_PROFILE=SECRET_SENTINEL", "AWS_DEFAULT_PROFILE=SECRET_SENTINEL", "AWS_ENDPOINT_URL=SECRET_SENTINEL", "AWS_ENDPOINT_URL_STS=SECRET_SENTINEL", "AWS_CONTAINER_CREDENTIALS_FULL_URI=SECRET_SENTINEL", "AWS_WEB_IDENTITY_TOKEN_FILE=SECRET_SENTINEL", "AWS_DATA_PATH=SECRET_SENTINEL", "HTTPS_PROXY=SECRET_SENTINEL", "SSL_CERT_FILE=SECRET_SENTINEL", "PYTHONPATH=SECRET_SENTINEL", "PYTHONIOENCODING=SECRET_SENTINEL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=SECRET_SENTINEL"}
	env := profileEnv(source, t.TempDir())
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "SECRET_SENTINEL") {
		t.Fatal("ambient credentials/transport survived")
	}
	for _, required := range []string{"HOME=profile-home", "USERPROFILE=profile-user", "AWS_CONFIG_FILE=" + config, "AWS_SHARED_CREDENTIALS_FILE=" + config, "PYTHONIOENCODING=utf-8", "PYTHONUTF8=1", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_MAX_ATTEMPTS=1", "AWS_EC2_METADATA_DISABLED=true"} {
		if !strings.Contains(joined, required) {
			t.Fatalf("missing %s", required)
		}
	}
}

func TestSafeErrors(t *testing.T) {
	for _, tc := range []struct {
		code        string
		exit        int
		retry, auth bool
	}{{"AccessDenied", 2, false, false}, {"NoSuchEntity", 2, false, false}, {"ThrottlingException", 2, true, false}, {"ExpiredToken", 3, false, true}, {"UnauthorizedSSOTokenError", 3, false, true}, {"InvalidInput", 3, false, false}} {
		f := errorFault(serviceError(tc.code))
		if f.exit != tc.exit || f.transient != tc.retry || f.auth != tc.auth || f.service == nil || *f.service != tc.code {
			t.Fatalf("%s: %+v", tc.code, f)
		}
	}
	for _, raw := range []string{`{"Code":"AccessDenied"}`, `{"Code":"SECRET_SENTINEL","Message":"SECRET_SENTINEL"}`, `{"Code":"AccessDenied","Code":"AccessDenied","Message":"x"}`, `SECRET_SENTINEL`, ``} {
		f := errorFault(capture{errs: []byte(raw), exit: ptr(254)})
		if f.exit != 3 || f.service != nil || strings.Contains(f.Error(), "SENTINEL") {
			t.Fatal("raw/unknown error leaked")
		}
	}
}

func TestOptionsAndFreshOutput(t *testing.T) {
	o, _, _ := setup(t)
	for _, change := range []func(*Options){func(o *Options) { o.Profile = "" }, func(o *Options) { o.Profile = "bad\nprofile" }, func(o *Options) { o.Region = "cn-north-1" }, func(o *Options) { o.Region = "us-east-1.invalid" }, func(o *Options) { o.Roles = nil }, func(o *Options) { o.PathPrefix = "/team/" }, func(o *Options) { o.Roles = append(o.Roles, o.Roles[0]) }, func(o *Options) { o.Roles = []string{"arn:aws:iam::999999999999:role/team/deployer"} }, func(o *Options) { o.Roles = []string{"arn:aws-us-gov:iam::123456789012:role/deployer"} }, func(o *Options) { o.Roles = append(o.Roles, "arn:aws:iam::123456789012:role/other/DEPLOYER") }, func(o *Options) { o.Out = filepath.Dir(o.Out) }, func(o *Options) { o.Out = filepath.Join(filepath.Dir(o.Out), "CON") }, func(o *Options) { o.Out = `\\server\share\out` }, func(o *Options) { o.Out = filepath.Join(filepath.Dir(o.Out), "trailing.") }} {
		bad := o
		change(&bad)
		if _, err := validateOptions(bad); err == nil {
			t.Fatalf("bad options: %+v", bad)
		}
	}
	if got := len(strings.Fields(regions)); got != 34 {
		t.Fatal("pinned region table")
	}
	if _, err := validateOptions(o); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Dir(o.Out)
	link := filepath.Join(parent, "linked")
	if err := os.Symlink(parent, link); err == nil {
		if _, err := outputPath(filepath.Join(link, "out")); err == nil {
			t.Fatal("symlink ancestor")
		}
	}
	w, err := prepare(o.Out)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if _, err := prepare(o.Out); Code(err) != "output_reserved" {
		t.Fatal("competing collector")
	}
}

func TestPublicationFaults(t *testing.T) {
	for _, mode := range []string{"write", "existing", "hash", "count", "status", "extra_file"} {
		t.Run(mode, func(t *testing.T) {
			o, _, d := setup(t)
			d.publish = func(w workspace, m Manifest, files map[string][]byte) error {
				switch mode {
				case "write":
					os.RemoveAll(w.stage)
					os.WriteFile(w.stage, []byte("blocked"), 0600)
				case "existing":
					os.Mkdir(w.out, 0700)
					os.WriteFile(filepath.Join(w.out, "sentinel"), []byte("original"), 0600)
				case "hash":
					m.Roles[0].Policy.SHA256 = strings.Repeat("0", 64)
				case "count":
					m.Counts.RolesCollected = 2
				case "status":
					m.Roles[0].Status = "unknown"
				case "extra_file":
					files["unrelated"] = []byte("x")
				}
				return w.publish(m, files)
			}
			code, err := runWith(context.Background(), o, d)
			if code != 3 || err == nil {
				t.Fatal("publication failure became success")
			}
			if _, err := os.Stat(filepath.Join(o.Out, "collection.json")); !os.IsNotExist(err) {
				t.Fatal("failed publication promoted manifest")
			}
			if mode == "existing" {
				b, _ := os.ReadFile(filepath.Join(o.Out, "sentinel"))
				if string(b) != "original" {
					t.Fatal("existing output changed")
				}
			}
		})
	}
}

func TestExternalCollection(t *testing.T) {
	binary := fakeBinary(t)
	o, s, _ := setup(t)
	o.AWS = binary
	var replies []map[string]any
	for _, args := range [][]string{{"--version"}, {"sts", "get-caller-identity"}, {"iam", "get-role", "--role-name", "deployer"}, {"iam", "get-open-id-connect-provider"}, {"sts", "get-caller-identity"}} {
		c := s.run(context.Background(), "", args, nil, defaultLimits())
		op := args[0]
		if len(args) > 1 {
			op += ":" + args[1]
		}
		replies = append(replies, map[string]any{"operation": op, "stdout": string(c.out), "stderr": string(c.errs), "exit": *c.exit, "required": map[string]string{"PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1", "AWS_EC2_METADATA_DISABLED": "true", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"}, "absent": []string{"AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI"}})
	}
	path := filepath.Join(t.TempDir(), "responses.json")
	b, _ := json.Marshal(replies)
	os.WriteFile(path, b, 0600)
	t.Setenv("GHOSTID_AWS_FIXTURE", path)
	t.Setenv("AWS_ACCESS_KEY_ID", "SECRET_SENTINEL")
	t.Setenv("AWS_SESSION_TOKEN", "SECRET_SENTINEL")
	code, err := Run(context.Background(), o)
	if code != 0 || err != nil {
		t.Fatal(code, err)
	}
	m := readManifest(t, o.Out)
	if m.Counts.CLIAttempts != 5 || m.Counts.CLIStarts != 5 || m.Roles[0].Policy.File != testRoleFile {
		t.Fatal("external collection")
	}
	data, _ := os.ReadFile(path + ".state")
	if string(data) != "5" {
		t.Fatal("expected external requests")
	}
	var log [][]string
	decoder := json.NewDecoder(strings.NewReader(string(mustRead(t, path+".log"))))
	for decoder.More() {
		var a []string
		if decoder.Decode(&a) != nil {
			t.Fatal("log")
		}
		log = append(log, a)
	}
	if len(log) != 5 || arg(log[1], "--endpoint-url") != "https://sts.us-east-1.amazonaws.com" || arg(log[2], "--endpoint-url") != "https://iam.amazonaws.com" {
		t.Fatal("endpoints")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestObjectOrderAndManifest(t *testing.T) {
	o, _, d := setup(t)
	var captured Manifest
	var files map[string][]byte
	d.publish = func(_ workspace, m Manifest, f map[string][]byte) error { captured = m; files = f; return nil }
	if code, err := runWith(context.Background(), o, d); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	if err := validateManifest(captured, files); err != nil {
		t.Fatal(err)
	}
	original := supportedPolicy()
	b, _ := json.Marshal(original)
	var reordered map[string]any
	json.Unmarshal(b, &reordered)
	a, _, _, _ := policyBytes(original, 1<<20)
	z, _, _, _ := policyBytes(reordered, 1<<20)
	if !reflect.DeepEqual(a, z) {
		t.Fatal("object key order")
	}
}

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }
func TestShortWrite(t *testing.T) {
	if err := writeBytes(shortWriter{}, []byte("manifest")); err != io.ErrShortWrite {
		t.Fatal("short write accepted")
	}
}

func TestCancellationBeforePublication(t *testing.T) {
	o, _, d := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.publish = func(w workspace, m Manifest, files map[string][]byte) error { cancel(); return w.publish(m, files) }
	code, err := runWith(ctx, o, d)
	if code != 3 || Code(err) != "collection_interrupted" {
		t.Fatal("cancelled collection completed")
	}
	if _, err := os.Stat(o.Out); !os.IsNotExist(err) {
		t.Fatal("cancelled publication promoted bundle")
	}
}
