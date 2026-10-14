package awscollect

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestInstalledCLIProtocol(t *testing.T) {
	tool := os.Getenv("GHOSTID_AWSCOLLECT_AWSCLI")
	if tool == "" {
		t.Skip("opt-in installed CLI, synthetic loopback only")
	}
	binary, _, err := executable(tool)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	config := filepath.Join(root, "config")
	credentials := filepath.Join(root, "credentials")
	os.WriteFile(config, []byte("[profile synthetic]\nregion=us-east-1\n"), 0600)
	os.WriteFile(credentials, []byte("[synthetic]\naws_access_key_id=NONFUNCTIONAL\naws_secret_access_key=NONFUNCTIONAL\n"), 0600)
	env := profileEnv(append(os.Environ(), "AWS_CONFIG_FILE="+config, "AWS_SHARED_CREDENTIALS_FILE="+credentials), root)
	l := defaultLimits()
	c := execute(context.Background(), binary, []string{"--version"}, env, l)
	if c.err != nil || c.exit == nil || *c.exit != 0 || !strings.HasPrefix(string(c.out), "aws-cli/2.37.12 ") {
		t.Fatal("configured CLI version unavailable")
	}
	raw := `{"Statement":[{"Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Condition":{"Unknown":{"literal":"%3A%25+é"}}}]}`
	var mu sync.Mutex
	requests := []string{}
	representation := "encoded"
	member := func(name string) string {
		return `<member><Path>/team/</Path><RoleName>` + name + `</RoleName><RoleId>AROASYNTHETIC123456789` + name + `</RoleId><Arn>arn:aws:iam::123456789012:role/team/` + name + `</Arn><CreateDate>2026-10-14T00:00:00Z</CreateDate></member>`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Error("synthetic request was unsigned")
		}
		r.ParseForm()
		action, marker := r.Form.Get("Action"), r.Form.Get("Marker")
		mu.Lock()
		requests = append(requests, action+":"+marker)
		kind := representation
		mu.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		switch action {
		case "ListRoles":
			rows, more, next := "", "true", "<Marker>first</Marker>"
			if marker == "first" {
				rows = member("a") + member("b")
				next = "<Marker>last</Marker>"
			}
			if marker == "last" {
				rows = member("c")
				more = "false"
				next = ""
			}
			fmt.Fprint(w, `<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><Roles>`+rows+`</Roles><IsTruncated>`+more+`</IsTruncated>`+next+`</ListRolesResult></ListRolesResponse>`)
		case "GetRole":
			value := raw
			if kind == "encoded_json_string" {
				b, _ := json.Marshal(raw)
				value = string(b)
			}
			value = url.PathEscape(value)
			var escaped strings.Builder
			xml.EscapeText(&escaped, []byte(value))
			fmt.Fprint(w, `<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult><Role><Path>/team/</Path><RoleName>deployer</RoleName><RoleId>AROASYNTHETIC123456789</RoleId><Arn>`+testARN+`</Arn><CreateDate>2026-10-14T00:00:00Z</CreateDate><AssumeRolePolicyDocument>`+escaped.String()+`</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>`)
		case "GetCallerIdentity":
			w.WriteHeader(403)
			io.WriteString(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>SECRET_SENTINEL</Message></Error><RequestId>11111111-2222-3333-4444-555555555555</RequestId></ErrorResponse>`)
		default:
			t.Error("unplanned operation")
		}
	}))
	defer server.Close()
	call := func(args ...string) capture {
		args = append(args, "--profile", "synthetic", "--region", "us-east-1", "--endpoint-url", server.URL, "--output", "json", "--cli-error-format", "json", "--no-cli-pager", "--no-cli-auto-prompt")
		return execute(context.Background(), binary, args, env, l)
	}
	first := call("iam", "list-roles", "--path-prefix", "/team/", "--max-items", "2", "--page-size", "2")
	m, err := object(first.out)
	if first.err != nil || first.exit == nil || *first.exit != 0 || err != nil {
		t.Fatal("synthetic pagination failed")
	}
	rows := m["Roles"].([]any)
	if len(rows) != 2 || text(rows[0].(map[string]any), "RoleName") != "a" || text(rows[1].(map[string]any), "RoleName") != "b" || text(m, "NextToken") == "" {
		t.Fatal("empty service page stopped pagination")
	}
	second := call("iam", "list-roles", "--path-prefix", "/team/", "--max-items", "2", "--page-size", "2", "--starting-token", text(m, "NextToken"))
	m, err = object(second.out)
	if err != nil || len(m["Roles"].([]any)) != 1 || text(m, "NextToken") != "" {
		t.Fatal("CLI token resume")
	}
	for _, kind := range []string{"encoded", "encoded_json_string"} {
		mu.Lock()
		representation = kind
		mu.Unlock()
		c = call("iam", "get-role", "--role-name", "deployer")
		m, err = object(c.out)
		if err != nil {
			t.Fatal("UTF-8 CLI output")
		}
		b, form, _, err := policyBytes(m["Role"].(map[string]any)["AssumeRolePolicyDocument"], l.PolicyBytes)
		want := "decoded_object"
		if kind == "encoded_json_string" {
			want = "plain_json_string"
		}
		if err != nil || form != want || !strings.Contains(string(b), "%3A%25+é") {
			t.Fatal("installed CLI literal preservation")
		}
	}
	c = call("sts", "get-caller-identity")
	f := errorFault(c)
	if f.service == nil || *f.service != "AccessDenied" || strings.Contains(f.Error(), "SECRET_SENTINEL") {
		t.Fatal("structured installed error")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 6 || requests[0] != "ListRoles:" || requests[1] != "ListRoles:first" || requests[2] != "ListRoles:last" {
		t.Fatalf("synthetic request sequence %v", requests)
	}
}
