package awscollect

import (
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

type fault struct {
	code                     string
	exit                     int
	auth, binding, transient bool
	service, request         *string
}

func (f fault) Error() string          { return f.code }
func fail(code string, exit int) fault { return fault{code: code, exit: exit} }
func Code(err error) string {
	var f fault
	if errors.As(err, &f) {
		return f.code
	}
	return "collection_failed"
}

var (
	accountPattern  = regexp.MustCompile(`^[0-9]{12}$`)
	namePattern     = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,64}$`)
	idPattern       = regexp.MustCompile(`^[A-Za-z0-9_]{16,128}$`)
	hashPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	requestPattern  = regexp.MustCompile(`^[0-9a-fA-F-]{32,64}$`)
	thumbPattern    = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Commercial regions in AWS CLI 2.37.12's bundled endpoints.json.
const regions = "af-south-1 ap-east-1 ap-east-2 ap-northeast-1 ap-northeast-2 ap-northeast-3 ap-south-1 ap-south-2 ap-southeast-1 ap-southeast-2 ap-southeast-3 ap-southeast-4 ap-southeast-5 ap-southeast-6 ap-southeast-7 ca-central-1 ca-west-1 eu-central-1 eu-central-2 eu-north-1 eu-south-1 eu-south-2 eu-west-1 eu-west-2 eu-west-3 il-central-1 me-central-1 me-south-1 mx-central-1 sa-east-1 us-east-1 us-east-2 us-west-1 us-west-2"

func printable(s string, low, high byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < low || s[i] > high {
			return false
		}
	}
	return true
}

func rolePath(s string) bool {
	return s == "/" || (len(s) >= 3 && len(s) <= 512 && strings.HasPrefix(s, "/") && strings.HasSuffix(s, "/") && printable(s, 33, 126))
}

func roleARN(arn, account string) (Identity, error) {
	p := strings.SplitN(arn, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[1] != "aws" || p[2] != "iam" || p[3] != "" || p[4] != account || !strings.HasPrefix(p[5], "role/") {
		return Identity{}, fail("role_arn", 3)
	}
	r := strings.TrimPrefix(p[5], "role/")
	pos := strings.LastIndex(r, "/")
	name, path := r, "/"
	if pos >= 0 {
		name, path = r[pos+1:], "/"+r[:pos+1]
	}
	if !namePattern.MatchString(name) || !rolePath(path) {
		return Identity{}, fail("role_arn", 3)
	}
	return Identity{ARN: arn, Name: name, Path: path}, nil
}

func validateOptions(o Options) (Options, error) {
	if o.AWS == "" {
		o.AWS = "aws"
	}
	if !accountPattern.MatchString(o.AccountID) || o.Profile == "" || len(o.Profile) > 256 || strings.HasPrefix(o.Profile, "-") || strings.ContainsFunc(o.Profile, unicode.IsControl) || !strings.Contains(" "+regions+" ", " "+o.Region+" ") || o.Region == "" {
		return o, fail("invalid_arguments", 3)
	}
	if (len(o.Roles) == 0) == (o.PathPrefix == "") || len(o.Roles) > defaultLimits().Roles {
		return o, fail("selection_required", 3)
	}
	if o.PathPrefix != "" && (len(o.PathPrefix) > 512 || !strings.HasPrefix(o.PathPrefix, "/") || !printable(o.PathPrefix, 33, 126)) {
		return o, fail("path_prefix", 3)
	}
	seen, names := map[string]bool{}, map[string]bool{}
	o.Roles = append([]string(nil), o.Roles...)
	for _, arn := range o.Roles {
		id, err := roleARN(arn, o.AccountID)
		if err != nil {
			return o, err
		}
		key := strings.ToLower(id.Name)
		if seen[arn] || names[key] {
			return o, fail("duplicate_target", 3)
		}
		seen[arn], names[key] = true, true
	}
	sort.Strings(o.Roles)
	out, err := outputPath(o.Out)
	o.Out = out
	return o, err
}

func ptr[T any](v T) *T { return &v }
func githubProvider(account string) string {
	return "arn:aws:iam::" + account + ":oidc-provider/token.actions.githubusercontent.com"
}
