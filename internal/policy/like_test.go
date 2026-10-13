package policy

import (
	"strings"
	"testing"
)

var likeCases = []struct {
	pattern, value string
	want           bool
}{
	{"", "", true},
	{"", "a", false},
	{"*", "", true},
	{"*", "abc", true},
	{"?", "a", true},
	{"?", "", false},
	{"?", "ab", false},
	{"a*b", "ab", true},
	{"a*b", "axyb", true},
	{"a*b", "axby", false},
	{"a?b", "acb", true},
	{"a?b", "ab", false},
	{"a?b", "accb", false},
	{"a**b", "axxb", true},
	{"*a", "*xa", true},
	{"a*", "a*", true},
	{"a?b", "a\tb", true},
	{"a*b*c", "axxbyyc", true},
	{"a*bc", "abcbc", true},
	{"*ab", "aab", true},
	{"a*a*a", "aaa", true},
	{"a*a*a", "aa", false},
	{"?*?", "a", false},
	{"?*?", "ab", true},
	{"main", "xmain", false},
	{"main", "mainx", false},
	{"Main", "main", false},
	{"repo:org/*", "repo:org/r:ref:refs/heads/main", true},
	{"repo:*/r:*", "repo:a/b/r:x:y", true},
	{"a.b", "axb", false},
	{"a.b", "a.b", true},
	{"[ab]", "a", false},
	{"[ab]", "[ab]", true},
	{`a\*b`, "a*b", false},
	{`a\*b`, `a\xb`, true},
	{"a b", "ab", false},
	{"a", " a", false},
	{"a", "a ", false},
	{"Prod%3A*", "Prod%3AV1", true},
	{"Prod:*", "Prod%3AV1", false},
	{"é", "é", true},
	{"é", "e", false},
}

func TestLike(t *testing.T) {
	for _, tt := range likeCases {
		t.Run(tt.pattern+"/"+tt.value, func(t *testing.T) {
			if got := like(tt.pattern, tt.value); got != tt.want {
				t.Errorf("like(%q, %q) = %v, want %v", tt.pattern, tt.value, got, tt.want)
			}
		})
	}
}

func TestLikeLongInput(t *testing.T) {
	value := strings.Repeat("a", 10000)
	pattern := strings.Repeat("*a", 30)
	if like(pattern+"b", value) {
		t.Error("long nonmatch matched")
	}
	if !like(pattern, value) {
		t.Error("long match did not match")
	}
}

// referenceLike independently considers every pattern/string prefix via a
// dynamic-programming table, rather than using the production backtrack rule.
func referenceLike(pattern, value string) bool {
	dp := make([][]bool, len(pattern)+1)
	for i := range dp {
		dp[i] = make([]bool, len(value)+1)
	}
	dp[0][0] = true
	for i := 1; i <= len(pattern); i++ {
		if pattern[i-1] == '*' {
			dp[i][0] = dp[i-1][0]
		}
		for j := 1; j <= len(value); j++ {
			switch pattern[i-1] {
			case '*':
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			case '?':
				dp[i][j] = dp[i-1][j-1]
			default:
				dp[i][j] = dp[i-1][j-1] && pattern[i-1] == value[j-1]
			}
		}
	}
	return dp[len(pattern)][len(value)]
}

func FuzzLike(f *testing.F) {
	for _, tt := range likeCases {
		f.Add(tt.pattern, tt.value)
	}
	f.Fuzz(func(t *testing.T, pattern, value string) {
		// Keep the reference bounded and enforce the public ASCII wildcard limit.
		if len(pattern) > 32 || len(value) > 32 ||
			strings.IndexFunc(pattern+value, func(r rune) bool { return r > 127 }) >= 0 {
			t.Skip()
		}
		got := like(pattern, value)
		if want := referenceLike(pattern, value); got != want {
			t.Fatalf("like(%q, %q) = %v, reference = %v", pattern, value, got, want)
		}
		if !strings.ContainsAny(pattern, "*?") && got != (pattern == value) {
			t.Fatalf("literal pattern %q against %q disagrees with equality", pattern, value)
		}
		var collapsed strings.Builder
		for i := 0; i < len(pattern); i++ {
			if pattern[i] != '*' || i == 0 || pattern[i-1] != '*' {
				collapsed.WriteByte(pattern[i])
			}
		}
		if like(collapsed.String(), value) != got {
			t.Fatalf("collapsing stars changed like(%q, %q)", pattern, value)
		}
	})
}
