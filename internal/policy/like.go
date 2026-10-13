package policy

import "strings"

// like matches the whole string, with * matching any bytes and ? one byte.
// Callers restrict wildcard matching to ASCII; literal Unicode is exact equality.
// It uses O(1) extra space and O(len(p)*len(s)) time in the worst case.
func like(p, s string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case star >= 0:
			// Let the most recent star absorb one more byte.
			mark++
			pi, si = star+1, mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?") }

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
