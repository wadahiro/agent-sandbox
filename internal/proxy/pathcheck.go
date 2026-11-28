package proxy

import "strings"

// normalizePath returns the path (still escaped) used for the allow decision.
// Representations that can be interpreted ambiguously (.., ., //, %2f, %2e, %5c, NUL, backslash) are rejected.
func normalizePath(escaped string) (string, bool) {
	if !strings.HasPrefix(escaped, "/") {
		return "", false
	}
	l := strings.ToLower(escaped)
	for _, bad := range []string{"%2f", "%2e", "%5c", "%00", "//", "\\"} {
		if strings.Contains(l, bad) {
			return "", false
		}
	}
	for _, seg := range strings.Split(escaped, "/") {
		if seg == ".." || seg == "." {
			return "", false
		}
	}
	return escaped, true
}

// pathAllowed decides by exact match, or by prefix match when the pattern ends with "*".
func pathAllowed(patterns []string, p string) bool {
	for _, a := range patterns {
		if a == p || (strings.HasSuffix(a, "*") && strings.HasPrefix(p, strings.TrimSuffix(a, "*"))) {
			return true
		}
	}
	return false
}
