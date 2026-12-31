package parser

import (
	"fmt"
	"strings"
	"unicode"
)

func NormalizeDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", fmt.Errorf("empty domain")
	}
	if strings.HasPrefix(s, ".") {
		return "", fmt.Errorf("domain must not start with '.': %q", raw)
	}

	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("invalid whitespace or control character %U in domain %q", r, raw)
		}
		if r == '。' || r == '．' || r == '｡' {
			return "", fmt.Errorf("full-width dot %q is not allowed in domain %q", r, raw)
		}
		if r == '/' || r == '\\' || r == ':' || r == '*' || r == '?' {
			return "", fmt.Errorf("invalid character %q in domain %q", r, raw)
		}
	}

	labels := strings.Split(s, ".")
	out := make([]string, 0, len(labels))
	totalLen := 0
	for _, label := range labels {
		if label == "" {
			return "", fmt.Errorf("empty label in domain %q", raw)
		}
		lower := strings.ToLower(label)
		ascii, err := toASCIILabel(lower)
		if err != nil {
			return "", fmt.Errorf("punycode label %q in %q: %w", label, raw, err)
		}
		if len(ascii) == 0 || len(ascii) > 63 {
			return "", fmt.Errorf("invalid label length in domain %q", raw)
		}
		if ascii[0] == '-' || ascii[len(ascii)-1] == '-' {
			return "", fmt.Errorf("label %q cannot start or end with '-' in %q", label, raw)
		}
		for i := 0; i < len(ascii); i++ {
			c := ascii[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("invalid character %q in domain %q", c, raw)
			}
		}
		out = append(out, ascii)
		totalLen += len(ascii) + 1
	}
	if totalLen-1 > 253 {
		return "", fmt.Errorf("domain too long (%d bytes): %q", totalLen-1, raw)
	}
	return strings.Join(out, "."), nil
}

func NormalizeWildcard(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", fmt.Errorf("empty wildcard pattern")
	}
	s = strings.ToLower(s)
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("invalid whitespace or control character %U in wildcard %q", r, raw)
		}
		if r > unicode.MaxASCII {
			return "", fmt.Errorf("non-ASCII character %q in wildcard %q (use punycode)", r, raw)
		}
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '*' || r == '?') {
			return "", fmt.Errorf("invalid character %q in wildcard %q", r, raw)
		}
	}
	return s, nil
}
