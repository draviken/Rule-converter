package parser

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"unicode"

	"github.com/draviken/Rule-converter/internal/model"
)

// knownUnsupported 区分“已知但未纳入白名单的代理关键字（Skip+Warn）”与“拼写错误（Error）”。
var knownUnsupported = map[string]struct{}{
	"USER-AGENT":   {},
	"URL-REGEX":    {},
	"DOMAIN-REGEX": {},
	"PROCESS-NAME": {},
	"PROCESS-PATH": {},
	"PACKAGE-NAME": {},
	"IP-ASN":       {},
	"GEOIP":        {},
	"GEOSITE":      {},
	"SRC-IP":       {},
	"SRC-IP-CIDR":  {},
	"DEST-PORT":    {},
	"DST-PORT":     {},
	"SRC-PORT":     {},
	"PROTOCOL":     {},
	"NETWORK":      {},
	"SUBNET":       {},
	"WIFI-SSID":    {},
	"WIFI-BSSID":   {},
	"AND":          {},
	"OR":           {},
	"NOT":          {},
	"FINAL":        {},
	"MATCH":        {},
	"RULE-SET":     {},
	"DOMAIN-SET":   {},
	"IN-PORT":      {},
	"INBOUND":      {},
}

type ruleHandler func(rs *model.ParsedRuleSet, file string, line int, ruleType string, parts []string) []model.Diagnostic

var ruleHandlers = map[string]ruleHandler{
	"DOMAIN":          handleDomainExact,
	"DOMAIN-SUFFIX":   handleDomainSuffix,
	"DOMAIN-KEYWORD":  handleDomainKeyword,
	"DOMAIN-WILDCARD": handleDomainWildcard,
	"IP-CIDR":         handleIPCIDR,
	"IP-CIDR6":        handleIPCIDR,
}

func ParseFile(entry SourceEntry) (*model.ParsedRuleSet, []model.Diagnostic, error) {
	f, err := os.Open(entry.AbsPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	return Parse(f, entry)
}

func Parse(r io.Reader, entry SourceEntry) (*model.ParsedRuleSet, []model.Diagnostic, error) {
	rs := &model.ParsedRuleSet{
		Name:       entry.Name,
		RelOutDir:  entry.RelOutDir,
		SourceFile: entry.RelPath,
	}
	var diags []model.Diagnostic

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[:idx])
			if trimmed == "" {
				continue
			}
		}

		parts := strings.Split(trimmed, ",")
		ruleType := strings.ToUpper(strings.TrimSpace(parts[0]))
		if ruleType == "" {
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelError,
				File:    entry.RelPath,
				Line:    lineNo,
				Code:    "INVALID_SYNTAX",
				Message: fmt.Sprintf("missing rule type in %q", trimmed),
			})
			continue
		}

		if _, unsupported := knownUnsupported[ruleType]; unsupported {
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelWarning,
				File:    entry.RelPath,
				Line:    lineNo,
				Code:    "UNSUPPORTED_RULE_TYPE",
				Message: fmt.Sprintf("skipping unsupported rule type %q", ruleType),
			})
			continue
		}

		handler, ok := ruleHandlers[ruleType]
		if !ok {
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelError,
				File:    entry.RelPath,
				Line:    lineNo,
				Code:    "UNKNOWN_RULE_TYPE",
				Message: fmt.Sprintf("unknown rule type %q (possible typo)", ruleType),
			})
			continue
		}

		if len(parts) < 2 {
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelError,
				File:    entry.RelPath,
				Line:    lineNo,
				Code:    "MISSING_VALUE",
				Message: fmt.Sprintf("rule %q is missing value", ruleType),
			})
			continue
		}
		if strings.TrimSpace(parts[1]) == "" {
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelError,
				File:    entry.RelPath,
				Line:    lineNo,
				Code:    "EMPTY_VALUE",
				Message: fmt.Sprintf("rule %q has empty value", ruleType),
			})
			continue
		}

		diags = append(diags, handler(rs, entry.RelPath, lineNo, ruleType, parts)...)
	}

	if err := scanner.Err(); err != nil {
		return nil, diags, err
	}
	rs.SourceLines = lineNo
	return rs, diags, nil
}

func checkExtraFields(file string, line int, ruleType string, extras []string, allowNoResolve bool) []model.Diagnostic {
	var ignored []string
	for _, raw := range extras {
		f := strings.TrimSpace(raw)
		if f == "" {
			continue
		}
		if allowNoResolve && strings.EqualFold(f, "no-resolve") {
			continue
		}
		ignored = append(ignored, f)
	}
	if len(ignored) == 0 {
		return nil
	}
	return []model.Diagnostic{{
		Level:   model.LevelWarning,
		File:    file,
		Line:    line,
		Code:    "EXTRA_FIELDS_IGNORED",
		Message: fmt.Sprintf("%s has extra trailing field(s) %q which are ignored", ruleType, strings.Join(ignored, ",")),
	}}
}

func handleDomainExact(rs *model.ParsedRuleSet, file string, line int, ruleType string, parts []string) []model.Diagnostic {
	diags := checkExtraFields(file, line, ruleType, parts[2:], false)
	norm, err := NormalizeDomain(parts[1])
	if err != nil {
		return append(diags, model.Diagnostic{
			Level:   model.LevelError,
			File:    file,
			Line:    line,
			Code:    "INVALID_DOMAIN",
			Message: err.Error(),
		})
	}
	rs.DomainExact = append(rs.DomainExact, model.Spanned[string]{Value: norm, Line: line})
	return diags
}

func handleDomainSuffix(rs *model.ParsedRuleSet, file string, line int, ruleType string, parts []string) []model.Diagnostic {
	diags := checkExtraFields(file, line, ruleType, parts[2:], false)
	val := strings.TrimSpace(parts[1])
	if strings.HasPrefix(val, ".") {
		diags = append(diags, model.Diagnostic{
			Level:   model.LevelWarning,
			File:    file,
			Line:    line,
			Code:    "LEADING_DOT_SUFFIX",
			Message: fmt.Sprintf("DOMAIN-SUFFIX %q has leading dot; stripping leading dot", val),
		})
		val = strings.TrimLeft(val, ".")
	}
	norm, err := NormalizeDomain(val)
	if err != nil {
		return append(diags, model.Diagnostic{
			Level:   model.LevelError,
			File:    file,
			Line:    line,
			Code:    "INVALID_DOMAIN",
			Message: err.Error(),
		})
	}
	rs.DomainSuffix = append(rs.DomainSuffix, model.Spanned[string]{Value: norm, Line: line})
	return diags
}

func handleDomainKeyword(rs *model.ParsedRuleSet, file string, line int, ruleType string, parts []string) []model.Diagnostic {
	diags := checkExtraFields(file, line, ruleType, parts[2:], false)
	val := strings.TrimSpace(parts[1])
	for _, r := range val {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return append(diags, model.Diagnostic{
				Level:   model.LevelError,
				File:    file,
				Line:    line,
				Code:    "INVALID_KEYWORD",
				Message: fmt.Sprintf("DOMAIN-KEYWORD %q must not contain whitespace or control chars", val),
			})
		}
	}
	rs.DomainKeyword = append(rs.DomainKeyword, model.Spanned[string]{Value: strings.ToLower(val), Line: line})
	return diags
}

func handleDomainWildcard(rs *model.ParsedRuleSet, file string, line int, ruleType string, parts []string) []model.Diagnostic {
	diags := checkExtraFields(file, line, ruleType, parts[2:], false)
	norm, err := NormalizeWildcard(parts[1])
	if err != nil {
		return append(diags, model.Diagnostic{
			Level:   model.LevelError,
			File:    file,
			Line:    line,
			Code:    "INVALID_WILDCARD",
			Message: err.Error(),
		})
	}
	rs.DomainWildcard = append(rs.DomainWildcard, model.Spanned[string]{Value: norm, Line: line})
	return diags
}

func handleIPCIDR(rs *model.ParsedRuleSet, file string, line int, ruleType string, parts []string) []model.Diagnostic {
	diags := checkExtraFields(file, line, ruleType, parts[2:], true)
	val := strings.TrimSpace(parts[1])
	prefix, warnDiags, err := parseCIDR(val, file, line)
	if err != nil {
		return append(diags, model.Diagnostic{
			Level:   model.LevelError,
			File:    file,
			Line:    line,
			Code:    "INVALID_CIDR",
			Message: err.Error(),
		})
	}
	diags = append(diags, warnDiags...)
	if prefix.Addr().Is4() {
		rs.IPv4CIDR = append(rs.IPv4CIDR, model.Spanned[netip.Prefix]{Value: prefix, Line: line})
	} else {
		rs.IPv6CIDR = append(rs.IPv6CIDR, model.Spanned[netip.Prefix]{Value: prefix, Line: line})
	}
	return diags
}
