package emitter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/draviken/Rule-converter/internal/model"
)

type SingBoxOptions struct {
	CompileSRS bool
}

type SingBoxEmitter struct {
	opts SingBoxOptions
}

func NewSingBoxEmitter(opts SingBoxOptions) *SingBoxEmitter {
	return &SingBoxEmitter{opts: opts}
}

func (e *SingBoxEmitter) Name() string { return "sing-box" }

type singBoxRuleSet struct {
	Version int                   `json:"version"`
	Rules   []singBoxHeadlessRule `json:"rules"`
}

type singBoxHeadlessRule struct {
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
}

// resolveSingBoxVersion 按规则字段推导 sing-box 规则集版本（domain_suffix 在 v2 中有 .srs 后缀树内存优化）。
func resolveSingBoxVersion(rules []singBoxHeadlessRule) int {
	version := 1
	for _, r := range rules {
		if len(r.DomainSuffix) > 0 && version < 2 {
			version = 2
		}
	}
	return version
}

func WildcardToRegex(pattern string) (string, error) {
	var b strings.Builder
	b.WriteByte('^')
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteByte('$')
	res := b.String()
	if _, err := regexp.Compile(res); err != nil {
		return "", fmt.Errorf("compile converted regex %q from wildcard %q: %w", res, pattern, err)
	}
	return res, nil
}

func (e *SingBoxEmitter) Emit(_ context.Context, rs *model.RuleSet, outRoot string) (EmitResult, error) {
	if rs.TotalCount() == 0 {
		return EmitResult{}, nil
	}

	dir := filepath.Join(outRoot, e.Name(), filepath.FromSlash(rs.RelOutDir))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return EmitResult{}, err
	}

	var domainRule *singBoxHeadlessRule
	if rs.HasAnyDomain() {
		regexes, err := convertWildcards(rs.DomainWildcard)
		if err != nil {
			return EmitResult{}, err
		}
		domainRule = &singBoxHeadlessRule{
			Domain:        rs.DomainExact,
			DomainSuffix:  rs.DomainSuffix,
			DomainKeyword: rs.DomainKeyword,
			DomainRegex:   regexes,
		}
	}

	var ipRule *singBoxHeadlessRule
	if rs.HasIP() {
		cidrs := make([]string, 0, len(rs.IPv4CIDR)+len(rs.IPv6CIDR))
		for _, p := range rs.IPv4CIDR {
			cidrs = append(cidrs, p.String())
		}
		for _, p := range rs.IPv6CIDR {
			cidrs = append(cidrs, p.String())
		}
		ipRule = &singBoxHeadlessRule{IPCIDR: cidrs}
	}

	var res EmitResult
	emitOne := func(baseName, variant string, rules []singBoxHeadlessRule) error {
		payload := singBoxRuleSet{
			Version: resolveSingBoxVersion(rules),
			Rules:   rules,
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			return err
		}

		jsonPath := filepath.Join(dir, baseName+".json")
		art, err := writeArtifact(outRoot, jsonPath, e.Name(), variant, "json", buf.Bytes())
		if err != nil {
			return err
		}
		res.Artifacts = append(res.Artifacts, art)

		if e.opts.CompileSRS {
			res.SRSJobs = append(res.SRSJobs, SRSJob{
				RelOutDir: rs.RelOutDir,
				Variant:   variant,
				JSONPath:  jsonPath,
				SRSPath:   filepath.Join(dir, baseName+".srs"),
			})
		}
		return nil
	}

	// 域名对象与 IP 对象必须分开放置；混在同一 headless rule 内会变成 AND
	fullRules := make([]singBoxHeadlessRule, 0, 2)
	if domainRule != nil {
		fullRules = append(fullRules, *domainRule)
	}
	if ipRule != nil {
		fullRules = append(fullRules, *ipRule)
	}
	if err := emitOne(rs.Name, "full", fullRules); err != nil {
		return EmitResult{}, err
	}

	// 混合集额外拆出纯域名版（供 dns.rules 避开 ip_cidr）与纯 IP 版
	if rs.IsMixedForSingBox() {
		if err := emitOne(rs.Name+".domain", "domain", []singBoxHeadlessRule{*domainRule}); err != nil {
			return EmitResult{}, err
		}
		if err := emitOne(rs.Name+".ip", "ip", []singBoxHeadlessRule{*ipRule}); err != nil {
			return EmitResult{}, err
		}
	}

	return res, nil
}

func convertWildcards(wildcards []string) ([]string, error) {
	if len(wildcards) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(wildcards))
	out := make([]string, 0, len(wildcards))
	for _, w := range wildcards {
		re, err := WildcardToRegex(w)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[re]; ok {
			continue
		}
		seen[re] = struct{}{}
		out = append(out, re)
	}
	sort.Strings(out)
	return out, nil
}
