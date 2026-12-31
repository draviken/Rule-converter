package optimizer

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/draviken/Rule-converter/internal/model"
)

type Result struct {
	RuleSet       *model.RuleSet
	PrunedDomains int
	CollapsedIPs  int
	Duplicates    int
	Diagnostics   []model.Diagnostic
}

// Optimize 仅在同类规则内部做剪枝与聚合，禁止跨类型剪枝以保持各端语义等价。
func Optimize(in *model.ParsedRuleSet) Result {
	out := &model.RuleSet{
		Name:        in.Name,
		RelOutDir:   in.RelOutDir,
		SourceFile:  in.SourceFile,
		SourceLines: in.SourceLines,
	}
	var diags []model.Diagnostic
	var dupTotal int

	exact, suffix, prunedDomains, domainDups, domDiags := PruneDomains(in.DomainExact, in.DomainSuffix, in.SourceFile)
	out.DomainExact = exact
	out.DomainSuffix = suffix
	dupTotal += domainDups
	diags = append(diags, domDiags...)

	kw, kwDups, kwDiags := dedupStrings(in.DomainKeyword, "DOMAIN-KEYWORD", in.SourceFile)
	out.DomainKeyword = kw
	dupTotal += kwDups
	diags = append(diags, kwDiags...)

	wc, wcDups, wcDiags := dedupStrings(in.DomainWildcard, "DOMAIN-WILDCARD", in.SourceFile)
	out.DomainWildcard = wc
	dupTotal += wcDups
	diags = append(diags, wcDiags...)

	v4Uniq, v4Dups, v4Diags := dedupPrefixes(in.IPv4CIDR, "IP-CIDR", in.SourceFile)
	v6Uniq, v6Dups, v6Diags := dedupPrefixes(in.IPv6CIDR, "IP-CIDR6", in.SourceFile)
	dupTotal += v4Dups + v6Dups
	diags = append(diags, v4Diags...)
	diags = append(diags, v6Diags...)

	out.IPv4CIDR = CollapseIPv4(v4Uniq)
	out.IPv6CIDR = CollapseIPv6(v6Uniq)
	collapsedIPs := (len(v4Uniq) - len(out.IPv4CIDR)) + (len(v6Uniq) - len(out.IPv6CIDR))

	sort.Slice(diags, func(i, j int) bool {
		if diags[i].Line != diags[j].Line {
			return diags[i].Line < diags[j].Line
		}
		if diags[i].Code != diags[j].Code {
			return diags[i].Code < diags[j].Code
		}
		return diags[i].Message < diags[j].Message
	})

	return Result{
		RuleSet:       out,
		PrunedDomains: prunedDomains,
		CollapsedIPs:  collapsedIPs,
		Duplicates:    dupTotal,
		Diagnostics:   diags,
	}
}

func dedupStrings(in []model.Spanned[string], ruleType, sourceFile string) ([]string, int, []model.Diagnostic) {
	if len(in) == 0 {
		return nil, 0, nil
	}
	seen := make(map[string]int, len(in))
	out := make([]string, 0, len(in))
	var diags []model.Diagnostic
	dups := 0
	for _, s := range in {
		if firstLine, ok := seen[s.Value]; ok {
			dups++
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelInfo,
				File:    sourceFile,
				Line:    s.Line,
				Code:    "DUPLICATE_RULE",
				Message: fmt.Sprintf("duplicate %s %q (first seen at line %d)", ruleType, s.Value, firstLine),
			})
			continue
		}
		seen[s.Value] = s.Line
		out = append(out, s.Value)
	}
	sort.Strings(out)
	return out, dups, diags
}

func dedupPrefixes(in []model.Spanned[netip.Prefix], ruleType, sourceFile string) ([]netip.Prefix, int, []model.Diagnostic) {
	if len(in) == 0 {
		return nil, 0, nil
	}
	seen := make(map[netip.Prefix]int, len(in))
	out := make([]netip.Prefix, 0, len(in))
	var diags []model.Diagnostic
	dups := 0
	for _, p := range in {
		if firstLine, ok := seen[p.Value]; ok {
			dups++
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelInfo,
				File:    sourceFile,
				Line:    p.Line,
				Code:    "DUPLICATE_RULE",
				Message: fmt.Sprintf("duplicate %s %q (first seen at line %d)", ruleType, p.Value.String(), firstLine),
			})
			continue
		}
		seen[p.Value] = p.Line
		out = append(out, p.Value)
	}
	return out, dups, diags
}
