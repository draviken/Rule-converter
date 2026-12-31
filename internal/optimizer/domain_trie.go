package optimizer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/draviken/Rule-converter/internal/model"
)

type trieNode struct {
	children map[string]*trieNode
	terminal string
	line     int
}

func newTrieNode() *trieNode {
	return &trieNode{children: make(map[string]*trieNode)}
}

// PruneDomains 仅在 DomainExact 与 DomainSuffix 内部做后缀树剪枝，不跨规则类型剪枝。
func PruneDomains(
	exactIn, suffixIn []model.Spanned[string],
	sourceFile string,
) (exactOut, suffixOut []string, prunedCount, dupCount int, diags []model.Diagnostic) {
	suffixSeen := make(map[string]int, len(suffixIn))
	uniqueSuffixes := make([]model.Spanned[string], 0, len(suffixIn))
	for _, s := range suffixIn {
		if firstLine, ok := suffixSeen[s.Value]; ok {
			dupCount++
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelInfo,
				File:    sourceFile,
				Line:    s.Line,
				Code:    "DUPLICATE_RULE",
				Message: fmt.Sprintf("duplicate DOMAIN-SUFFIX %q (first seen at line %d)", s.Value, firstLine),
			})
			continue
		}
		suffixSeen[s.Value] = s.Line
		uniqueSuffixes = append(uniqueSuffixes, s)
	}

	// 按标签段数升序，确保父后缀先入树
	sort.Slice(uniqueSuffixes, func(i, j int) bool {
		li := strings.Count(uniqueSuffixes[i].Value, ".")
		lj := strings.Count(uniqueSuffixes[j].Value, ".")
		if li != lj {
			return li < lj
		}
		return uniqueSuffixes[i].Value < uniqueSuffixes[j].Value
	})

	root := newTrieNode()
	suffixOut = make([]string, 0, len(uniqueSuffixes))
	for _, s := range uniqueSuffixes {
		if parent, parentLine := findCoveringSuffix(root, s.Value); parent != "" {
			prunedCount++
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelInfo,
				File:    sourceFile,
				Line:    s.Line,
				Code:    "SHADOWED_DOMAIN",
				Message: fmt.Sprintf("DOMAIN-SUFFIX %q is covered by DOMAIN-SUFFIX %q (line %d)", s.Value, parent, parentLine),
			})
			continue
		}
		insertSuffix(root, s.Value, s.Line)
		suffixOut = append(suffixOut, s.Value)
	}
	sort.Strings(suffixOut)

	exactSeen := make(map[string]int, len(exactIn))
	exactOut = make([]string, 0, len(exactIn))
	for _, d := range exactIn {
		if firstLine, ok := exactSeen[d.Value]; ok {
			dupCount++
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelInfo,
				File:    sourceFile,
				Line:    d.Line,
				Code:    "DUPLICATE_RULE",
				Message: fmt.Sprintf("duplicate DOMAIN %q (first seen at line %d)", d.Value, firstLine),
			})
			continue
		}
		exactSeen[d.Value] = d.Line
		if parent, parentLine := findCoveringSuffix(root, d.Value); parent != "" {
			prunedCount++
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelInfo,
				File:    sourceFile,
				Line:    d.Line,
				Code:    "SHADOWED_DOMAIN",
				Message: fmt.Sprintf("DOMAIN %q is covered by DOMAIN-SUFFIX %q (line %d)", d.Value, parent, parentLine),
			})
			continue
		}
		exactOut = append(exactOut, d.Value)
	}
	sort.Strings(exactOut)
	return exactOut, suffixOut, prunedCount, dupCount, diags
}

func insertSuffix(root *trieNode, domain string, line int) {
	labels := strings.Split(domain, ".")
	cur := root
	for i := len(labels) - 1; i >= 0; i-- {
		lbl := labels[i]
		next, ok := cur.children[lbl]
		if !ok {
			next = newTrieNode()
			cur.children[lbl] = next
		}
		cur = next
	}
	cur.terminal = domain
	cur.line = line
}

func findCoveringSuffix(root *trieNode, domain string) (string, int) {
	labels := strings.Split(domain, ".")
	cur := root
	for i := len(labels) - 1; i >= 0; i-- {
		next, ok := cur.children[labels[i]]
		if !ok {
			return "", 0
		}
		cur = next
		if cur.terminal != "" {
			return cur.terminal, cur.line
		}
	}
	return "", 0
}
