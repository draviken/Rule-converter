package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/draviken/Rule-converter/internal/model"
)

func WriteJSON(path string, rep model.BuildReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func WriteMarkdown(path string, rep model.BuildReport, lang Language) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(RenderMarkdown(rep, lang)), 0o644)
}

func RenderMarkdown(rep model.BuildReport, lang Language) string {
	l := getLabels(lang)
	var b strings.Builder

	status := l.statusPass
	if rep.ErrorCount > 0 || (rep.Strict && rep.WarningCount > 0) {
		status = l.statusFail
	} else if rep.WarningCount > 0 {
		status = l.statusWarn
	}

	fmt.Fprintf(&b, "## %s\n\n", l.title)
	fmt.Fprintf(&b, "- **%s**: %s\n", l.status, status)
	fmt.Fprintf(&b, "- **%s**: `%s` | **%s**: `%v` | **%s**: `%v`\n",
		l.targets, strings.Join(rep.Targets, ", "),
		l.strict, rep.Strict,
		l.compileSRS, rep.CompileSRS)
	fmt.Fprintf(&b, "- **%s**: %d | ", l.rulesets, len(rep.RuleSets))
	fmt.Fprintf(&b, l.rulesLine, rep.TotalInput, rep.TotalOutput, rep.PrunedTotal, rep.CollapsedIPs)
	b.WriteByte('\n')
	b.WriteString("- ")
	fmt.Fprintf(&b, l.artifactsLine, rep.TotalArtifacts, formatBytes(rep.TotalBytes))
	b.WriteString(" | ")
	fmt.Fprintf(&b, l.diagnosticsLine, rep.ErrorCount, rep.WarningCount)
	b.WriteByte('\n')
	if rep.GeneratedAt != "" {
		fmt.Fprintf(&b, "- **%s**: `%s`\n", l.generatedAt, rep.GeneratedAt)
	}
	b.WriteByte('\n')

	if len(rep.RuleSets) > 0 {
		writeRuleSetTable(&b, rep, l)
	}
	writeDiagnosticsSection(&b, rep, l)
	writeArtifactsSection(&b, rep, l)

	return b.String()
}

func writeRuleSetTable(b *strings.Builder, rep model.BuildReport, l labels) {
	fmt.Fprintf(b, "### %s\n\n", l.secRuleSets)
	fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s |\n",
		l.colRuleSet, l.colInOut, l.colDomains, l.colIPs, l.colOpt, l.colWarnings, l.colArtifacts)
	b.WriteString("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n")

	for _, rs := range rep.RuleSets {
		warns := 0
		for _, d := range rs.Diagnostics {
			if d.Level == model.LevelWarning {
				warns++
			}
		}
		artCount := 0
		var artBytes int64
		for _, list := range rs.Artifacts {
			artCount += len(list)
			for _, a := range list {
				artBytes += a.Bytes
			}
		}
		oc := rs.OutputCounts
		fmt.Fprintf(b, "| `%s` | %d → %d | %d / %d / %d / %d | %d / %d | %d / %d | %d | %d (%s) |\n",
			rs.RelOutDir,
			rs.InputCounts.Total,
			oc.Total,
			oc.DomainExact, oc.DomainSuffix, oc.DomainKeyword, oc.DomainWildcard,
			oc.IPv4CIDR, oc.IPv6CIDR,
			rs.PrunedDomains, rs.CollapsedIPs,
			warns,
			artCount, formatBytes(artBytes),
		)
	}
	b.WriteByte('\n')
}

func writeDiagnosticsSection(b *strings.Builder, rep model.BuildReport, l labels) {
	var notable []model.Diagnostic
	for _, d := range rep.Diagnostics {
		if d.Level == model.LevelError || d.Level == model.LevelWarning {
			notable = append(notable, d)
		}
	}
	for _, rs := range rep.RuleSets {
		for _, d := range rs.Diagnostics {
			if d.Level == model.LevelError || d.Level == model.LevelWarning {
				notable = append(notable, d)
			}
		}
	}
	if len(notable) == 0 {
		return
	}

	b.WriteString("<details>\n")
	fmt.Fprintf(b, "<summary>"+l.diagSummary+"</summary>\n\n", len(notable))
	fmt.Fprintf(b, "| %s | %s | %s | %s |\n", l.colLevel, l.colLocation, l.colCode, l.colMessage)
	b.WriteString("| :--- | :--- | :--- | :--- |\n")
	for _, d := range notable {
		loc := d.File
		if d.Line > 0 {
			loc = fmt.Sprintf("%s:%d", d.File, d.Line)
		}
		msg := strings.ReplaceAll(d.Message, "|", "\\|")
		fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %s |\n", d.Level, loc, d.Code, msg)
	}
	b.WriteString("\n</details>\n\n")
}

func writeArtifactsSection(b *strings.Builder, rep model.BuildReport, l labels) {
	if rep.TotalArtifacts == 0 {
		return
	}
	b.WriteString("<details>\n")
	fmt.Fprintf(b, "<summary>"+l.artSummary+"</summary>\n\n", rep.TotalArtifacts)
	fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | SHA-256 |\n",
		l.colRuleSet, l.colClient, l.colVariant, l.colFormat, l.colPath, l.colSize)
	b.WriteString("| :--- | :--- | :--- | :---: | :--- | ---: | :--- |\n")
	for _, rs := range rep.RuleSets {
		clients := make([]string, 0, len(rs.Artifacts))
		for c := range rs.Artifacts {
			clients = append(clients, c)
		}
		sort.Strings(clients)
		for _, c := range clients {
			for _, a := range rs.Artifacts[c] {
				shortSHA := a.SHA256
				if len(shortSHA) > 12 {
					shortSHA = shortSHA[:12]
				}
				fmt.Fprintf(b, "| `%s` | `%s` | `%s` | `%s` | `%s` | %s | `%s` |\n",
					rs.RelOutDir, a.Client, a.Variant, a.Format, a.Path, formatBytes(a.Bytes), shortSHA)
			}
		}
	}
	b.WriteString("\n</details>\n")
}

func formatBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.2f MB", float64(n)/(1024*1024))
	}
}
