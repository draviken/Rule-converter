package report

import (
	"fmt"
	"strings"
)

type Language string

const (
	LangZH        Language = "zh"
	LangEN        Language = "en"
	LangBilingual Language = "bilingual"
)

func ParseLanguage(raw string) (Language, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "zh", "zh-cn":
		return LangZH, nil
	case "en":
		return LangEN, nil
	case "bilingual", "both":
		return LangBilingual, nil
	default:
		return "", fmt.Errorf("unsupported language %q (supported: zh, en, bilingual)", raw)
	}
}

type labels struct {
	title           string
	status          string
	statusPass      string
	statusWarn      string
	statusFail      string
	targets         string
	strict          string
	compileSRS      string
	rulesets        string
	rulesLine       string
	artifactsLine   string
	diagnosticsLine string
	generatedAt     string
	secRuleSets     string
	colRuleSet      string
	colInOut        string
	colDomains      string
	colIPs          string
	colOpt          string
	colWarnings     string
	colArtifacts    string
	diagSummary     string
	colLevel        string
	colLocation     string
	colCode         string
	colMessage      string
	artSummary      string
	colClient       string
	colVariant      string
	colFormat       string
	colPath         string
	colSize         string
}

func getLabels(lang Language) labels {
	switch lang {
	case LangEN:
		return labels{
			title:           "rulec Build Summary",
			status:          "Status",
			statusPass:      "✅ Passed",
			statusWarn:      "⚠️ Passed with Warnings",
			statusFail:      "❌ Failed",
			targets:         "Targets",
			strict:          "Strict Mode",
			compileSRS:      "Compile SRS",
			rulesets:        "Rule-Sets",
			rulesLine:       "**Rules**: %d → %d (pruned domains: %d, collapsed CIDRs: %d)",
			artifactsLine:   "**Artifacts**: %d files (%s)",
			diagnosticsLine: "**Diagnostics**: %d errors, %d warnings",
			generatedAt:     "Generated At",
			secRuleSets:     "Rule-Set Details",
			colRuleSet:      "Rule-Set",
			colInOut:        "Input → Output",
			colDomains:      "Exact / Suffix / Keyword / Wildcard",
			colIPs:          "IPv4 / IPv6",
			colOpt:          "Pruned / Collapsed",
			colWarnings:     "Warnings",
			colArtifacts:    "Files (Size)",
			diagSummary:     "Diagnostics (%d entries)",
			colLevel:        "Level",
			colLocation:     "Location",
			colCode:         "Code",
			colMessage:      "Message",
			artSummary:      "Generated Artifacts (%d files)",
			colClient:       "Client",
			colVariant:      "Variant",
			colFormat:       "Format",
			colPath:         "Path",
			colSize:         "Size",
		}
	case LangBilingual:
		return labels{
			title:           "rulec 构建摘要 / Build Summary",
			status:          "状态 / Status",
			statusPass:      "✅ 通过 / Passed",
			statusWarn:      "⚠️ 通过（含警告） / Passed with Warnings",
			statusFail:      "❌ 失败 / Failed",
			targets:         "目标客户端 / Targets",
			strict:          "严格模式 / Strict Mode",
			compileSRS:      "编译 SRS / Compile SRS",
			rulesets:        "规则集 / Rule-Sets",
			rulesLine:       "**规则数 / Rules**: %d → %d (已裁剪域名 / pruned: %d, 已合并网段 / collapsed: %d)",
			artifactsLine:   "**输出文件 / Artifacts**: %d (%s)",
			diagnosticsLine: "**诊断 / Diagnostics**: %d 错误 / errors, %d 警告 / warnings",
			generatedAt:     "构建时间 / Generated At",
			secRuleSets:     "规则集明细 / Rule-Set Details",
			colRuleSet:      "规则集 / Rule-Set",
			colInOut:        "输入 → 输出 / In → Out",
			colDomains:      "精确 / 后缀 / 关键词 / 通配符",
			colIPs:          "IPv4 / IPv6",
			colOpt:          "裁剪 / 合并",
			colWarnings:     "警告 / Warnings",
			colArtifacts:    "文件数 (大小)",
			diagSummary:     "诊断明细 / Diagnostics (%d)",
			colLevel:        "级别 / Level",
			colLocation:     "位置 / Location",
			colCode:         "代码 / Code",
			colMessage:      "说明 / Message",
			artSummary:      "输出文件清单 / Generated Artifacts (%d)",
			colClient:       "客户端 / Client",
			colVariant:      "变体 / Variant",
			colFormat:       "格式 / Format",
			colPath:         "路径 / Path",
			colSize:         "大小 / Size",
		}
	default:
		return labels{
			title:           "rulec 构建摘要",
			status:          "构建状态",
			statusPass:      "✅ 通过",
			statusWarn:      "⚠️ 通过（含警告）",
			statusFail:      "❌ 失败",
			targets:         "目标客户端",
			strict:          "严格模式",
			compileSRS:      "编译 SRS",
			rulesets:        "规则集数量",
			rulesLine:       "**规则数量**: %d → %d（已裁剪域名: %d，已合并网段: %d）",
			artifactsLine:   "**输出文件**: %d 个（%s）",
			diagnosticsLine: "**诊断信息**: %d 个错误，%d 个警告",
			generatedAt:     "构建时间",
			secRuleSets:     "规则集明细",
			colRuleSet:      "规则集",
			colInOut:        "输入 → 输出",
			colDomains:      "精确 / 后缀 / 关键词 / 通配符",
			colIPs:          "IPv4 / IPv6",
			colOpt:          "裁剪 / 合并",
			colWarnings:     "警告",
			colArtifacts:    "文件数（大小）",
			diagSummary:     "诊断明细（共 %d 条）",
			colLevel:        "级别",
			colLocation:     "位置",
			colCode:         "诊断代码",
			colMessage:      "说明",
			artSummary:      "输出文件清单（共 %d 个）",
			colClient:       "客户端",
			colVariant:      "变体",
			colFormat:       "格式",
			colPath:         "路径",
			colSize:         "大小",
		}
	}
}
