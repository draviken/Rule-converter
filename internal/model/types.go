package model

import "net/netip"

const (
	LevelError   = "error"
	LevelWarning = "warning"
	LevelInfo    = "info"
)

type Spanned[T any] struct {
	Value T
	Line  int
}

type Diagnostic struct {
	Level   string `json:"level"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Counts struct {
	DomainExact    int `json:"domain_exact"`
	DomainSuffix   int `json:"domain_suffix"`
	DomainKeyword  int `json:"domain_keyword"`
	DomainWildcard int `json:"domain_wildcard"`
	IPv4CIDR       int `json:"ipv4_cidr"`
	IPv6CIDR       int `json:"ipv6_cidr"`
	Total          int `json:"total"`
}

type ParsedRuleSet struct {
	Name        string
	RelOutDir   string
	SourceFile  string
	SourceLines int

	DomainExact    []Spanned[string]
	DomainSuffix   []Spanned[string]
	DomainKeyword  []Spanned[string]
	DomainWildcard []Spanned[string]
	IPv4CIDR       []Spanned[netip.Prefix]
	IPv6CIDR       []Spanned[netip.Prefix]
}

func (p *ParsedRuleSet) Counts() Counts {
	c := Counts{
		DomainExact:    len(p.DomainExact),
		DomainSuffix:   len(p.DomainSuffix),
		DomainKeyword:  len(p.DomainKeyword),
		DomainWildcard: len(p.DomainWildcard),
		IPv4CIDR:       len(p.IPv4CIDR),
		IPv6CIDR:       len(p.IPv6CIDR),
	}
	c.Total = c.DomainExact + c.DomainSuffix + c.DomainKeyword + c.DomainWildcard + c.IPv4CIDR + c.IPv6CIDR
	return c
}

type RuleSet struct {
	Name        string
	RelOutDir   string
	SourceFile  string
	SourceLines int

	DomainExact    []string
	DomainSuffix   []string // 无前导点，语义为根域名及所有子域名
	DomainKeyword  []string
	DomainWildcard []string // Surge 语义：* 跨点匹配任意长，? 匹配单字符
	IPv4CIDR       []netip.Prefix
	IPv6CIDR       []netip.Prefix
}

func (r *RuleSet) Counts() Counts {
	c := Counts{
		DomainExact:    len(r.DomainExact),
		DomainSuffix:   len(r.DomainSuffix),
		DomainKeyword:  len(r.DomainKeyword),
		DomainWildcard: len(r.DomainWildcard),
		IPv4CIDR:       len(r.IPv4CIDR),
		IPv6CIDR:       len(r.IPv6CIDR),
	}
	c.Total = c.DomainExact + c.DomainSuffix + c.DomainKeyword + c.DomainWildcard + c.IPv4CIDR + c.IPv6CIDR
	return c
}

func (r *RuleSet) TotalCount() int {
	return r.Counts().Total
}

func (r *RuleSet) HasDomainSetEntries() bool {
	return len(r.DomainExact)+len(r.DomainSuffix) > 0
}

func (r *RuleSet) HasAnyDomain() bool {
	return len(r.DomainExact)+len(r.DomainSuffix)+len(r.DomainKeyword)+len(r.DomainWildcard) > 0
}

func (r *RuleSet) HasIP() bool {
	return len(r.IPv4CIDR)+len(r.IPv6CIDR) > 0
}

func (r *RuleSet) IsPureDomainSet() bool {
	return r.HasDomainSetEntries() && !r.HasIP() && len(r.DomainKeyword) == 0 && len(r.DomainWildcard) == 0
}

func (r *RuleSet) IsMixedForSingBox() bool {
	return r.HasAnyDomain() && r.HasIP()
}

func (r *RuleSet) IsMixedForSurge() bool {
	return r.HasDomainSetEntries() && (r.HasIP() || len(r.DomainKeyword) > 0 || len(r.DomainWildcard) > 0)
}

type Artifact struct {
	Client  string `json:"client"`
	Variant string `json:"variant"`
	Format  string `json:"format"`
	Path    string `json:"path"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
}

type RuleSetReport struct {
	Name          string                `json:"name"`
	RelOutDir     string                `json:"rel_out_dir"`
	SourceFile    string                `json:"source_file"`
	InputCounts   Counts                `json:"input_counts"`
	OutputCounts  Counts                `json:"output_counts"`
	PrunedDomains int                   `json:"pruned_domains"`
	CollapsedIPs  int                   `json:"collapsed_ips"`
	Duplicates    int                   `json:"duplicates"`
	Artifacts     map[string][]Artifact `json:"artifacts,omitempty"`
	Diagnostics   []Diagnostic          `json:"diagnostics,omitempty"`
}

type BuildReport struct {
	Version        string          `json:"version"`
	GeneratedAt    string          `json:"generated_at,omitempty"`
	Targets        []string        `json:"targets"`
	Strict         bool            `json:"strict"`
	CompileSRS     bool            `json:"compile_srs"`
	TotalInput     int             `json:"total_input"`
	TotalOutput    int             `json:"total_output"`
	PrunedTotal    int             `json:"pruned_domains"`
	CollapsedIPs   int             `json:"collapsed_ips"`
	TotalArtifacts int             `json:"total_artifacts"`
	TotalBytes     int64           `json:"total_bytes"`
	ErrorCount     int             `json:"error_count"`
	WarningCount   int             `json:"warning_count"`
	RuleSets       []RuleSetReport `json:"rulesets"`
	Diagnostics    []Diagnostic    `json:"diagnostics,omitempty"`
}
