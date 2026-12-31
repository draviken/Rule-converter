package emitter

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/draviken/Rule-converter/internal/model"
)

type listDialect struct {
	clientName string
}

func emitListSet(rs *model.RuleSet, outRoot string, dialect listDialect) (EmitResult, error) {
	if rs.TotalCount() == 0 {
		return EmitResult{}, nil
	}

	dir := filepath.Join(outRoot, dialect.clientName, filepath.FromSlash(rs.RelOutDir))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return EmitResult{}, err
	}

	var res EmitResult
	write := func(filename, variant, format, content string) error {
		art, err := writeArtifact(outRoot, filepath.Join(dir, filename), dialect.clientName, variant, format, []byte(content))
		if err != nil {
			return err
		}
		res.Artifacts = append(res.Artifacts, art)
		return nil
	}

	if err := write(rs.Name+".list", "full", "list", renderList(rs, true, true)); err != nil {
		return EmitResult{}, err
	}
	if rs.HasIP() {
		if err := write(rs.Name+".resolve.list", "resolve", "list", renderList(rs, true, false)); err != nil {
			return EmitResult{}, err
		}
	}
	if rs.IsPureDomainSet() {
		if err := write(rs.Name+".domainset", "domainset", "domainset", renderDomainSet(rs)); err != nil {
			return EmitResult{}, err
		}
	}
	if rs.IsMixedForSurge() {
		if err := write(rs.Name+".domain.domainset", "domain", "domainset", renderDomainSet(rs)); err != nil {
			return EmitResult{}, err
		}
		if err := write(rs.Name+".non-domain.list", "non-domain", "list", renderList(rs, false, true)); err != nil {
			return EmitResult{}, err
		}
		if rs.HasIP() {
			if err := write(rs.Name+".non-domain.resolve.list", "non-domain-resolve", "list", renderList(rs, false, false)); err != nil {
				return EmitResult{}, err
			}
		}
	}

	return res, nil
}

func renderList(rs *model.RuleSet, includeDomainSetEntries, noResolve bool) string {
	var b strings.Builder
	if includeDomainSetEntries {
		for _, d := range rs.DomainExact {
			b.WriteString("DOMAIN,")
			b.WriteString(d)
			b.WriteByte('\n')
		}
		for _, d := range rs.DomainSuffix {
			b.WriteString("DOMAIN-SUFFIX,")
			b.WriteString(d)
			b.WriteByte('\n')
		}
	}
	for _, kw := range rs.DomainKeyword {
		b.WriteString("DOMAIN-KEYWORD,")
		b.WriteString(kw)
		b.WriteByte('\n')
	}
	for _, wc := range rs.DomainWildcard {
		b.WriteString("DOMAIN-WILDCARD,")
		b.WriteString(wc)
		b.WriteByte('\n')
	}
	for _, p := range rs.IPv4CIDR {
		b.WriteString("IP-CIDR,")
		b.WriteString(p.String())
		if noResolve {
			b.WriteString(",no-resolve")
		}
		b.WriteByte('\n')
	}
	for _, p := range rs.IPv6CIDR {
		b.WriteString("IP-CIDR6,")
		b.WriteString(p.String())
		if noResolve {
			b.WriteString(",no-resolve")
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// renderDomainSet 不输出注释行以兼容所有 DOMAIN-SET 加载器；精确域名无前导点，后缀域名补 '.'。
func renderDomainSet(rs *model.RuleSet) string {
	var b strings.Builder
	for _, d := range rs.DomainExact {
		b.WriteString(d)
		b.WriteByte('\n')
	}
	for _, d := range rs.DomainSuffix {
		b.WriteByte('.')
		b.WriteString(d)
		b.WriteByte('\n')
	}
	return b.String()
}
