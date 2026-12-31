package parser

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/draviken/Rule-converter/internal/model"
)

func parseCIDR(val, file string, line int) (netip.Prefix, []model.Diagnostic, error) {
	if !strings.Contains(val, "/") {
		addr, err := netip.ParseAddr(val)
		if err != nil {
			return netip.Prefix{}, nil, fmt.Errorf("invalid IP/CIDR %q: %w", val, err)
		}
		var diags []model.Diagnostic
		if addr.Is4In6() {
			unmapped := addr.Unmap()
			diags = append(diags, model.Diagnostic{
				Level:   model.LevelWarning,
				File:    file,
				Line:    line,
				Code:    "IPV4_MAPPED_IPV6",
				Message: fmt.Sprintf("IPv4-mapped IPv6 %q normalized to IPv4 %s", val, unmapped.String()),
			})
			addr = unmapped
		}
		p := netip.PrefixFrom(addr, addr.BitLen())
		diags = append(diags, model.Diagnostic{
			Level:   model.LevelWarning,
			File:    file,
			Line:    line,
			Code:    "IMPLICIT_IP_MASK",
			Message: fmt.Sprintf("IP %q missing prefix length; normalized to %s", val, p.String()),
		})
		return p, diags, nil
	}

	p, err := netip.ParsePrefix(val)
	if err != nil {
		return netip.Prefix{}, nil, fmt.Errorf("invalid CIDR %q: %w", val, err)
	}

	var diags []model.Diagnostic
	masked := p.Masked()
	if masked != p {
		diags = append(diags, model.Diagnostic{
			Level:   model.LevelWarning,
			File:    file,
			Line:    line,
			Code:    "NON_CANONICAL_CIDR",
			Message: fmt.Sprintf("CIDR %q has non-zero host bits; normalized to %s", val, masked.String()),
		})
	}

	// 仅 bits >= 96 时转 IPv4，防止 ::ffff:192.0.2.0/64 等更宽前缀被错误截断为 0.0.0.0/0
	if masked.Addr().Is4In6() && masked.Bits() >= 96 {
		unmapped := netip.PrefixFrom(masked.Addr().Unmap(), masked.Bits()-96)
		diags = append(diags, model.Diagnostic{
			Level:   model.LevelWarning,
			File:    file,
			Line:    line,
			Code:    "IPV4_MAPPED_IPV6",
			Message: fmt.Sprintf("IPv4-mapped IPv6 CIDR %q normalized to IPv4 %s", val, unmapped.String()),
		})
		masked = unmapped
	}

	return masked, diags, nil
}
