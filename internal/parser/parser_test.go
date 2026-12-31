package parser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/draviken/Rule-converter/internal/model"
)

func TestNormalizeDomainAndPunycode(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"Example.COM.", "example.com", false},
		{"sub_1.example.com", "sub_1.example.com", false},
		{"中文.com", "xn--fiq228c.com", false},
		{"bücher.de", "xn--bcher-kva.de", false},
		{"BÜCHER.DE", "xn--bcher-kva.de", false},
		{"例え.jp", "xn--r8jz45g.jp", false},
		{".example.com", "", true},
		{"bad..com", "", true},
		{"-bad.com", "", true},
		{"bad*.com", "", true},
		// Unicode whitespace, control chars, full-width dots must be rejected
		{"bad\u00a0domain.com", "", true},
		{"bad\u3000domain.com", "", true},
		{"中文。com", "", true},
		{"bad\x07.com", "", true},
	}

	for _, tc := range cases {
		got, err := NormalizeDomain(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("NormalizeDomain(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("NormalizeDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseUnifiedDiagnosticsAndEdgeCases(t *testing.T) {
	input := strings.Join([]string{
		"\xef\xbb\xbf# BOM and comment",
		"// full-line slash comment",
		"; full-line semicolon comment",
		"DOMAIN,Chat.OpenAI.com # inline comment",
		"DOMAIN,a.com,b.com",                      // extra field warning
		"DOMAIN-SUFFIX,.openai.com",             // leading dot warning
		"DOMAIN-KEYWORD,Claude",
		"DOMAIN-WILDCARD,api-*.OpenAI.com",
		"IP-CIDR,192.168.1.5/24,no-resolve",     // non-canonical CIDR warning; no-resolve silent
		"IP-CIDR,1.1.1.1",                       // implicit mask warning
		"IP-CIDR6,2606:4700::/32,PROXY,no-resolve", // PROXY triggers extra field warning
		"IP-CIDR6,::ffff:192.0.2.0/64",          // MUST NOT become 0.0.0.0/0! masks to ::/64 (IPv6)
		"IP-CIDR6,::ffff:192.0.2.0/120",         // strictly inside /96 -> unmaps to 192.0.2.0/24
		"USER-AGENT,MicroMessenger*",
		"PROCESS-NAME,Cursor",
		"DOMIAN,typo.example.com",
	}, "\n")

	rs, diags, err := Parse(strings.NewReader(input), SourceEntry{
		RelPath:   "Google/Google.list",
		Name:      "Google",
		RelOutDir: "Google",
	})
	if err != nil {
		t.Fatalf("unexpected io err: %v", err)
	}

	if len(rs.DomainExact) != 2 || rs.DomainExact[0].Value != "chat.openai.com" || rs.DomainExact[0].Line != 4 {
		t.Fatalf("DomainExact = %+v", rs.DomainExact)
	}
	if len(rs.DomainSuffix) != 1 || rs.DomainSuffix[0].Value != "openai.com" || rs.DomainSuffix[0].Line != 6 {
		t.Fatalf("DomainSuffix = %+v", rs.DomainSuffix)
	}
	// IPv4: 192.168.1.0/24, 1.1.1.1/32, 192.0.2.0/24
	if len(rs.IPv4CIDR) != 3 ||
		rs.IPv4CIDR[0].Value.String() != "192.168.1.0/24" ||
		rs.IPv4CIDR[1].Value.String() != "1.1.1.1/32" ||
		rs.IPv4CIDR[2].Value.String() != "192.0.2.0/24" {
		t.Fatalf("IPv4CIDR = %+v", rs.IPv4CIDR)
	}
	// IPv6: 2606:4700::/32 and ::/64 (from ::ffff:192.0.2.0/64)
	if len(rs.IPv6CIDR) != 2 ||
		rs.IPv6CIDR[0].Value.String() != "2606:4700::/32" ||
		rs.IPv6CIDR[1].Value.String() != "::/64" {
		t.Fatalf("IPv6CIDR = %+v", rs.IPv6CIDR)
	}

	codes := map[string]int{}
	errs := 0
	for _, d := range diags {
		codes[d.Code]++
		if d.Level == model.LevelError {
			errs++
		}
	}
	if errs != 1 || codes["UNKNOWN_RULE_TYPE"] != 1 {
		t.Fatalf("expected 1 typo error UNKNOWN_RULE_TYPE, got errs=%d codes=%v", errs, codes)
	}
	if codes["EXTRA_FIELDS_IGNORED"] != 2 ||
		codes["LEADING_DOT_SUFFIX"] != 1 ||
		codes["NON_CANONICAL_CIDR"] != 2 ||
		codes["IMPLICIT_IP_MASK"] != 1 ||
		codes["IPV4_MAPPED_IPV6"] != 1 ||
		codes["UNSUPPORTED_RULE_TYPE"] != 2 {
		t.Fatalf("unexpected diagnostic counts: %v", codes)
	}
}

func TestDiscoverFoldingAndCollision(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("DOMAIN,example.com\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("Google/Google.list")
	mustWrite("OpenAI.list")
	mustWrite("Media/YouTube.list")

	entries, err := Discover(dir)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	got := map[string]string{}
	for _, e := range entries {
		got[e.RelPath] = e.RelOutDir
	}
	if got["Google/Google.list"] != "Google" {
		t.Fatalf("expected folded Google, got %q", got["Google/Google.list"])
	}
	if got["OpenAI.list"] != "OpenAI" {
		t.Fatalf("expected OpenAI, got %q", got["OpenAI.list"])
	}
	if got["Media/YouTube.list"] != "Media/YouTube" {
		t.Fatalf("expected Media/YouTube, got %q", got["Media/YouTube.list"])
	}

	mustWrite("google.list")
	if _, err := Discover(dir); err == nil {
		t.Fatalf("expected collision error between Google/Google.list and google.list")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("DOMAIN,example.com\nIP-CIDR,1.2.3.4/24,no-resolve\n")
	f.Add("DOMAIN-SUFFIX,.中文.com\nIP-CIDR6,::ffff:192.0.2.0/64\n")
	f.Add("DOMAIN-WILDCARD,api-*.example.com\nDOMIAN,typo\n")
	f.Fuzz(func(t *testing.T, data string) {
		_, _, _ = Parse(strings.NewReader(data), SourceEntry{
			RelPath:   "Fuzz.list",
			Name:      "Fuzz",
			RelOutDir: "Fuzz",
		})
	})
}
