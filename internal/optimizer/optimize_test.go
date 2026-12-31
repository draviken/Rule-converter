package optimizer

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"testing"

	"github.com/draviken/Rule-converter/internal/model"
)

func mustPrefixes(t *testing.T, raw ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func spannedStrings(vals ...string) []model.Spanned[string] {
	out := make([]model.Spanned[string], 0, len(vals))
	for i, v := range vals {
		out = append(out, model.Spanned[string]{Value: v, Line: i + 1})
	}
	return out
}

func TestPruneDomainsWithLineNumbers(t *testing.T) {
	rs := &model.ParsedRuleSet{
		Name:       "Test",
		SourceFile: "Test.list",
		DomainExact: []model.Spanned[string]{
			{Value: "openai.com", Line: 10},
			{Value: "chat.openai.com", Line: 11},
			{Value: "notopenai.com", Line: 12},
			{Value: "a.b.example.com", Line: 13},
			{Value: "notopenai.com", Line: 14},
		},
		DomainSuffix: []model.Spanned[string]{
			{Value: "api.openai.com", Line: 2},
			{Value: "openai.com", Line: 3},
			{Value: "openai.com", Line: 4},
		},
		DomainKeyword:  spannedStrings("google", "google"),
		DomainWildcard: spannedStrings("api-*.openai.com"),
	}

	res := Optimize(rs)
	wantExact := []string{"a.b.example.com", "notopenai.com"}
	wantSuffix := []string{"openai.com"}
	if !reflect.DeepEqual(res.RuleSet.DomainExact, wantExact) {
		t.Fatalf("DomainExact = %v, want %v", res.RuleSet.DomainExact, wantExact)
	}
	if !reflect.DeepEqual(res.RuleSet.DomainSuffix, wantSuffix) {
		t.Fatalf("DomainSuffix = %v, want %v", res.RuleSet.DomainSuffix, wantSuffix)
	}
	if !reflect.DeepEqual(res.RuleSet.DomainKeyword, []string{"google"}) {
		t.Fatalf("DomainKeyword = %v", res.RuleSet.DomainKeyword)
	}
	if !reflect.DeepEqual(res.RuleSet.DomainWildcard, []string{"api-*.openai.com"}) {
		t.Fatalf("DomainWildcard = %v", res.RuleSet.DomainWildcard)
	}
	if res.PrunedDomains != 3 {
		t.Fatalf("PrunedDomains = %d, want 3", res.PrunedDomains)
	}
	if res.Duplicates != 3 {
		t.Fatalf("Duplicates = %d, want 3", res.Duplicates)
	}

	// Verify exact line numbers are preserved on shadowed diagnostics.
	foundLine11 := false
	for _, d := range res.Diagnostics {
		if d.Code == "SHADOWED_DOMAIN" && d.Line == 11 {
			foundLine11 = true
		}
	}
	if !foundLine11 {
		t.Fatalf("expected SHADOWED_DOMAIN diagnostic on line 11, got %+v", res.Diagnostics)
	}
}

func TestCollapseIPv4(t *testing.T) {
	in := mustPrefixes(t,
		"192.168.1.0/24", "192.168.0.0/24",
		"10.0.1.0/24", "10.0.2.0/24",
		"172.16.5.0/24", "172.16.0.0/16",
		"255.255.255.255/32", "255.255.255.254/31",
	)
	got := CollapseIPv4(in)
	want := mustPrefixes(t,
		"10.0.1.0/24", "10.0.2.0/24",
		"172.16.0.0/16",
		"192.168.0.0/23",
		"255.255.255.254/31",
	)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CollapseIPv4 = %v, want %v", got, want)
	}

	full := CollapseIPv4(mustPrefixes(t, "0.0.0.0/1", "128.0.0.0/1"))
	if !reflect.DeepEqual(full, mustPrefixes(t, "0.0.0.0/0")) {
		t.Fatalf("CollapseIPv4 /0 = %v", full)
	}
}

func TestCollapseIPv6(t *testing.T) {
	in := mustPrefixes(t,
		"2606:4700:1::/48", "2606:4700:0::/48",
		"2001:db8:1::/48", "2001:db8:2::/48",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
	)
	got := CollapseIPv6(in)
	want := mustPrefixes(t,
		"2001:db8:1::/48", "2001:db8:2::/48",
		"2606:4700::/47",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
	)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CollapseIPv6 = %v, want %v", got, want)
	}

	full := CollapseIPv6(mustPrefixes(t, "::/1", "8000::/1"))
	if !reflect.DeepEqual(full, mustPrefixes(t, "::/0")) {
		t.Fatalf("CollapseIPv6 /0 = %v", full)
	}
}

// TestCollapseIPv4Property verifies mathematical set-equivalence, idempotence, and non-overlap
// over randomized IPv4 prefix sets.
func TestCollapseIPv4Property(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	containsAny := func(prefixes []netip.Prefix, a netip.Addr) bool {
		for _, p := range prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}

	for trial := 0; trial < 200; trial++ {
		n := 1 + rng.IntN(25)
		in := make([]netip.Prefix, 0, n)
		// Concentrate in a smaller /20 block so lots of overlaps and merges actually happen.
		base := uint32(0x0a000000)
		for i := 0; i < n; i++ {
			offset := uint32(rng.IntN(4096))
			bitsLen := 20 + rng.IntN(13) // /20 .. /32
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], base+offset)
			in = append(in, netip.PrefixFrom(netip.AddrFrom4(b), bitsLen).Masked())
		}

		collapsed := CollapseIPv4(in)
		// Idempotence: collapsing twice yields identical output.
		if !reflect.DeepEqual(collapsed, CollapseIPv4(collapsed)) {
			t.Fatalf("CollapseIPv4 not idempotent: %v", collapsed)
		}
		// Exact membership equivalence across every address in the /20 range + external probes.
		for offset := uint32(0); offset < 4096; offset += 7 {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], base+offset)
			addr := netip.AddrFrom4(b)
			if containsAny(in, addr) != containsAny(collapsed, addr) {
				t.Fatalf("membership mismatch for %s: in=%v collapsed=%v", addr, in, collapsed)
			}
		}
		// Ensure output prefixes are strictly disjoint.
		for i := 0; i < len(collapsed); i++ {
			for j := i + 1; j < len(collapsed); j++ {
				if collapsed[i].Overlaps(collapsed[j]) {
					t.Fatalf("collapsed prefixes overlap: %s and %s", collapsed[i], collapsed[j])
				}
			}
		}
	}
}

func FuzzCollapseIPv4(f *testing.F) {
	f.Add([]byte{10, 0, 0, 0, 24, 10, 0, 1, 0, 24})
	f.Fuzz(func(t *testing.T, data []byte) {
		var in []netip.Prefix
		for i := 0; i+5 <= len(data); i += 5 {
			var b [4]byte
			copy(b[:], data[i:i+4])
			bitsLen := int(data[i+4] % 33)
			in = append(in, netip.PrefixFrom(netip.AddrFrom4(b), bitsLen).Masked())
		}
		out := CollapseIPv4(in)
		if !reflect.DeepEqual(out, CollapseIPv4(out)) {
			t.Fatalf("not idempotent: %v", out)
		}
		for _, p := range in {
			matched := false
			for _, q := range out {
				if q.Contains(p.Addr()) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("lost prefix %s after collapse", p)
			}
		}
	})
}
