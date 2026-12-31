package emitter

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/draviken/Rule-converter/internal/model"
)

func TestWildcardToRegex(t *testing.T) {
	reStr, err := WildcardToRegex("api-?.foo.*.example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := `^api-.\.foo\..*\.example\.com$`
	if reStr != want {
		t.Fatalf("got %q, want %q", reStr, want)
	}
	re := regexp.MustCompile(reStr)
	if !re.MatchString("api-1.foo.a.b.example.com") {
		t.Fatalf("expected match across dots")
	}
	if re.MatchString("api-12.foo.a.example.com") {
		t.Fatalf("expected ? to match single char only")
	}
}

func TestEmitMixedAndPureRuleSets(t *testing.T) {
	ctx := context.Background()
	outDir := t.TempDir()
	compileSRS := false
	if _, err := exec.LookPath("sing-box"); err == nil {
		compileSRS = true
	}

	sbEmitter := NewSingBoxEmitter(SingBoxOptions{CompileSRS: compileSRS})
	surgeEmitter := NewSurgeEmitter()
	rocketEmitter := NewShadowrocketEmitter()

	// 1. 混合规则集
	mixed := &model.RuleSet{
		Name:           "Google",
		RelOutDir:      "Google",
		DomainExact:    []string{"g.co"},
		DomainSuffix:   []string{"google.com"},
		DomainKeyword:  []string{"googleapis"},
		DomainWildcard: []string{"api-*.google.com"},
		IPv4CIDR:       []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")},
		IPv6CIDR:       []netip.Prefix{netip.MustParsePrefix("2001:4860::/32")},
	}

	sbRes, err := sbEmitter.Emit(ctx, mixed, outDir)
	if err != nil {
		t.Fatalf("SingBoxEmitter.Emit failed: %v", err)
	}
	if len(sbRes.Artifacts) != 3 {
		t.Fatalf("sbRes.Artifacts = %d, want 3 JSON files", len(sbRes.Artifacts))
	}
	if compileSRS {
		srsMap, err := CompileSRSBatch(ctx, sbRes.SRSJobs, outDir, "sing-box", 2)
		if err != nil {
			t.Fatalf("CompileSRSBatch failed: %v", err)
		}
		if len(srsMap["Google"]) != 3 {
			t.Fatalf("expected 3 compiled .srs artifacts, got %d", len(srsMap["Google"]))
		}
		for _, a := range srsMap["Google"] {
			if a.Bytes == 0 || len(a.SHA256) != 64 {
				t.Fatalf("invalid artifact metadata: %+v", a)
			}
		}
	}

	// 校验 sing-box 全量 JSON：自动推导为 version 2，且域名与 ip_cidr 分属两个独立对象（OR 语义）
	rawJSON, err := os.ReadFile(filepath.Join(outDir, "sing-box/Google/Google.json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed singBoxRuleSet
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Version != 2 || len(parsed.Rules) != 2 {
		t.Fatalf("unexpected sing-box JSON structure (want auto version 2 and 2 rules): %+v", parsed)
	}
	if len(parsed.Rules[0].IPCIDR) != 0 || len(parsed.Rules[1].DomainSuffix) != 0 {
		t.Fatalf("domain and ip_cidr must not be mixed in the same headless rule: %+v", parsed.Rules)
	}

	// 纯 IP 拆分文件不含 domain_suffix，自动推导应为 version 1
	rawIPJSON, err := os.ReadFile(filepath.Join(outDir, "sing-box/Google/Google.ip.json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsedIP singBoxRuleSet
	if err := json.Unmarshal(rawIPJSON, &parsedIP); err != nil {
		t.Fatal(err)
	}
	if parsedIP.Version != 1 || len(parsedIP.Rules) != 1 {
		t.Fatalf("expected pure IP rule-set auto version 1, got %+v", parsedIP)
	}

	// Surge & 小火箭混合输出
	surgeRes, err := surgeEmitter.Emit(ctx, mixed, outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(surgeRes.Artifacts) != 5 {
		t.Fatalf("surgeRes.Artifacts = %v, want 5", surgeRes.Artifacts)
	}
	listData, _ := os.ReadFile(filepath.Join(outDir, "surge/Google/Google.list"))
	if !strings.Contains(string(listData), "IP-CIDR,8.8.8.0/24,no-resolve\n") ||
		!strings.Contains(string(listData), "IP-CIDR6,2001:4860::/32,no-resolve\n") {
		t.Fatalf("missing no-resolve in default list:\n%s", listData)
	}
	resData, _ := os.ReadFile(filepath.Join(outDir, "surge/Google/Google.resolve.list"))
	if strings.Contains(string(resData), "no-resolve") {
		t.Fatalf("resolve.list must not contain no-resolve:\n%s", resData)
	}
	dsData, _ := os.ReadFile(filepath.Join(outDir, "surge/Google/Google.domain.domainset"))
	if string(dsData) != "g.co\n.google.com\n" {
		t.Fatalf("unexpected domainset:\n%q", string(dsData))
	}

	rocketRes, err := rocketEmitter.Emit(ctx, mixed, outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rocketRes.Artifacts) != 5 {
		t.Fatalf("rocketRes.Artifacts = %v, want 5", rocketRes.Artifacts)
	}

	// 2. 纯域名规则集（无 resolve、无 split）
	pure := &model.RuleSet{
		Name:         "OpenAI",
		RelOutDir:    "OpenAI",
		DomainExact:  []string{"chatgpt.com"},
		DomainSuffix: []string{"openai.com"},
	}
	pureSB, err := sbEmitter.Emit(ctx, pure, outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pureSB.Artifacts) != 1 {
		t.Fatalf("pureSB.Artifacts = %d, want 1", len(pureSB.Artifacts))
	}
	pureSurge, err := surgeEmitter.Emit(ctx, pure, outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pureSurge.Artifacts) != 2 {
		t.Fatalf("pureSurge.Artifacts = %d, want 2 (list + domainset)", len(pureSurge.Artifacts))
	}
}
