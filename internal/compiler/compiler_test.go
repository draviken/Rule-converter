package compiler

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func writeSample(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBuildEndToEndAndReproducibility(t *testing.T) {
	inDir := t.TempDir()
	outDir := t.TempDir()

	writeSample(t, inDir, "OpenAI/OpenAI.list", "DOMAIN,chatgpt.com\nDOMAIN-SUFFIX,openai.com\n")
	writeSample(t, inDir, "Google/Google.list", "DOMAIN,mail.google.com\nDOMAIN-SUFFIX,google.com\nIP-CIDR,8.8.8.0/24,no-resolve\nIP-CIDR,8.8.9.0/24\n")

	compileSRS := false
	if _, err := exec.LookPath("sing-box"); err == nil {
		compileSRS = true
	}

	opts := BuildOptions{
		InDir:      inDir,
		OutDir:     outDir,
		CompileSRS: compileSRS,
		Clean:      true,
	}

	rep1, err := Build(context.Background(), opts)
	if err != nil {
		t.Fatalf("first Build failed: %v", err)
	}
	if len(rep1.RuleSets) != 2 || rep1.TotalInput != 6 || rep1.TotalOutput != 4 {
		t.Fatalf("unexpected report counts: %+v", rep1)
	}
	if rep1.TotalArtifacts == 0 || rep1.TotalBytes == 0 {
		t.Fatalf("expected non-zero artifacts and bytes: %+v", rep1)
	}

	rawRep1, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	rawMD1, err := os.ReadFile(filepath.Join(outDir, "SUMMARY.md"))
	if err != nil {
		t.Fatal(err)
	}

	// Second build without changes must produce byte-identical report.json and SUMMARY.md.
	if _, err := Build(context.Background(), opts); err != nil {
		t.Fatalf("second Build failed: %v", err)
	}
	rawRep2, _ := os.ReadFile(filepath.Join(outDir, "report.json"))
	rawMD2, _ := os.ReadFile(filepath.Join(outDir, "SUMMARY.md"))
	if !bytes.Equal(rawRep1, rawRep2) {
		t.Fatalf("report.json is not byte-reproducible across builds")
	}
	if !bytes.Equal(rawMD1, rawMD2) {
		t.Fatalf("SUMMARY.md is not byte-reproducible across builds")
	}
}

func TestBuildStagingRollbackPreservesExistingDist(t *testing.T) {
	inDir := t.TempDir()
	outDir := t.TempDir()

	writeSample(t, inDir, "OpenAI.list", "DOMAIN-SUFFIX,openai.com\n")
	if _, err := Build(context.Background(), BuildOptions{
		InDir:  inDir,
		OutDir: outDir,
		Clean:  true,
	}); err != nil {
		t.Fatalf("initial build failed: %v", err)
	}

	existingPath := filepath.Join(outDir, "surge/OpenAI/OpenAI.list")
	before, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatalf("expected existing artifact: %v", err)
	}

	// Trigger a mid-build failure via bogus sing-box binary path; staging must rollback without touching outDir.
	if _, err := Build(context.Background(), BuildOptions{
		InDir:      inDir,
		OutDir:     outDir,
		CompileSRS: true,
		SingBoxBin: "/nonexistent/sing-box-binary",
		Clean:      true,
	}); err == nil {
		t.Fatalf("expected error with nonexistent sing-box binary")
	}

	after, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatalf("existing dist artifact was damaged after failed build: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("existing dist artifact changed after failed build")
	}
}

func TestBuildTargetFilterAndStrictMode(t *testing.T) {
	inDir := t.TempDir()
	outDir := t.TempDir()

	writeSample(t, inDir, "Test.list", "DOMAIN-SUFFIX,example.com\nUSER-AGENT,Foo*\n")

	// Strict mode must reject warnings.
	if _, err := Build(context.Background(), BuildOptions{
		InDir:  inDir,
		OutDir: outDir,
		Strict: true,
	}); err == nil {
		t.Fatalf("expected strict build to fail on warning")
	}

	// Target filtering should only emit requested client.
	rep, err := Build(context.Background(), BuildOptions{
		InDir:   inDir,
		OutDir:  outDir,
		Targets: []string{"surge"},
		Clean:   true,
	})
	if err != nil {
		t.Fatalf("filtered build failed: %v", err)
	}
	if len(rep.Targets) != 1 || rep.Targets[0] != "surge" {
		t.Fatalf("Targets = %v, want [surge]", rep.Targets)
	}
	if _, err := os.Stat(filepath.Join(outDir, "sing-box")); !os.IsNotExist(err) {
		t.Fatalf("sing-box dir should not exist when filtered to surge only")
	}
}
