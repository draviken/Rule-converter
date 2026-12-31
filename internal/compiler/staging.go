package compiler

import (
	"fmt"
	"os"
	"path/filepath"
)

// createStageDir 必须在 outDir 同分区创建临时目录，确保最终 os.Rename 原子生效。
func createStageDir(outDir string) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", fmt.Errorf("create output dir: %w", err)
	}
	stageDir, err := os.MkdirTemp(outDir, ".rulec-stage-*")
	if err != nil {
		return "", fmt.Errorf("create staging dir: %w", err)
	}
	return stageDir, nil
}

func commitStage(stageDir, outDir string, targets []string, clean bool) error {
	for _, target := range targets {
		stagedTarget := filepath.Join(stageDir, target)
		destTarget := filepath.Join(outDir, target)
		if clean {
			if err := os.RemoveAll(destTarget); err != nil {
				return fmt.Errorf("clean %s: %w", target, err)
			}
		}
		if _, err := os.Stat(stagedTarget); err == nil {
			if !clean {
				if err := os.RemoveAll(destTarget); err != nil {
					return fmt.Errorf("replace %s: %w", target, err)
				}
			}
			if err := os.Rename(stagedTarget, destTarget); err != nil {
				return fmt.Errorf("commit %s: %w", target, err)
			}
		}
	}
	for _, meta := range []string{"report.json", "SUMMARY.md"} {
		if err := os.Rename(filepath.Join(stageDir, meta), filepath.Join(outDir, meta)); err != nil {
			return fmt.Errorf("commit %s: %w", meta, err)
		}
	}
	return nil
}

// writeSummaryMD 指向 $GITHUB_STEP_SUMMARY 时追加写入，其余本地路径覆写。
func writeSummaryMD(path, md string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	ghSummary := os.Getenv("GITHUB_STEP_SUMMARY")
	if ghSummary != "" && filepath.Clean(path) == filepath.Clean(ghSummary) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString(md + "\n")
		return err
	}
	return os.WriteFile(path, []byte(md), 0o644)
}
