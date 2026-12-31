package compiler

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/draviken/Rule-converter/internal/emitter"
	"github.com/draviken/Rule-converter/internal/model"
	"github.com/draviken/Rule-converter/internal/optimizer"
	"github.com/draviken/Rule-converter/internal/parser"
	"github.com/draviken/Rule-converter/internal/report"
	"github.com/draviken/Rule-converter/internal/version"
)

type LintOptions struct {
	InDir  string
	Strict bool
}

type LintResult struct {
	RuleSets     int
	ErrorCount   int
	WarningCount int
	InfoCount    int
	Failed       bool
	Diagnostics  []model.Diagnostic
}

type BuildOptions struct {
	InDir            string
	OutDir           string
	Targets          []string
	Strict           bool
	CompileSRS       bool
	SingBoxBin       string
	Workers          int // <=0 时取 GOMAXPROCS
	Clean            bool
	IncludeTimestamp bool
	SummaryLang      report.Language
	SummaryMD        string
}

type loadedItem struct {
	entry parser.SourceEntry
	raw   *model.ParsedRuleSet
	opt   optimizer.Result
	diags []model.Diagnostic
}

func Lint(_ context.Context, opts LintOptions) (LintResult, error) {
	items, errCount, warnCount, err := loadAndOptimize(opts.InDir)
	if err != nil {
		return LintResult{}, err
	}

	res := LintResult{
		RuleSets:     len(items),
		ErrorCount:   errCount,
		WarningCount: warnCount,
		Failed:       errCount > 0 || (opts.Strict && warnCount > 0),
	}
	for _, it := range items {
		for _, d := range it.diags {
			if d.Level == model.LevelInfo {
				res.InfoCount++
			}
			res.Diagnostics = append(res.Diagnostics, d)
		}
	}
	return res, nil
}

func Build(ctx context.Context, opts BuildOptions) (model.BuildReport, error) {
	lang := opts.SummaryLang
	if lang == "" {
		lang = report.LangZH
	}

	emitters, err := emitter.BuildEmitters(opts.Targets, emitter.Options{
		CompileSRS: opts.CompileSRS,
	})
	if err != nil {
		return model.BuildReport{}, err
	}

	targetNames := make([]string, 0, len(emitters))
	for _, e := range emitters {
		targetNames = append(targetNames, e.Name())
	}

	items, errCount, warnCount, err := loadAndOptimize(opts.InDir)
	if err != nil {
		return model.BuildReport{}, err
	}

	rep := model.BuildReport{
		Version:      version.String(),
		Targets:      targetNames,
		Strict:       opts.Strict,
		CompileSRS:   opts.CompileSRS,
		ErrorCount:   errCount,
		WarningCount:   warnCount,
		RuleSets:       make([]model.RuleSetReport, 0, len(items)),
	}
	if opts.IncludeTimestamp {
		rep.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	}

	if errCount > 0 || (opts.Strict && warnCount > 0) {
		rep.Diagnostics = collectNotableDiagnostics(items)
		return rep, fmt.Errorf("validation failed: %d error(s), %d warning(s) (strict=%v)", errCount, warnCount, opts.Strict)
	}

	stageDir, err := createStageDir(opts.OutDir)
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(stageDir)

	allSRSJobs, rsIndexByDir, err := emitAllToStage(ctx, stageDir, items, emitters, &rep)
	if err != nil {
		return rep, err
	}

	if err := runSRSCompilation(ctx, stageDir, allSRSJobs, rsIndexByDir, opts, &rep); err != nil {
		return rep, err
	}

	finalizeArtifactStats(&rep)

	if err := report.WriteJSON(filepath.Join(stageDir, "report.json"), rep); err != nil {
		return rep, fmt.Errorf("write report.json: %w", err)
	}
	if err := report.WriteMarkdown(filepath.Join(stageDir, "SUMMARY.md"), rep, lang); err != nil {
		return rep, fmt.Errorf("write SUMMARY.md: %w", err)
	}

	if err := commitStage(stageDir, opts.OutDir, targetNames, opts.Clean); err != nil {
		return rep, err
	}

	if opts.SummaryMD != "" {
		if err := writeSummaryMD(opts.SummaryMD, report.RenderMarkdown(rep, lang)); err != nil {
			return rep, fmt.Errorf("write summary-md %s: %w", opts.SummaryMD, err)
		}
	}

	return rep, nil
}

func loadAndOptimize(inDir string) ([]loadedItem, int, int, error) {
	entries, err := parser.Discover(inDir)
	if err != nil {
		return nil, 0, 0, err
	}
	if len(entries) == 0 {
		return nil, 0, 0, fmt.Errorf("no *.list files found under %q", inDir)
	}

	items := make([]loadedItem, 0, len(entries))
	errCount := 0
	warnCount := 0

	for _, entry := range entries {
		parsed, parseDiags, err := parser.ParseFile(entry)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("parse %s: %w", entry.RelPath, err)
		}

		optRes := optimizer.Optimize(parsed)
		allDiags := make([]model.Diagnostic, 0, len(parseDiags)+len(optRes.Diagnostics)+1)
		allDiags = append(allDiags, parseDiags...)
		allDiags = append(allDiags, optRes.Diagnostics...)

		if optRes.RuleSet.TotalCount() == 0 {
			allDiags = append(allDiags, model.Diagnostic{
				Level:   model.LevelWarning,
				File:    entry.RelPath,
				Code:    "EMPTY_RULESET",
				Message: "ruleset has 0 effective rules after parsing",
			})
		}

		for _, d := range allDiags {
			switch d.Level {
			case model.LevelError:
				errCount++
			case model.LevelWarning:
				warnCount++
			}
		}

		items = append(items, loadedItem{
			entry: entry,
			raw:   parsed,
			opt:   optRes,
			diags: allDiags,
		})
	}
	return items, errCount, warnCount, nil
}

func collectNotableDiagnostics(items []loadedItem) []model.Diagnostic {
	var out []model.Diagnostic
	for _, it := range items {
		for _, d := range it.diags {
			if d.Level == model.LevelError || d.Level == model.LevelWarning {
				out = append(out, d)
			}
		}
	}
	return out
}

func emitAllToStage(
	ctx context.Context,
	stageDir string,
	items []loadedItem,
	emitters []emitter.Emitter,
	rep *model.BuildReport,
) ([]emitter.SRSJob, map[string]int, error) {
	var allSRSJobs []emitter.SRSJob
	rsIndexByDir := make(map[string]int, len(items))

	for _, it := range items {
		inCounts := it.raw.Counts()
		outCounts := it.opt.RuleSet.Counts()

		var notable []model.Diagnostic
		for _, d := range it.diags {
			if d.Level == model.LevelError || d.Level == model.LevelWarning {
				notable = append(notable, d)
			}
		}

		artifactsByClient := make(map[string][]model.Artifact, len(emitters))
		for _, e := range emitters {
			res, err := e.Emit(ctx, it.opt.RuleSet, stageDir)
			if err != nil {
				return nil, nil, fmt.Errorf("emit %s for %s: %w", e.Name(), it.entry.RelPath, err)
			}
			if len(res.Artifacts) > 0 {
				artifactsByClient[e.Name()] = append(artifactsByClient[e.Name()], res.Artifacts...)
			}
			allSRSJobs = append(allSRSJobs, res.SRSJobs...)
			for _, d := range res.Diagnostics {
				notable = append(notable, d)
				if d.Level == model.LevelWarning {
					rep.WarningCount++
				} else if d.Level == model.LevelError {
					rep.ErrorCount++
				}
			}
		}

		rep.TotalInput += inCounts.Total
		rep.TotalOutput += outCounts.Total
		rep.PrunedTotal += it.opt.PrunedDomains
		rep.CollapsedIPs += it.opt.CollapsedIPs

		rsIndexByDir[it.entry.RelOutDir] = len(rep.RuleSets)
		rep.RuleSets = append(rep.RuleSets, model.RuleSetReport{
			Name:          it.entry.Name,
			RelOutDir:     it.entry.RelOutDir,
			SourceFile:    it.entry.RelPath,
			InputCounts:   inCounts,
			OutputCounts:  outCounts,
			PrunedDomains: it.opt.PrunedDomains,
			CollapsedIPs:  it.opt.CollapsedIPs,
			Duplicates:    it.opt.Duplicates,
			Artifacts:     artifactsByClient,
			Diagnostics:   notable,
		})
	}
	return allSRSJobs, rsIndexByDir, nil
}

func runSRSCompilation(
	ctx context.Context,
	stageDir string,
	jobs []emitter.SRSJob,
	rsIndexByDir map[string]int,
	opts BuildOptions,
	rep *model.BuildReport,
) error {
	if len(jobs) == 0 {
		return nil
	}
	srsMap, err := emitter.CompileSRSBatch(ctx, jobs, stageDir, opts.SingBoxBin, opts.Workers)
	if err != nil {
		return err
	}
	for relOutDir, srsArts := range srsMap {
		idx := rsIndexByDir[relOutDir]
		merged := append(rep.RuleSets[idx].Artifacts["sing-box"], srsArts...)
		sort.Slice(merged, func(i, j int) bool {
			return merged[i].Path < merged[j].Path
		})
		rep.RuleSets[idx].Artifacts["sing-box"] = merged
	}
	return nil
}

func finalizeArtifactStats(rep *model.BuildReport) {
	for i := range rep.RuleSets {
		for c := range rep.RuleSets[i].Artifacts {
			sort.Slice(rep.RuleSets[i].Artifacts[c], func(a, b int) bool {
				return rep.RuleSets[i].Artifacts[c][a].Path < rep.RuleSets[i].Artifacts[c][b].Path
			})
			for _, a := range rep.RuleSets[i].Artifacts[c] {
				rep.TotalArtifacts++
				rep.TotalBytes += a.Bytes
			}
		}
	}
}
