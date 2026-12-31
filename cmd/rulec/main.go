package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/draviken/Rule-converter/internal/compiler"
	"github.com/draviken/Rule-converter/internal/emitter"
	"github.com/draviken/Rule-converter/internal/model"
	"github.com/draviken/Rule-converter/internal/report"
	"github.com/draviken/Rule-converter/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	ctx := context.Background()
	switch os.Args[1] {
	case "build":
		os.Exit(runBuild(ctx, os.Args[2:]))
	case "lint":
		os.Exit(runLint(ctx, os.Args[2:]))
	case "version", "-v", "--version":
		fmt.Printf("rulec %s\n", version.String())
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `rulec %s - cross-client proxy rule-set compiler (%s)

Usage:
  rulec build [flags]   parse, optimize, and emit multi-client rule-sets and reports
  rulec lint  [flags]   validate source .list files without writing output
  rulec version         print version

Run 'rulec <command> -h' for command flags.
`, version.String(), strings.Join(emitter.AllTargets(), " / "))
}

func runLint(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("lint", flag.ExitOnError)
	inDir := fs.String("in", "./src", "directory containing source *.list files")
	strict := fs.Bool("strict", false, "treat warnings as errors")
	showInfo := fs.Bool("info", true, "print info-level redundancy and duplicate hints")
	_ = fs.Parse(args)

	res, err := compiler.Lint(ctx, compiler.LintOptions{
		InDir:  *inDir,
		Strict: *strict,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	for _, d := range res.Diagnostics {
		if d.Level == model.LevelInfo && !*showInfo {
			continue
		}
		printDiag(d)
	}

	fmt.Printf("lint done: %d rulesets, %d errors, %d warnings, %d info\n",
		res.RuleSets, res.ErrorCount, res.WarningCount, res.InfoCount)

	if res.Failed {
		return 1
	}
	return 0
}

func runBuild(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	inDir := fs.String("in", "./src", "directory containing source *.list files")
	outDir := fs.String("out", "./dist", "output directory")
	targetsCSV := fs.String("targets", "", "comma-separated target clients (default: "+strings.Join(emitter.AllTargets(), ",")+")")
	strict := fs.Bool("strict", false, "abort build on warnings")
	compileSRS := fs.Bool("compile-srs", false, "compile binary .srs files via sing-box CLI")
	singBoxBin := fs.String("sing-box-bin", "sing-box", "path to sing-box executable")
	workers := fs.Int("workers", 0, "worker count for concurrent .srs compilation (0 = GOMAXPROCS)")
	langRaw := fs.String("lang", "zh", "summary report language (zh, en, bilingual)")
	summaryMD := fs.String("summary-md", "", "extra Markdown summary path (appends when pointing to $GITHUB_STEP_SUMMARY)")
	includeTS := fs.Bool("include-timestamp", false, "include UTC timestamp in reports (off by default for reproducible builds)")
	clean := fs.Bool("clean", true, "clean existing target directories on atomic commit")
	_ = fs.Parse(args)

	lang, err := report.ParseLanguage(*langRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	var targets []string
	if strings.TrimSpace(*targetsCSV) != "" {
		targets = strings.Split(*targetsCSV, ",")
	}

	rep, err := compiler.Build(ctx, compiler.BuildOptions{
		InDir:            *inDir,
		OutDir:           *outDir,
		Targets:          targets,
		Strict:           *strict,
		CompileSRS:       *compileSRS,
		SingBoxBin:       *singBoxBin,
		Workers:          *workers,
		Clean:            *clean,
		IncludeTimestamp: *includeTS,
		SummaryLang:      lang,
		SummaryMD:        *summaryMD,
	})

	for _, d := range rep.Diagnostics {
		printDiag(d)
	}
	for _, rs := range rep.RuleSets {
		for _, d := range rs.Diagnostics {
			printDiag(d)
		}
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "build failed: %v\n", err)
		return 1
	}

	fmt.Printf("build succeeded: %d rulesets, %d -> %d rules, %d artifacts (pruned: %d, collapsed: %d, warnings: %d)\n",
		len(rep.RuleSets), rep.TotalInput, rep.TotalOutput, rep.TotalArtifacts, rep.PrunedTotal, rep.CollapsedIPs, rep.WarningCount)
	return 0
}

func printDiag(d model.Diagnostic) {
	loc := d.File
	if d.Line > 0 {
		loc = fmt.Sprintf("%s:%d", d.File, d.Line)
	}
	fmt.Fprintf(os.Stderr, "[%s] %s (%s): %s\n", d.Level, loc, d.Code, d.Message)
}
