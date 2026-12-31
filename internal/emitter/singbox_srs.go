package emitter

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/draviken/Rule-converter/internal/model"
)

type SRSJob struct {
	RelOutDir string
	Variant   string
	JSONPath  string
	SRSPath   string
}

func CompileSRSBatch(
	ctx context.Context,
	jobs []SRSJob,
	outRoot, singBoxBin string,
	workers int,
) (map[string][]model.Artifact, error) {
	if len(jobs) == 0 {
		return nil, nil
	}
	if singBoxBin == "" {
		singBoxBin = "sing-box"
	}
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers < 1 {
			workers = 1
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, workers)
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		results  = make(map[string][]model.Artifact)
	)

	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(j SRSJob) {
			defer wg.Done()
			defer func() { <-sem }()

			if ctx.Err() != nil {
				return
			}

			cmd := exec.CommandContext(ctx, singBoxBin, "rule-set", "compile", j.JSONPath, "-o", j.SRSPath)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				mu.Lock()
				if firstErr == nil {
					relJSON, _ := filepath.Rel(outRoot, j.JSONPath)
					firstErr = fmt.Errorf("sing-box compile %s: %w (%s)", filepath.ToSlash(relJSON), err, strings.TrimSpace(stderr.String()))
					cancel()
				}
				mu.Unlock()
				return
			}

			art, err := StatArtifact(outRoot, j.SRSPath, "sing-box", j.Variant, "srs")
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				mu.Unlock()
				return
			}

			mu.Lock()
			results[j.RelOutDir] = append(results[j.RelOutDir], art)
			mu.Unlock()
		}(job)
	}

	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}

	for k := range results {
		sort.Slice(results[k], func(i, j int) bool {
			return results[k][i].Path < results[k][j].Path
		})
	}
	return results, nil
}
