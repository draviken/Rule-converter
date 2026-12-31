package emitter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"

	"github.com/draviken/Rule-converter/internal/model"
)

type EmitResult struct {
	Artifacts   []model.Artifact
	SRSJobs     []SRSJob
	Diagnostics []model.Diagnostic
}

type Emitter interface {
	Name() string
	Emit(ctx context.Context, rs *model.RuleSet, outRoot string) (EmitResult, error)
}

func writeArtifact(outRoot, absPath, client, variant, format string, data []byte) (model.Artifact, error) {
	if err := os.WriteFile(absPath, data, 0o644); err != nil {
		return model.Artifact{}, err
	}
	rel, err := filepath.Rel(outRoot, absPath)
	if err != nil {
		return model.Artifact{}, err
	}
	sum := sha256.Sum256(data)
	return model.Artifact{
		Client:  client,
		Variant: variant,
		Format:  format,
		Path:    filepath.ToSlash(rel),
		Bytes:   int64(len(data)),
		SHA256:  hex.EncodeToString(sum[:]),
	}, nil
}

func StatArtifact(outRoot, absPath, client, variant, format string) (model.Artifact, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return model.Artifact{}, err
	}
	rel, err := filepath.Rel(outRoot, absPath)
	if err != nil {
		return model.Artifact{}, err
	}
	sum := sha256.Sum256(data)
	return model.Artifact{
		Client:  client,
		Variant: variant,
		Format:  format,
		Path:    filepath.ToSlash(rel),
		Bytes:   int64(len(data)),
		SHA256:  hex.EncodeToString(sum[:]),
	}, nil
}
