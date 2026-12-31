package emitter

import (
	"context"

	"github.com/draviken/Rule-converter/internal/model"
)

type SurgeEmitter struct {
	dialect listDialect
}

func NewSurgeEmitter() *SurgeEmitter {
	return &SurgeEmitter{
		dialect: listDialect{clientName: "surge"},
	}
}

func (e *SurgeEmitter) Name() string { return e.dialect.clientName }

func (e *SurgeEmitter) Emit(_ context.Context, rs *model.RuleSet, outRoot string) (EmitResult, error) {
	return emitListSet(rs, outRoot, e.dialect)
}
