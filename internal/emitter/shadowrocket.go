package emitter

import (
	"context"

	"github.com/draviken/Rule-converter/internal/model"
)

type ShadowrocketEmitter struct {
	dialect listDialect
}

func NewShadowrocketEmitter() *ShadowrocketEmitter {
	return &ShadowrocketEmitter{
		dialect: listDialect{clientName: "shadowrocket"},
	}
}

func (e *ShadowrocketEmitter) Name() string { return e.dialect.clientName }

func (e *ShadowrocketEmitter) Emit(_ context.Context, rs *model.RuleSet, outRoot string) (EmitResult, error) {
	return emitListSet(rs, outRoot, e.dialect)
}
