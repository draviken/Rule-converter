package emitter

import (
	"fmt"
	"strings"
)

type Options struct {
	CompileSRS bool
}

type emitterFactory func(opts Options) Emitter

var defaultOrder = []string{"sing-box", "surge", "shadowrocket"}

var registry = map[string]emitterFactory{
	"sing-box": func(opts Options) Emitter {
		return NewSingBoxEmitter(SingBoxOptions{
			CompileSRS: opts.CompileSRS,
		})
	},
	"surge": func(_ Options) Emitter {
		return NewSurgeEmitter()
	},
	"shadowrocket": func(_ Options) Emitter {
		return NewShadowrocketEmitter()
	},
}

func AllTargets() []string {
	out := make([]string, len(defaultOrder))
	copy(out, defaultOrder)
	return out
}

func BuildEmitters(targets []string, opts Options) ([]Emitter, error) {
	if len(targets) == 0 {
		targets = AllTargets()
	}
	seen := make(map[string]struct{}, len(targets))
	out := make([]Emitter, 0, len(targets))
	for _, raw := range targets {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		factory, ok := registry[name]
		if !ok {
			return nil, fmt.Errorf("unknown target %q (available: %s)", name, strings.Join(defaultOrder, ", "))
		}
		seen[name] = struct{}{}
		out = append(out, factory(opts))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid targets specified")
	}
	return out, nil
}
