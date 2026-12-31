package version

import (
	"runtime/debug"
	"strings"
)

// 发布构建时通过 -ldflags "-X ..." 注入版本号，未注入时回退至模块构建信息。
var Version = "dev"

func String() string {
	if Version != "" && Version != "dev" {
		return strings.TrimPrefix(Version, "v")
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return "dev"
}
