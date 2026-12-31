package parser

import (
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var validNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

type SourceEntry struct {
	AbsPath   string
	RelPath   string
	Name      string
	RelOutDir string
}

func Discover(inDir string) ([]SourceEntry, error) {
	absRoot, err := filepath.Abs(inDir)
	if err != nil {
		return nil, fmt.Errorf("resolve input dir: %w", err)
	}

	var entries []SourceEntry
	seenOut := make(map[string]string) // 小写路径查重，避免在大小写不敏感文件系统上相互覆盖

	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != absRoot && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(filepath.Ext(d.Name()), ".list") {
			return nil
		}

		relOS, err := filepath.Rel(absRoot, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relOS)
		base := d.Name()
		name := base[:len(base)-len(filepath.Ext(base))]

		if !validNameRe.MatchString(name) {
			return fmt.Errorf("%s: invalid ruleset name %q (allowed: [A-Za-z0-9_-])", relSlash, name)
		}

		relDir := path.Dir(relSlash)
		var relOutDir string
		switch {
		case relDir == "." || relDir == "":
			relOutDir = name
		case strings.EqualFold(path.Base(relDir), name):
			// 父目录与文件名同名时折叠，防止输出成 Google/Google/
			relOutDir = relDir
		default:
			relOutDir = path.Join(relDir, name)
		}

		key := strings.ToLower(relOutDir)
		if prev, exists := seenOut[key]; exists {
			return fmt.Errorf("output directory collision %q between %q and %q", relOutDir, prev, relSlash)
		}
		seenOut[key] = relSlash

		entries = append(entries, SourceEntry{
			AbsPath:   p,
			RelPath:   relSlash,
			Name:      name,
			RelOutDir: relOutDir,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].RelPath < entries[j].RelPath
	})
	return entries, nil
}
