package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// validateLocalFilePath requires p to stay inside the program directory:
// empty is fine, relative paths must not escape via "..", and absolute paths
// must resolve under the current working directory. It is a lexical check
// only; symlinks are not resolved.
func validateLocalFilePath(field, p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s %q must stay inside the program directory", field, p)
		}
	}
	clean := filepath.Clean(p)
	if filepath.IsAbs(clean) {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("%s %q must stay inside the program directory", field, p)
		}
		rel, err := filepath.Rel(wd, clean)
		if err != nil || rel == "." || !filepath.IsLocal(rel) {
			return fmt.Errorf("%s %q must stay inside the program directory", field, p)
		}
		return nil
	}
	if clean == "." || !filepath.IsLocal(clean) {
		return fmt.Errorf("%s %q must stay inside the program directory", field, p)
	}
	return nil
}
