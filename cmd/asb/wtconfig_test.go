package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeWtYAML(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ".asb"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".asb", "worktree.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWorktreeConfigComesFromTheWorktreeBeforeTheMainCheckout(t *testing.T) {
	root, wt := t.TempDir(), t.TempDir()
	writeWtYAML(t, root, "entry: from-root\ninit: root.sh\n")
	c, err := loadWtConfig(wt, root) // the worktree has none yet: the main checkout's file applies
	if err != nil || c.Entry != "from-root" {
		t.Fatalf("fallback: %+v %v", c, err)
	}
	writeWtYAML(t, wt, "entry: from-branch\n")
	c, err = loadWtConfig(wt, root)
	if err != nil || c.Entry != "from-branch" || c.Init != "" {
		t.Fatalf("a file committed on the branch must win as a whole, not be merged: %+v %v", c, err)
	}
	if c, err = loadWtConfig(t.TempDir(), t.TempDir()); err != nil || c.Entry != "" {
		t.Fatalf("no file anywhere is an empty config: %+v %v", c, err)
	}
	writeWtYAML(t, wt, "entry: [broken\n")
	if _, err := loadWtConfig(wt, root); err == nil || !strings.Contains(err.Error(), "worktree.yaml") {
		t.Errorf("a broken file must be reported with its path: %v", err)
	}
}
