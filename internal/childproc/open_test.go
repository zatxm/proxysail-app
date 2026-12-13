package childproc

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRejectNonWebTargets(t *testing.T) {
	for _, target := range []string{"", "-a", "https://", "file:///tmp/file", "https://user:secret@example.org", "shell:Downloads", "http://example.org/\x00"} {
		if OpenURL(target) == nil {
			t.Fatal("opened invalid web target")
		}
	}
	file := filepath.Join(t.TempDir(), "test.txt")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if OpenDirectory(file) == nil || OpenDirectory("-a") == nil {
		t.Fatal("opened non-directory")
	}
}
