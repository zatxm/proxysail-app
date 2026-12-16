package tunbridge

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestPortableWorker(t *testing.T) {
	original := portableWorkerSHA256
	t.Cleanup(func() { portableWorkerSHA256 = original })
	data := []byte("matching worker")
	portableWorkerSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	dir := t.TempDir()
	exe := filepath.Join(dir, "proxysail-core.exe")
	worker := filepath.Join(dir, "proxysail-tun-worker.exe")
	if _, _, err := brokerExecutable(exe); err == nil {
		t.Fatal("missing worker should not fall back to an installed copy")
	}
	if err := os.WriteFile(worker, data, 0600); err != nil {
		t.Fatal(err)
	}
	path, locked, err := brokerExecutable(exe)
	if err != nil {
		t.Fatal(err)
	}
	if path != worker || os.WriteFile(worker, nil, 0600) == nil {
		locked.Close()
		t.Fatal("expected a locked worker next to the portable backend")
	}
	if err = locked.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(worker, []byte("wrong worker"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = brokerExecutable(exe); err == nil {
		t.Fatal("mismatched worker accepted")
	}
}
