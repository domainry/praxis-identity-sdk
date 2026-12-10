package securefile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReadRejectsSymlinksUnsafePermissionsAndUnsafeParent(t *testing.T) {
	directory := t.TempDir()
	private := filepath.Join(directory, "private-key")
	if err := os.WriteFile(private, []byte("private-material"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := Policy{Label: "test private key", Maximum: 64, Private: true}
	content, err := Read(private, policy)
	if err != nil || string(content) != "private-material" {
		t.Fatalf("content=%q err=%v", content, err)
	}
	clear(content)

	symlink := filepath.Join(directory, "private-key-link")
	if err := os.Symlink(private, symlink); err == nil {
		if _, err := Read(symlink, policy); err == nil {
			t.Fatal("symbolic link was accepted")
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(private, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(private, policy); err == nil {
		t.Fatal("world-readable private file was accepted")
	}
	if err := os.Chmod(private, 0o600); err != nil {
		t.Fatal(err)
	}
	unsafeParent := filepath.Join(directory, "unsafe")
	if err := os.Mkdir(unsafeParent, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafeParent, 0o777); err != nil {
		t.Fatal(err)
	}
	unsafeFile := filepath.Join(unsafeParent, "key")
	if err := os.WriteFile(unsafeFile, []byte("private-material"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(unsafeFile, policy); err == nil {
		t.Fatal("file in group/world-writable parent was accepted")
	}
}

func TestReadAllowsPublicTrustMaterialButEnforcesSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust-bundle")
	if err := os.WriteFile(path, []byte("public"), 0o644); err != nil {
		t.Fatal(err)
	}
	content, err := Read(path, Policy{Label: "test trust bundle", Maximum: 6})
	if err != nil || string(content) != "public" {
		t.Fatalf("content=%q err=%v", content, err)
	}
	if _, err := Read(path, Policy{Label: "test trust bundle", Maximum: 5}); err == nil {
		t.Fatal("oversized file was accepted")
	}
}
