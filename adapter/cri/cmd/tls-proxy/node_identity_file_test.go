package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestNodeIdentityPrivateReadRejectsUnsafeFiles(t *testing.T) {
	root := t.TempDir()
	valid := filepath.Join(root, "key")
	want := strings.Repeat("a", 64) + "\n"
	if err := os.WriteFile(valid, []byte(want), 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := privateFile(valid, 65); err != nil || string(raw) != want {
		t.Fatal("valid owner-only key refused")
	}
	link := filepath.Join(root, "link")
	if err := os.Link(valid, link); err != nil {
		t.Fatal(err)
	}
	if _, err := privateFile(valid, 65); err == nil {
		t.Fatal("hardlinked credential accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	if _, err := privateFile(link, 65); err == nil {
		t.Fatal("symlinked credential accepted")
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := privateFile(fifo, 65); err == nil {
		t.Fatal("FIFO credential accepted")
	}
	if err := os.Chmod(valid, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := privateFile(valid, 65); err == nil {
		t.Fatal("world-readable credential accepted")
	}
	if err := os.Chmod(valid, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(valid, []byte(strings.Repeat("x", 66)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := privateFile(valid, 65); err == nil {
		t.Fatal("oversized credential accepted")
	}
	if err := os.WriteFile(valid, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := privateFile(valid, 65); err == nil {
		t.Fatal("empty credential accepted")
	}
}
