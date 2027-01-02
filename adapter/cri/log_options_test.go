package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogOptionsFraming(t *testing.T) {
	input := "2025-01-01T00:00:00.123Z stdout P hel\n2025-01-01T00:00:01.12Z stdout F lo\n2025-01-01T00:00:02+03:00 stderr F error\n"
	cases := []struct {
		tail       int64
		timestamps bool
		want       string
	}{
		{-1, false, "hello\nerror\n"},
		{0, false, ""},
		{0, true, ""},
		{1, false, "error\n"},
		{2, false, "lo\nerror\n"},
		{99, false, "hello\nerror\n"},
		{-1, true, "2025-01-01T00:00:00.123000000Z hello\n2025-01-01T00:00:02.000000000+03:00 error\n"},
		{2, true, "2025-01-01T00:00:01.120000000Z lo\n2025-01-01T00:00:02.000000000+03:00 error\n"},
	}
	for _, tc := range cases {
		got, err := decodeLogOptions(strings.NewReader(input), logOptions{tail: tc.tail, timestamps: tc.timestamps})
		if err != nil || got != tc.want {
			t.Errorf("tail=%d timestamps=%v got=%q want=%q error=%v", tc.tail, tc.timestamps, got, tc.want, err)
		}
	}
	incomplete := input + "2025-01-01T00:00:03Z stdout F incomplete"
	got, err := decodeLogOptions(strings.NewReader(incomplete), logOptions{tail: 1})
	if err != nil || got != "error\n" {
		t.Fatalf("tail must not count incomplete record: %q %v", got, err)
	}
	got, err = decodeLogOptions(strings.NewReader(incomplete), logOptions{tail: -1})
	if err != nil || got != "hello\nerror\nincomplete" {
		t.Fatalf("full incomplete final log: %q %v", got, err)
	}
}

func TestLargeLogTailBound(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "actual.log")
	raw := append([]byte("2025-01-01T00:00:00Z stdout F "), bytes.Repeat([]byte("x"), maxLog+128)...)
	raw = append(raw, []byte("\n2025-01-01T00:00:01Z stdout F one\n2025-01-01T00:00:02Z stderr F two\n")...)
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readLogOptions(root, p, logOptions{tail: 2, timestamps: true})
	if err != nil || got != "2025-01-01T00:00:01.000000000Z one\n2025-01-01T00:00:02.000000000Z two\n" {
		t.Fatalf("bounded suffix: %q %v", got, err)
	}
	for _, n := range []int64{-1, 3} {
		if got, err := readLogOptions(root, p, logOptions{tail: n}); err == nil || got != "" {
			t.Fatalf("oversized tail=%d succeeded: len=%d err=%v", n, len(got), err)
		}
	}
	if got, err := readLogOptions(root, p, logOptions{tail: 0}); err != nil || got != "" {
		t.Fatalf("zero tail: %q %v", got, err)
	}
	// Formatting a maximal input may enlarge it; enforce output cap too.
	record := "2025-01-01T00:00:00Z stdout F x\n"
	raw = bytes.Repeat([]byte(record), maxLog/len(record))
	if got, err := decodeLogOptions(bytes.NewReader(raw), logOptions{tail: -1, timestamps: true}); err == nil || got != "" {
		t.Fatalf("oversized timestamp output succeeded: len=%d err=%v", len(got), err)
	}
}

func TestLogFlagsRealCRIStatusWire(t *testing.T) {
	root := t.TempDir()
	endpoint, wire, dial := startWire(t, root)
	input := "2025-01-01T00:00:00Z stdout F one\n2025-01-01T00:00:01Z stderr F two\n"
	if err := os.WriteFile(wire.logPath, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	args := []string{"--endpoint", endpoint, "--log-root", root, "--log-tail", "1", "--log-timestamps", "logs"}
	err := runWithDialer(context.Background(), args, strings.NewReader(`{"containerId":"valid"}`), &out, dial)
	var got struct {
		Log string `json:"log"`
	}
	if err != nil || json.Unmarshal(out.Bytes(), &got) != nil || got.Log != "2025-01-01T00:00:01.000000000Z two\n" {
		t.Fatalf("wire response: %q %v", out.String(), err)
	}
	for _, bad := range [][]string{
		{"--log-tail", "-2", "logs"},
		{"--log-tail", "0", "status"},
		{"--log-timestamps=false", "status"},
	} {
		out.Reset()
		args := append([]string{"--endpoint", endpoint, "--log-root", root}, bad...)
		if err := runWithDialer(context.Background(), args, strings.NewReader("{}"), &out, dial); err == nil || out.Len() != 0 {
			t.Fatalf("invalid flags accepted: %v %q %v", bad, out.String(), err)
		}
	}
}

func TestLogWireRejectsInvalidUTF8WithoutSubstitution(t *testing.T) {
	root := t.TempDir()
	endpoint, wire, dial := startWire(t, root)
	args := []string{"--endpoint", endpoint, "--log-root", root, "logs"}
	prefix := []byte("2027-01-01T00:00:00Z stdout F ")
	for _, data := range [][]byte{{0xff, '\n'}, {0xc3, '\n'}} {
		if err := os.WriteFile(wire.logPath, append(append([]byte{}, prefix...), data...), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := runWithDialer(context.Background(), args, strings.NewReader(`{"containerId":"valid"}`), &out, dial); err == nil || out.Len() != 0 {
			t.Fatalf("invalid UTF-8 log replaced or accepted: bytes=%d error=%v", out.Len(), err)
		}
	}
	// A literal valid replacement-character rune is still preserved exactly.
	want := "Привет �\n"
	if err := os.WriteFile(wire.logPath, append(append([]byte{}, prefix...), []byte(want)...), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var got struct {
		Log string `json:"log"`
	}
	if err := runWithDialer(context.Background(), args, strings.NewReader(`{"containerId":"valid"}`), &out, dial); err != nil || json.Unmarshal(out.Bytes(), &got) != nil || got.Log != want {
		t.Fatal("valid Unicode log was not preserved")
	}
}

func TestRemoteWorkerLogExactPathAndPrivateInodes(t *testing.T) {
	root := t.TempDir()
	pod := filepath.Join(root, "worker", "bloodk8s-9")
	if err := os.MkdirAll(pod, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(pod, "main-2.log")
	raw := "2027-01-01T00:00:00Z stdout F actual line\n"
	if err := os.WriteFile(path, []byte(raw), 0644); err != nil {
		t.Fatal(err)
	}
	read := func(p string) (string, error) {
		return readWorkerLogOptions(root, p, "bloodk8s-9", "main", "2", logOptions{tail: -1})
	}
	if got, err := read(path); err != nil || got != "actual line\n" {
		t.Fatalf("exact private log: %q %v", got, err)
	}
	if _, err := read(filepath.Join(pod, "main-3.log")); err == nil {
		t.Fatal("wrong attempt path accepted")
	}
	alias := filepath.Join(pod, "other.log")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := read(path); err == nil {
		t.Fatal("hardlink accepted")
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(alias, path); err != nil {
		t.Fatal(err)
	}
	if _, err := read(path); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(alias, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pod, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := read(path); err == nil {
		t.Fatal("nonprivate Pod directory accepted")
	}
	if err := os.Chmod(pod, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("2027-01-01T00:00:00Z stdout F "+strings.Repeat("x", 65537)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := read(path); err == nil {
		t.Fatal("oversized remote log accepted")
	}
}

func TestDecodeRetainedFramesWithoutRuntime(t *testing.T) {
	raw := "2027-01-01T00:00:00.123Z stdout F first\n2027-01-01T00:00:01.456Z stderr F second\n"
	decode := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(context.Background(), append(args, "decode-retained-log"), strings.NewReader(raw), &out)
		if err != nil {
			return "", err
		}
		var reply struct {
			Log string `json:"log"`
		}
		err = json.Unmarshal(out.Bytes(), &reply)
		return reply.Log, err
	}
	if got, err := decode(); err != nil || got != "first\nsecond\n" {
		t.Fatalf("complete frames %q %v", got, err)
	}
	if got, err := decode("--log-retained-truncated", "--log-tail", "1", "--log-timestamps"); err != nil || !strings.Contains(got, "2027-01-01T00:00:01.456000000Z second") {
		t.Fatalf("exact retained tail %q %v", got, err)
	}
	for _, args := range [][]string{{"--log-retained-truncated"}, {"--log-retained-truncated", "--log-tail", "3"}, {"--log-worker-pod-uid", "bloodk8s-5"}} {
		if _, err := decode(args...); err == nil {
			t.Fatalf("unsafe retained option accepted: %v", args)
		}
	}
	if got, err := decode("--log-retained-truncated", "--log-tail", "0"); err != nil || got != "" {
		t.Fatalf("genuine empty tail %q %v", got, err)
	}
	var out bytes.Buffer
	invalid := append([]byte("2027-01-01T00:00:00Z stdout F "), 0xff, '\n')
	if err := run(context.Background(), []string{"decode-retained-log"}, bytes.NewReader(invalid), &out); err == nil || out.Len() != 0 {
		t.Fatal("invalid retained UTF-8 was replaced or accepted")
	}
}
