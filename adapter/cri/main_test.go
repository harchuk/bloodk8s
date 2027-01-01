package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// Test-only stub for inspecting wire messages. No runtime state is simulated
// by the production binary and these are not container execution tests.
type wireServer struct {
	cri.UnimplementedRuntimeServiceServer
	cri.UnimplementedImageServiceServer
	requests chan *cri.RunPodSandboxRequest
	logPath  string
}

func (s *wireServer) RunPodSandbox(_ context.Context, r *cri.RunPodSandboxRequest) (*cri.RunPodSandboxResponse, error) {
	s.requests <- r
	return &cri.RunPodSandboxResponse{PodSandboxId: "wire-only"}, nil
}
func (s *wireServer) PullImage(_ context.Context, r *cri.PullImageRequest) (*cri.PullImageResponse, error) {
	if r.GetImage().GetImage() != "example/image:test" {
		return nil, status.Error(codes.InvalidArgument, "wrong image")
	}
	return &cri.PullImageResponse{ImageRef: "sha256:example"}, nil
}
func (s *wireServer) ContainerStatus(_ context.Context, r *cri.ContainerStatusRequest) (*cri.ContainerStatusResponse, error) {
	if r.GetContainerId() != "valid" {
		return nil, status.Error(codes.NotFound, "missing container")
	}
	return &cri.ContainerStatusResponse{Status: &cri.ContainerStatus{Id: "valid", State: cri.ContainerState_CONTAINER_RUNNING, CreatedAt: 123, LogPath: s.logPath}}, nil
}

func startWire(t *testing.T, root string) (string, *wireServer, dialUnix) {
	t.Helper()
	sock := filepath.Join(root, "cri.sock")
	l := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	wire := &wireServer{requests: make(chan *cri.RunPodSandboxRequest, 1), logPath: filepath.Join(root, "container.log")}
	cri.RegisterRuntimeServiceServer(g, wire)
	cri.RegisterImageServiceServer(g, wire)
	go g.Serve(l)
	t.Cleanup(func() { g.Stop(); l.Close() })
	d := func(ctx context.Context, requested string) (net.Conn, error) {
		if requested != sock {
			return nil, errors.New("incorrect Unix path")
		}
		return l.DialContext(ctx)
	}
	return "unix://" + sock, wire, d
}

func call(t *testing.T, endpoint, root, op, input string, dial dialUnix) (string, error) {
	t.Helper()
	var b bytes.Buffer
	err := runWithDialer(context.Background(), []string{"--endpoint", endpoint, "--log-root", root, "--timeout", "2s", op}, strings.NewReader(input), &b, dial)
	return b.String(), err
}
func TestWireRPC(t *testing.T) {
	root := t.TempDir()
	endpoint, wire, dial := startWire(t, root)
	out, err := call(t, endpoint, root, "run-sandbox", `{"config":{"metadata":{"name":"test","namespace":"default","uid":"uid-a","attempt":1},"dnsConfig":{"servers":["10.244.0.1"]},"linux":{"securityContext":{"namespaceOptions":{"network":"POD","pid":"CONTAINER"}}}}}`, dial)
	if err != nil || !strings.Contains(out, `"podSandboxId":"wire-only"`) {
		t.Fatalf("%s %v", out, err)
	}
	req := <-wire.requests
	if req.GetConfig().GetMetadata().GetUid() != "uid-a" || req.GetConfig().GetMetadata().GetAttempt() != 1 || req.GetConfig().GetDnsConfig().GetServers()[0] != "10.244.0.1" || req.GetConfig().GetLinux().GetSecurityContext().GetNamespaceOptions().GetPid() != cri.NamespaceMode_CONTAINER {
		t.Fatalf("request not preserved: %v", req)
	}
	out, err = call(t, endpoint, root, "pull-image", `{"image":{"image":"example/image:test"}}`, dial)
	if err != nil || !strings.Contains(out, `"imageRef":"sha256:example"`) {
		t.Fatalf("%s %v", out, err)
	}
	out, err = call(t, endpoint, root, "container-status", `{"containerId":"valid"}`, dial)
	if err != nil || !strings.Contains(out, `"state":"CONTAINER_RUNNING"`) || !strings.Contains(out, `"createdAt":"123"`) {
		t.Fatalf("%s %v", out, err)
	}
	out, err = call(t, endpoint, root, "container-status", `{"containerId":"missing"}`, dial)
	if err == nil || out != "" || !strings.Contains(err.Error(), "NotFound") {
		t.Fatalf("did not preserve runtime error: %s %v", out, err)
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	root := t.TempDir()
	endpoint, _, dial := startWire(t, root)
	for _, input := range []string{`[]`, `null`, `{}{}`, `{"typo":1}`, `{"config":`} {
		if out, err := call(t, endpoint, root, "run-sandbox", input, dial); err == nil || out != "" {
			t.Errorf("%q accepted: %s %v", input, out, err)
		}
	}
	for _, endpoint := range []string{"http://example.com", "unix://relative/path", "unix:///../tmp/abc"} {
		if out, err := call(t, endpoint, root, "status", "{}", dial); err == nil || out != "" {
			t.Errorf("%q accepted: %s %v", endpoint, out, err)
		}
	}
	if out, err := call(t, endpoint, root, "invented", "{}", dial); err == nil || out != "" {
		t.Errorf("invalid operation accepted: %s %v", out, err)
	}
}

func TestNoSocketIsFailure(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	err := run(ctx, []string{"--endpoint", "unix://" + filepath.Join(root, "missing.sock"), "status"}, strings.NewReader("{}"), &out)
	if err == nil || out.Len() != 0 {
		t.Fatalf("unavailable runtime reported as success: %v, %q", err, out.String())
	}
}

func TestLogs(t *testing.T) {
	root := t.TempDir()
	endpoint, wire, dial := startWire(t, root)
	input := "2025-01-01T00:00:00.123Z stdout P hel\n2025-01-01T00:00:01.123Z stdout F lo\n2025-01-01T00:00:02Z stderr F error\n"
	if err := os.WriteFile(wire.logPath, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := call(t, endpoint, root, "logs", `{"containerId":"valid"}`, dial)
	var got struct {
		Log string `json:"log"`
	}
	if err != nil || json.Unmarshal([]byte(out), &got) != nil || got.Log != "hello\nerror\n" {
		t.Fatalf("%s %v", out, err)
	}
	outside := filepath.Join(t.TempDir(), "outside.log")
	if err := os.WriteFile(outside, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	wire.logPath = outside
	if out, err := call(t, endpoint, root, "logs", `{"containerId":"valid"}`, dial); err == nil || out != "" {
		t.Fatal("read outside log root")
	}
}
func TestRejectLogSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("2025-01-01T00:00:00Z stdout F private\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "link.log")
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if _, err := readLog(root, path); err == nil {
		t.Fatal("symlink escape accepted")
	}
}
func TestMalformedLog(t *testing.T) {
	for _, input := range []string{"not CRI", "2025-01-01T00:00:00Z unknown F data\n", "2025-01-01T00:00:00Z stdout Q data\n"} {
		if _, err := decodeLog(strings.NewReader(input)); err == nil {
			t.Errorf("accepted malformed record %q", input)
		}
	}
}

func TestUnixSocketTransport(t *testing.T) {
	root := t.TempDir()
	sock := filepath.Join(root, "actual.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		if (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)) && os.Getenv("BLOOD_CRI_REQUIRE_UNIX_TESTS") != "1" {
			t.Skipf("host denied Unix sockets: %v (not a runtime E2E result)", err)
		}
		t.Fatal(err)
	}
	g := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(g, &wireServer{})
	go g.Serve(l)
	defer g.Stop()
	defer l.Close()
	var out bytes.Buffer
	if err := os.WriteFile(filepath.Join(root, "request.json"), []byte(`{"containerId":"valid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	err = run(context.Background(), []string{"--endpoint", "unix://" + sock, "--request-file", filepath.Join(root, "request.json"), "container-status"}, strings.NewReader("not JSON"), &out)
	if err != nil || !strings.Contains(out.String(), `"state":"CONTAINER_RUNNING"`) {
		t.Fatalf("%s %v", out.String(), err)
	}
}

func TestRequestFile(t *testing.T) {
	root := t.TempDir()
	endpoint, _, dial := startWire(t, root)
	path := filepath.Join(root, "request.json")
	if err := os.WriteFile(path, []byte(`{"containerId":"valid"}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := runWithDialer(context.Background(), []string{"--endpoint", endpoint, "--request-file", path, "container-status"}, strings.NewReader("ignored non-JSON stdin"), &out, dial)
	if err != nil || !strings.Contains(out.String(), `"state":"CONTAINER_RUNNING"`) {
		t.Fatalf("%s %v", out.String(), err)
	}
	if err := os.WriteFile(path, []byte(`{"unknown":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runWithDialer(context.Background(), []string{"--endpoint", endpoint, "--request-file", path, "container-status"}, strings.NewReader("ignored"), &out, dial); err == nil || out.Len() != 0 {
		t.Fatalf("malformed request file accepted: %s %v", out.String(), err)
	}
}

// A test-only server deliberately stalls; verify the real gRPC transport
// reports a deadline instead of claiming a successful empty response.
type stalledRuntime struct {
	cri.UnimplementedRuntimeServiceServer
	cancelled chan struct{}
}

func (s *stalledRuntime) Status(ctx context.Context, _ *cri.StatusRequest) (*cri.StatusResponse, error) {
	<-ctx.Done()
	close(s.cancelled)
	return nil, ctx.Err()
}

func TestRequestDeadlineCancelsStalledRuntime(t *testing.T) {
	l := bufconn.Listen(1 << 20)
	g := grpc.NewServer()
	s := &stalledRuntime{cancelled: make(chan struct{})}
	cri.RegisterRuntimeServiceServer(g, s)
	go g.Serve(l)
	defer func() { g.Stop(); l.Close() }()
	var out bytes.Buffer
	err := runWithDialer(context.Background(), []string{"--timeout", "200ms", "status"},
		strings.NewReader("{}"), &out, func(ctx context.Context, _ string) (net.Conn, error) {
			return l.DialContext(ctx)
		})
	if status.Code(err) != codes.DeadlineExceeded || out.Len() != 0 {
		t.Fatalf("stalled runtime did not report deadline: %v, %q", err, out.String())
	}
	select {
	case <-s.cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("runtime context was not cancelled")
	}
}

func TestContainerEnvironmentWireKeys(t *testing.T) {
	req := &cri.CreateContainerRequest{}
	if err := readRequest(strings.NewReader(`{"config":{"envs":[{"key":"FROM_CONFIG","value":"value"},{"key":"EMPTY","value":""}]}}`), req); err != nil {
		t.Fatal(err)
	}
	env := req.GetConfig().GetEnvs()
	if len(env) != 2 || env[0].GetKey() != "FROM_CONFIG" || env[0].GetValue() != "value" || env[1].GetKey() != "EMPTY" || env[1].GetValue() != "" {
		t.Fatalf("incorrect environment wire mapping: %v", env)
	}
	if err := readRequest(strings.NewReader(`{"config":{"envs":[{"name":"WRONG","value":"value"}]}}`), &cri.CreateContainerRequest{}); err == nil {
		t.Fatal("Kubernetes name accepted as CRI key")
	}
}
