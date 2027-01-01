package main

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

type probeWire struct {
	cri.UnimplementedRuntimeServiceServer
	captured *cri.ExecSyncRequest
	exit     int32
	err      error
}

func (w *probeWire) ExecSync(_ context.Context, r *cri.ExecSyncRequest) (*cri.ExecSyncResponse, error) {
	w.captured = r
	if w.err != nil {
		return nil, w.err
	}
	return &cri.ExecSyncResponse{ExitCode: w.exit, Stdout: []byte("secret-output"), Stderr: []byte("secret-error")}, nil
}
func TestProbeExecSyncRealRPC(t *testing.T) {
	wire := &probeWire{}
	listener := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(srv, wire)
	go srv.Serve(listener)
	defer srv.Stop()
	defer listener.Close()
	dial := func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }
	endpoint := "unix://" + filepath.Join(t.TempDir(), "cri.sock")
	args := []string{"--endpoint", endpoint, "--timeout", "3s", "probe-exec"}
	input := `{"containerId":"actual-container-id","cmd":["sh","-c","test -f /tmp/ready"],"timeout":1}`
	for _, tc := range []struct {
		exit int32
		err  error
		want string
	}{
		{0, nil, "success"},
		{1, nil, "failure"},
		{0, status.Error(codes.DeadlineExceeded, "failed to exec in container: timeout 1s exceeded: context deadline exceeded"), "failure"},
		{0, status.Error(codes.DeadlineExceeded, "context deadline exceeded"), ""},
		{0, status.Error(codes.Unknown, "failed to exec in container: timeout 1s exceeded: context deadline exceeded"), "failure"},
		{0, status.Error(codes.Unavailable, "private runtime detail"), ""},
	} {
		wire.exit = tc.exit
		wire.err = tc.err
		var out bytes.Buffer
		err := runWithDialer(context.Background(), args, strings.NewReader(input), &out, dial)
		if tc.want == "" {
			if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "private runtime detail") {
				t.Fatalf("unknown observation leaked/classified: %q %v", out.String(), err)
			}
		} else if err != nil || out.String() != `{"result":"`+tc.want+`"}`+"\n" {
			t.Fatalf("result %q: %q %v", tc.want, out.String(), err)
		}
		if wire.captured == nil || wire.captured.ContainerId != "actual-container-id" || wire.captured.Timeout != 1 || strings.Join(wire.captured.Cmd, "|") != "sh|-c|test -f /tmp/ready" {
			t.Fatalf("invalid probe wire request: %v", wire.captured)
		}
	}
	for _, bad := range []string{
		`{"cmd":["true"],"timeout":1}`,
		`{"containerId":"x","cmd":[],"timeout":1}`,
		`{"containerId":"x","cmd":["true"],"timeout":0}`,
		`{"containerId":"x","cmd":["true"],"timeout":3}`,
		`{"containerId":"x","cmd":["bad\u0000"],"timeout":1}`,
	} {
		var out bytes.Buffer
		wire.captured = nil
		if err := runWithDialer(context.Background(), args, strings.NewReader(bad), &out, dial); err == nil || wire.captured != nil || out.Len() != 0 {
			t.Fatalf("invalid probe reached runtime: %q %v", bad, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	if confirmedProbeTimeout(ctx, status.Error(codes.DeadlineExceeded, "transport timeout")) {
		t.Fatal("transport timeout treated as confirmed probe failure")
	}
}
