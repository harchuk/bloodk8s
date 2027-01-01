package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// Real CRI protobuf wire acceptance and sanitized runtime error. Values are
// synthetic, never record request fields in test failure output.
type secretEnvWireServer struct {
	cri.UnimplementedRuntimeServiceServer
	requests chan *cri.CreateContainerRequest
}

func (s *secretEnvWireServer) CreateContainer(_ context.Context, r *cri.CreateContainerRequest) (*cri.CreateContainerResponse, error) {
	s.requests <- r
	if r.GetConfig().GetMetadata().GetName() == "fail" {
		return nil, status.Error(codes.InvalidArgument, "runtime rejected synthetic-private-value")
	}
	return &cri.CreateContainerResponse{ContainerId: "wire-env"}, nil
}

func TestSecretEnvWireAndRedactedErrors(t *testing.T) {
	root := t.TempDir()
	sock := filepath.Join(root, "cri.sock")
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	wire := &secretEnvWireServer{requests: make(chan *cri.CreateContainerRequest, 2)}
	cri.RegisterRuntimeServiceServer(server, wire)
	go server.Serve(listener)
	t.Cleanup(func() { server.Stop(); listener.Close() })
	dial := func(ctx context.Context, requested string) (net.Conn, error) {
		if requested != sock {
			return nil, errors.New("incorrect Unix path")
		}
		return listener.DialContext(ctx)
	}
	payload := `{"podSandboxId":"probe","config":{"metadata":{"name":"ok"},"image":{"image":"busybox"},"envs":[{"key":"PRIVATE","value":"synthetic-private-value"},{"key":"EMPTY","value":""}]}}`
	out, err := call(t, "unix://"+sock, root, "create-container", payload, dial)
	if err != nil || !strings.Contains(out, `"containerId":"wire-env"`) {
		t.Fatal("container create wire failed")
	}
	env := (<-wire.requests).GetConfig().GetEnvs()
	if len(env) != 2 || env[0].GetKey() != "PRIVATE" || env[0].GetValue() != "synthetic-private-value" || env[1].GetKey() != "EMPTY" || env[1].GetValue() != "" {
		t.Fatal("private/empty environment values not preserved over actual CRI protobuf")
	}
	out, err = call(t, "unix://"+sock, root, "create-container", strings.Replace(payload, `"name":"ok"`, `"name":"fail"`, 1), dial)
	if err == nil || out != "" || strings.Contains(err.Error(), "synthetic-private-value") || err.Error() != "CRI create-container failed" {
		t.Fatal("runtime error was not sanitized")
	}
	<-wire.requests
}
