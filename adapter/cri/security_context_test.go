package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// This checks actual CRI protobuf transport for the native mapper's JSON;
// it is not a substitute for the real-container security-context E2E.
type securityWireServer struct {
	cri.UnimplementedRuntimeServiceServer
	requests chan *cri.CreateContainerRequest
}

func (s *securityWireServer) CreateContainer(_ context.Context, req *cri.CreateContainerRequest) (*cri.CreateContainerResponse, error) {
	s.requests <- req
	return &cri.CreateContainerResponse{ContainerId: "wire-only"}, nil
}
func TestSecurityContextCRIWire(t *testing.T) {
	root := t.TempDir()
	sock := filepath.Join(root, "cri.sock")
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	wire := &securityWireServer{requests: make(chan *cri.CreateContainerRequest, 1)}
	cri.RegisterRuntimeServiceServer(server, wire)
	go server.Serve(listener)
	t.Cleanup(func() { server.Stop(); listener.Close() })
	dial := func(ctx context.Context, requested string) (net.Conn, error) {
		if requested != sock {
			return nil, errors.New("incorrect Unix path")
		}
		return listener.DialContext(ctx)
	}
	payload := `{"podSandboxId":"pod","config":{"metadata":{"name":"secure"},"image":{"image":"busybox"},"linux":{"securityContext":{"namespaceOptions":{"network":"POD","pid":"CONTAINER","ipc":"POD"},"runAsUser":{"value":"20001"},"runAsGroup":{"value":"10002"},"privileged":false,"noNewPrivs":true,"readonlyRootfs":true,"capabilities":{"dropCapabilities":["ALL"]},"seccomp":{"profileType":"RuntimeDefault"}}}}}`
	out, err := call(t, "unix://"+sock, root, "create-container", payload, dial)
	if err != nil || !strings.Contains(out, `"containerId":"wire-only"`) {
		t.Fatalf("CRI request failed: %v", err)
	}
	sc := (<-wire.requests).GetConfig().GetLinux().GetSecurityContext()
	if sc == nil || sc.GetRunAsUser().GetValue() != 20001 || sc.GetRunAsGroup().GetValue() != 10002 ||
		sc.GetPrivileged() || !sc.GetNoNewPrivs() || !sc.GetReadonlyRootfs() ||
		sc.GetSeccomp() == nil || sc.GetSeccomp().GetProfileType() != cri.SecurityProfile_RuntimeDefault ||
		!reflect.DeepEqual(sc.GetCapabilities().GetDropCapabilities(), []string{"ALL"}) ||
		len(sc.GetCapabilities().GetAddCapabilities()) != 0 || len(sc.GetCapabilities().GetAddAmbientCapabilities()) != 0 ||
		sc.GetNamespaceOptions().GetNetwork() != cri.NamespaceMode_POD ||
		sc.GetNamespaceOptions().GetPid() != cri.NamespaceMode_CONTAINER ||
		sc.GetNamespaceOptions().GetIpc() != cri.NamespaceMode_POD {
		t.Fatal("restrictive runtime security fields not preserved on CRI wire")
	}
}
