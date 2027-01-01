// blood-cri is a narrow command-line binding to the official CRI v1 protobuf
// service. All scheduling, policy, identity, retries and reconciliation are
// deliberately outside this adapter, in the Blood caller.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gogo/protobuf/jsonpb"
	"github.com/gogo/protobuf/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

const (
	defaultEndpoint = "unix:///run/bloodk8s/containerd.sock"
	defaultLogRoot  = "/var/log/bloodk8s"
	maxInput        = 4 << 20
	maxLog          = 8 << 20
)

type operation struct {
	method   string
	request  proto.Message
	response proto.Message
}

// A new request/response is allocated per call.
func lookup(name string) (operation, bool) {
	const runtime = "/runtime.v1.RuntimeService/"
	const image = "/runtime.v1.ImageService/"
	ops := map[string]operation{
		"version":          {runtime + "Version", &cri.VersionRequest{}, &cri.VersionResponse{}},
		"status":           {runtime + "Status", &cri.StatusRequest{}, &cri.StatusResponse{}},
		"run-sandbox":      {runtime + "RunPodSandbox", &cri.RunPodSandboxRequest{}, &cri.RunPodSandboxResponse{}},
		"sandbox-status":   {runtime + "PodSandboxStatus", &cri.PodSandboxStatusRequest{}, &cri.PodSandboxStatusResponse{}},
		"list-sandboxes":   {runtime + "ListPodSandbox", &cri.ListPodSandboxRequest{}, &cri.ListPodSandboxResponse{}},
		"stop-sandbox":     {runtime + "StopPodSandbox", &cri.StopPodSandboxRequest{}, &cri.StopPodSandboxResponse{}},
		"remove-sandbox":   {runtime + "RemovePodSandbox", &cri.RemovePodSandboxRequest{}, &cri.RemovePodSandboxResponse{}},
		"pull-image":       {image + "PullImage", &cri.PullImageRequest{}, &cri.PullImageResponse{}},
		"image-status":     {image + "ImageStatus", &cri.ImageStatusRequest{}, &cri.ImageStatusResponse{}},
		"list-images":      {image + "ListImages", &cri.ListImagesRequest{}, &cri.ListImagesResponse{}},
		"create-container": {runtime + "CreateContainer", &cri.CreateContainerRequest{}, &cri.CreateContainerResponse{}},
		"start-container":  {runtime + "StartContainer", &cri.StartContainerRequest{}, &cri.StartContainerResponse{}},
		"container-status": {runtime + "ContainerStatus", &cri.ContainerStatusRequest{}, &cri.ContainerStatusResponse{}},
		"list-containers":  {runtime + "ListContainers", &cri.ListContainersRequest{}, &cri.ListContainersResponse{}},
		"stop-container":   {runtime + "StopContainer", &cri.StopContainerRequest{}, &cri.StopContainerResponse{}},
		"remove-container": {runtime + "RemoveContainer", &cri.RemoveContainerRequest{}, &cri.RemoveContainerResponse{}},
		"exec-sync":        {runtime + "ExecSync", &cri.ExecSyncRequest{}, &cri.ExecSyncResponse{}},
	}
	op, ok := ops[name]
	return op, ok
}

func socketPath(endpoint string) (string, error) {
	p, ok := strings.CutPrefix(endpoint, "unix://")
	if !ok || !filepath.IsAbs(p) || strings.ContainsRune(p, 0) || filepath.Clean(p) != p || p == "/" {
		return "", errors.New("endpoint must be a clean absolute unix:// socket path")
	}
	return p, nil
}

func readRequest(in io.Reader, m proto.Message) error {
	raw, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil {
		return err
	}
	if len(raw) > maxInput {
		return errors.New("request too large")
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	// Strictly one JSON object; jsonpb handles enum names and both spellings
	// of protobuf field names. Never silently discard unknown fields.
	if raw[0] != '{' || !json.Valid(raw) {
		return errors.New("request must be one JSON object")
	}
	return (&jsonpb.Unmarshaler{}).Unmarshal(bytes.NewReader(raw), m)
}

func marshalResponse(out io.Writer, m proto.Message) error {
	if err := (&jsonpb.Marshaler{EmitDefaults: true}).Marshal(out, m); err != nil {
		return err
	}
	_, err := io.WriteString(out, "\n")
	return err
}

// Decode the CRI log format. Each record is timestamp stream tag payload;
// partial (P) records do not add newlines and full (F) records do.
func decodeLog(r io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxLog+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxLog {
		return "", errors.New("CRI log exceeds adapter limit (8 MiB)")
	}
	var dst strings.Builder
	for len(raw) > 0 {
		line, rest, found := bytes.Cut(raw, []byte{'\n'})
		fields := bytes.SplitN(line, []byte{' '}, 4)
		if len(fields) != 4 {
			return "", errors.New("invalid CRI log record")
		}
		if _, err := time.Parse(time.RFC3339Nano, string(fields[0])); err != nil {
			return "", fmt.Errorf("invalid CRI log timestamp: %w", err)
		}
		if string(fields[1]) != "stdout" && string(fields[1]) != "stderr" {
			return "", errors.New("invalid CRI log stream")
		}
		tag := string(fields[2])
		// CRI permits colon-delimited tags: the leading tag is P or F.
		leading, _, _ := strings.Cut(tag, ":")
		if leading != "P" && leading != "F" {
			return "", errors.New("invalid CRI log tag")
		}
		dst.Write(fields[3])
		if leading == "F" && found {
			dst.WriteByte('\n')
		}
		raw = rest
		if !found {
			break
		}
	}
	return dst.String(), nil
}

func readLog(logRoot, logPath string) (string, error) {
	if !filepath.IsAbs(logRoot) || !filepath.IsAbs(logPath) {
		return "", errors.New("log root and runtime log path must be absolute")
	}
	rel, err := filepath.Rel(logRoot, logPath)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "", errors.New("runtime log path outside configured log root")
	}
	root, err := os.OpenRoot(logRoot)
	if err != nil {
		return "", err
	}
	defer root.Close()
	file, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("runtime log is not a regular file")
	}
	return decodeLog(file)
}

type dialUnix func(context.Context, string) (net.Conn, error)

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	return runWithDialer(ctx, args, in, out, func(c context.Context, sock string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "unix", sock)
	})
}
func runWithDialer(ctx context.Context, args []string, in io.Reader, out io.Writer, dial dialUnix) error {
	flags := flag.NewFlagSet("blood-cri", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	endpoint := flags.String("endpoint", defaultEndpoint, "CRI v1 Unix socket")
	requestFile := flags.String("request-file", "", "read the request from a file instead of stdin")
	logRoot := flags.String("log-root", defaultLogRoot, "allowed CRI log directory")
	timeout := flags.Duration("timeout", 5*time.Minute, "CRI request deadline")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 || *timeout <= 0 {
		return errors.New("usage: blood-cri [--endpoint unix:///path] [--log-root /path] [--timeout duration] [--request-file path] operation")
	}
	name := flags.Arg(0)
	op, ok := lookup(name)
	if name == "logs" {
		op, ok = lookup("container-status")
	}
	if !ok {
		return fmt.Errorf("unsupported operation %q", name)
	}
	sock, err := socketPath(*endpoint)
	if err != nil {
		return err
	}
	if *requestFile != "" {
		f, err := os.OpenFile(*requestFile, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("request file is not a regular file")
		}
		in = f
	}
	if err := readRequest(in, op.request); err != nil {
		return fmt.Errorf("request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	conn, err := grpc.NewClient("passthrough:///blood-cri", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(c context.Context, _ string) (net.Conn, error) {
			return dial(c, sock)
		}), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20)))
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.Invoke(ctx, op.method, op.request, op.response); err != nil {
		return fmt.Errorf("CRI %s: %w", name, err)
	}
	if name == "logs" {
		status := op.response.(*cri.ContainerStatusResponse).GetStatus()
		if status == nil || status.GetLogPath() == "" {
			return errors.New("CRI returned no container log path")
		}
		log, err := readLog(*logRoot, status.GetLogPath())
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(struct {
			Log string `json:"log"`
		}{log})
	}
	return marshalResponse(out, op.response)
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
