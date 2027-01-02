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
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/gogo/protobuf/jsonpb"
	"github.com/gogo/protobuf/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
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
		"probe-exec":       {runtime + "ExecSync", &cri.ExecSyncRequest{}, &cri.ExecSyncResponse{}},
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

// Only the result classification crosses into the Blood probe state
// machine. Probe commands may emit credentials; never return their output.
func validateProbe(req *cri.ExecSyncRequest, deadline time.Duration) error {
	if req.GetContainerId() == "" || len(req.GetContainerId()) > 256 || req.GetTimeout() < 1 || req.GetTimeout() > 3 ||
		time.Duration(req.GetTimeout())*time.Second >= deadline || len(req.GetCmd()) < 1 || len(req.GetCmd()) > 32 || req.GetCmd()[0] == "" {
		return errors.New("invalid bounded probe request")
	}
	size := 0
	for _, arg := range req.GetCmd() {
		if len(arg) > 4096 || strings.ContainsRune(arg, 0) {
			return errors.New("invalid bounded probe argv")
		}
		size += len(arg)
		if size > 8192 {
			return errors.New("invalid bounded probe argv")
		}
	}
	return nil
}
func probeResult(out io.Writer, result string) error {
	return json.NewEncoder(out).Encode(struct {
		Result string `json:"result"`
	}{result})
}
func confirmedProbeTimeout(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	code := status.Code(err)
	// Pinned containerd wraps its own per-command timeout in the runtime
	// error. Only recognize that exact operation/error shape; transport
	// cancellation or unrelated errors are Unknown, not liveness failure.
	message := status.Convert(err).Message()
	return (code == codes.Unknown || code == codes.DeadlineExceeded) && strings.HasPrefix(message, "failed to exec in container: timeout ") &&
		strings.HasSuffix(message, ": context deadline exceeded")
}
func marshalResponse(out io.Writer, m proto.Message) error {
	if err := (&jsonpb.Marshaler{EmitDefaults: true}).Marshal(out, m); err != nil {
		return err
	}
	_, err := io.WriteString(out, "\n")
	return err
}

// Log options are local to this adapter; the request remains a normal CRI
// ContainerStatus RPC. Tail counts physical CRI records, as kubelet does.
type logOptions struct {
	tail       int64 // -1 selects the full current file; 0 selects nothing.
	timestamps bool
}

const timestampFormat = "2006-01-02T15:04:05.000000000Z07:00"

func decodeLog(r io.Reader) (string, error) {
	return decodeLogOptions(r, logOptions{tail: -1})
}
func decodeLogOptions(r io.Reader, opts logOptions) (string, error) {
	if opts.tail == 0 {
		return "", nil
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxLog+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxLog {
		return "", errors.New("CRI log exceeds adapter limit (8 MiB)")
	}
	return decodeLogBytes(raw, opts)
}
func decodeLogBytes(raw []byte, opts logOptions) (string, error) {
	if opts.tail < -1 {
		return "", errors.New("invalid log tail")
	}
	if opts.tail == 0 {
		return "", nil
	}
	if opts.tail > 0 {
		// Incomplete final file records are not counted as tail lines.
		skip := int64(bytes.Count(raw, []byte{'\n'})) - opts.tail
		for ; skip > 0; skip-- {
			n := bytes.IndexByte(raw, '\n')
			raw = raw[n+1:]
		}
	}
	var dst strings.Builder
	newLine := true
	remaining := opts.tail
	for len(raw) > 0 && remaining != 0 {
		line, rest, found := bytes.Cut(raw, []byte{'\n'})
		fields := bytes.SplitN(line, []byte{' '}, 4)
		if len(fields) != 4 {
			return "", errors.New("invalid CRI log record")
		}
		ts, err := time.Parse(time.RFC3339Nano, string(fields[0]))
		if err != nil {
			return "", errors.New("invalid CRI log timestamp")
		}
		if string(fields[1]) != "stdout" && string(fields[1]) != "stderr" {
			return "", errors.New("invalid CRI log stream")
		}
		leading, _, _ := strings.Cut(string(fields[2]), ":")
		if leading != "P" && leading != "F" {
			return "", errors.New("invalid CRI log tag")
		}
		prefix := ""
		if opts.timestamps && newLine {
			prefix = ts.Format(timestampFormat) + " "
		}
		newline := leading == "F" && found
		size := len(prefix) + len(fields[3])
		if newline {
			size++
		}
		if dst.Len()+size > maxLog {
			return "", errors.New("formatted CRI log exceeds adapter limit (8 MiB)")
		}
		dst.WriteString(prefix)
		dst.Write(fields[3])
		if newline {
			dst.WriteByte('\n')
		}
		// Do not insert timestamps into P/F fragments of a logical line.
		newLine = newline || len(fields[3]) == 0
		raw = rest
		if remaining > 0 {
			remaining--
		}
		if !found {
			break
		}
	}
	return dst.String(), nil
}

func readLog(logRoot, logPath string) (string, error) {
	return readLogOptions(logRoot, logPath, logOptions{tail: -1})
}
func readLogOptions(logRoot, logPath string, opts logOptions) (string, error) {
	if opts.tail < -1 {
		return "", errors.New("invalid log tail")
	}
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
	return readLogFile(file, opts)
}
func readLogFile(file *os.File, opts logOptions) (string, error) {
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("runtime log is not a regular file")
	}
	if opts.tail == 0 {
		return "", nil
	}
	if opts.tail > 0 && info.Size() > maxLog {
		// Snapshot at most the final 8 MiB. Drop the potential cut record
		// at its leading boundary, and refuse to silently return fewer
		// complete records if a requested tail cannot fit in this window.
		raw := make([]byte, maxLog)
		offset := info.Size() - maxLog
		if _, err := file.ReadAt(raw, offset); err != nil {
			return "", err
		}
		// If the preceding byte is a newline the entire suffix begins at
		// a real record boundary; otherwise discard its cut leading record.
		var preceding [1]byte
		if _, err := file.ReadAt(preceding[:], offset-1); err != nil {
			return "", err
		}
		if preceding[0] != '\n' {
			i := bytes.IndexByte(raw, '\n')
			if i < 0 {
				return "", errors.New("requested CRI log tail exceeds bounded window")
			}
			raw = raw[i+1:]
		}
		if int64(bytes.Count(raw, []byte{'\n'})) < opts.tail {
			return "", errors.New("requested CRI log tail exceeds bounded window")
		}
		return decodeLogBytes(raw, opts)
	}
	return decodeLogOptions(file, opts)
}

// Remote worker logs have a stricter derived path than legacy local reads.
// Every parent is opened with O_NOFOLLOW and checked before opening the
// next component; the final regular file must be owned and singly linked.
var workerPodUID = regexp.MustCompile(`^bloodk8s-[1-9][0-9]{0,19}$`)
var workerContainerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var workerContainerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

func workerLogAttempt(raw string) (uint64, bool) {
	v, err := strconv.ParseUint(raw, 10, 64)
	return v, err == nil && v <= 1000000 && strconv.FormatUint(v, 10) == raw
}
func workerLogScope(podUID, name, attempt string) bool {
	_, ok := workerLogAttempt(attempt)
	return workerPodUID.MatchString(podUID) && workerContainerName.MatchString(name) && ok
}
func checkWorkerLogFD(fd int, directory, private bool) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return errors.New("unsafe remote CRI log ownership")
	}
	if directory {
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || private && st.Mode&0077 != 0 {
			return errors.New("unsafe remote CRI log directory")
		}
	} else if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return errors.New("unsafe remote CRI log file")
	}
	return nil
}
func readWorkerLogOptions(logRoot, logPath, podUID, name, attempt string, opts logOptions) (string, error) {
	if !workerLogScope(podUID, name, attempt) || !filepath.IsAbs(logRoot) || filepath.Clean(logRoot) != logRoot {
		return "", errors.New("invalid remote CRI log scope")
	}
	fileName := name + "-" + attempt + ".log"
	if logPath != filepath.Join(logRoot, "worker", podUID, fileName) {
		return "", errors.New("remote CRI log path differs from assigned identity")
	}
	rootFD, err := syscall.Open(logRoot, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(rootFD)
	if err = checkWorkerLogFD(rootFD, true, false); err != nil {
		return "", err
	}
	workerFD, err := syscall.Openat(rootFD, "worker", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(workerFD)
	if err = checkWorkerLogFD(workerFD, true, true); err != nil {
		return "", err
	}
	podFD, err := syscall.Openat(workerFD, podUID, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(podFD)
	if err = checkWorkerLogFD(podFD, true, true); err != nil {
		return "", err
	}
	fd, err := syscall.Openat(podFD, fileName, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	if err = checkWorkerLogFD(fd, false, false); err != nil {
		syscall.Close(fd)
		return "", err
	}
	file := os.NewFile(uintptr(fd), "remote-cri-log")
	defer file.Close()
	log, err := readLogFile(file, opts)
	if err != nil {
		return "", err
	}
	if len(log) > 65536 {
		return "", errors.New("remote CRI log exceeds 64 KiB response limit")
	}
	return log, nil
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
	logTail := flags.Int64("log-tail", -1, "maximum final CRI log records")
	logTimestamps := flags.Bool("log-timestamps", false, "include CRI timestamps")
	logWorkerPod := flags.String("log-worker-pod-uid", "", "exact assigned worker Pod UID")
	logWorkerContainer := flags.String("log-worker-container", "", "exact assigned worker container name")
	logWorkerAttempt := flags.String("log-worker-attempt", "", "exact assigned worker container attempt")
	logRetainedTruncated := flags.Bool("log-retained-truncated", false, "retained raw frames are a bounded tail")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 || *timeout <= 0 {
		return errors.New("usage: blood-cri [--endpoint unix:///path] [--log-root /path] [--timeout duration] [--request-file path] operation")
	}
	name := flags.Arg(0)
	logFlag := false
	workerLog := false
	retainedFlag := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "log-tail" || f.Name == "log-timestamps" {
			logFlag = true
		}
		if strings.HasPrefix(f.Name, "log-worker-") {
			workerLog = true
			logFlag = true
		}
		if f.Name == "log-retained-truncated" {
			retainedFlag = true
			logFlag = true
		}
	})
	if *logTail < -1 || (name != "logs" && name != "decode-retained-log" && logFlag) ||
		(workerLog && (name != "logs" || !workerLogScope(*logWorkerPod, *logWorkerContainer, *logWorkerAttempt))) || (retainedFlag && name != "decode-retained-log") {
		return errors.New("invalid log options")
	}
	if name == "decode-retained-log" {
		// A narrow local codec over bounded raw CRI frames from the
		// root-private verified retention helper; no CRI socket or path.
		if *requestFile != "" {
			return errors.New("retained frames require private stdin")
		}
		raw, err := io.ReadAll(io.LimitReader(in, 65537))
		if err != nil {
			return err
		}
		if len(raw) > 65536 || (*logRetainedTruncated && (*logTail < 0 || (*logTail > 0 && int64(bytes.Count(raw, []byte{'\n'})) < *logTail))) {
			return errors.New("retained CRI log request exceeds exact available records")
		}
		log, err := decodeLogBytes(raw, logOptions{tail: *logTail, timestamps: *logTimestamps})
		if err != nil {
			return err
		}
		if len(log) > 65536 {
			return errors.New("retained CRI log exceeds 64 KiB response limit")
		}
		return encodeLogResponse(out, log)
	}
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
		if name == "create-container" {
			return errors.New("invalid CRI container creation request")
		}
		return fmt.Errorf("request: %w", err)
	}
	if name == "probe-exec" {
		if err := validateProbe(op.request.(*cri.ExecSyncRequest), *timeout); err != nil {
			return err
		}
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
		if name == "probe-exec" {
			if confirmedProbeTimeout(ctx, err) {
				return probeResult(out, "failure")
			}
			return errors.New("CRI probe observation unavailable")
		}
		if name == "create-container" || name == "start-container" {
			return fmt.Errorf("CRI %s failed", name)
		}
		return fmt.Errorf("CRI %s: %w", name, err)
	}
	if name == "probe-exec" {
		result := "failure"
		if op.response.(*cri.ExecSyncResponse).GetExitCode() == 0 {
			result = "success"
		}
		return probeResult(out, result)
	}
	if name == "logs" {
		status := op.response.(*cri.ContainerStatusResponse).GetStatus()
		if status == nil || status.GetLogPath() == "" {
			return errors.New("CRI returned no container log path")
		}
		var log string
		var err error
		if workerLog {
			attempt, _ := workerLogAttempt(*logWorkerAttempt)
			requested := op.request.(*cri.ContainerStatusRequest).GetContainerId()
			labels := status.GetLabels()
			meta := status.GetMetadata()
			if !workerContainerID.MatchString(requested) || status.GetId() != requested || meta == nil || meta.GetName() != *logWorkerContainer || uint64(meta.GetAttempt()) != attempt || labels["io.kubernetes.pod.uid"] != *logWorkerPod || labels["io.kubernetes.container.name"] != *logWorkerContainer || labels["bloodk8s.io/worker-managed"] != "true" {
				return errors.New("remote CRI log container identity mismatch")
			}
			log, err = readWorkerLogOptions(*logRoot, status.GetLogPath(), *logWorkerPod, *logWorkerContainer, *logWorkerAttempt, logOptions{tail: *logTail, timestamps: *logTimestamps})
		} else {
			log, err = readLogOptions(*logRoot, status.GetLogPath(), logOptions{tail: *logTail, timestamps: *logTimestamps})
		}
		if err != nil {
			return err
		}
		return encodeLogResponse(out, log)
	}
	return marshalResponse(out, op.response)
}

// JSON's default string encoder replaces malformed UTF-8 with the Unicode
// replacement character. The text-log contract must refuse invalid bytes,
// never manufacture a different successful log response.
func encodeLogResponse(out io.Writer, log string) error {
	if !utf8.ValidString(log) {
		return errors.New("CRI log is not valid UTF-8")
	}
	return json.NewEncoder(out).Encode(struct {
		Log string `json:"log"`
	}{log})
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
