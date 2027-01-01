package main

import (
	"bytes"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
	"testing"
)

// Verify JSON field spelling and enum at the actual protobuf boundary;
// the separate disposable runtime E2E checks real mount behavior.
func TestLocalVolumeCRIMountWire(t *testing.T) {
	payload := []byte(`{"podSandboxId":"sandbox","config":{"metadata":{"name":"app"},"mounts":[{"hostPath":"/var/lib/bloodk8s/volumes/token/data","containerPath":"/mnt/data","readonly":true,"propagation":"PROPAGATION_PRIVATE"}]}}`)
	var request cri.CreateContainerRequest
	if err := readRequest(bytes.NewReader(payload), &request); err != nil {
		t.Fatal(err)
	}
	mounts := request.GetConfig().GetMounts()
	if len(mounts) != 1 || !mounts[0].GetReadonly() || mounts[0].GetHostPath() != "/var/lib/bloodk8s/volumes/token/data" || mounts[0].GetContainerPath() != "/mnt/data" || mounts[0].GetPropagation() != cri.MountPropagation_PROPAGATION_PRIVATE {
		t.Fatal("CRI mount request fields changed at JSON/protobuf boundary")
	}
}
