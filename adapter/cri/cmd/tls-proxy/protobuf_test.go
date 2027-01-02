package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func encodeProto(t *testing.T, kind, group string, obj runtime.Object) []byte {
	t.Helper()
	for _, route := range protoRoutes {
		if route.kind == kind && route.group == group {
			obj.GetObjectKind().SetGroupVersionKind(route.gvk())
			var out bytes.Buffer
			if err := protobufSerializer.Encode(obj, &out); err != nil {
				t.Fatal(err)
			}
			return out.Bytes()
		}
	}
	t.Fatal("unknown test route")
	return nil
}

func wrapUnknown(t *testing.T, unk runtime.Unknown) []byte {
	t.Helper()
	message, err := unk.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{'k', '8', 's', 0}, message...)
}

func bytesField(n protowire.Number, data []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, n, protowire.BytesType), data)
}

func varintField(n protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, n, protowire.VarintType), value)
}

func TestKubernetesProtobufOfficialRoundTrip(t *testing.T) {
	meta := metav1.ObjectMeta{Name: "probe", Namespace: "test"}
	pod := corev1.PodSpec{Containers: []corev1.Container{{
		Name: "probe", Image: "nginx:1.28-alpine",
		Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("125m")}},
		Env:       []corev1.EnvVar{{Name: "VALUE", Value: "hello"}},
	}}}
	template := corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "probe"}}, Spec: pod}
	cases := []struct {
		kind, group, path string
		obj               runtime.Object
	}{
		{"SelfSubjectAccessReview", "authorization.k8s.io", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: "test", Verb: "get", Resource: "pods", Subresource: "log"}}}},
		{"Namespace", "", "/api/v1/namespaces", &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "probe"}}},
		{"ConfigMap", "", "/api/v1/namespaces/test/configmaps", &corev1.ConfigMap{ObjectMeta: meta, Data: map[string]string{"a": "b"}, BinaryData: map[string][]byte{"raw": {0, 255}}}},
		{"Pod", "", "/api/v1/namespaces/test/pods", &corev1.Pod{ObjectMeta: meta, Spec: pod}},
		{"Secret", "", "/api/v1/namespaces/test/secrets", &corev1.Secret{ObjectMeta: meta, Type: corev1.SecretTypeOpaque, Data: map[string][]byte{"binary": {0, 255}, "empty": {}}, StringData: map[string]string{"key": "synthetic-private"}, Immutable: new(bool)}},
		{"Service", "", "/api/v1/namespaces/test/services", &corev1.Service{ObjectMeta: meta, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "probe"}, Ports: []corev1.ServicePort{{Port: 80}}}}},
		{"Deployment", "apps", "/apis/apps/v1/namespaces/test/deployments", &appsv1.Deployment{ObjectMeta: meta, Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "probe"}}, Template: template}}},
		{"ReplicaSet", "apps", "/apis/apps/v1/namespaces/test/replicasets", &appsv1.ReplicaSet{ObjectMeta: meta, Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "probe"}}, Template: template}}},
		{"DaemonSet", "apps", "/apis/apps/v1/namespaces/test/daemonsets", &appsv1.DaemonSet{ObjectMeta: meta, Spec: appsv1.DaemonSetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "probe"}}, Template: template}}},
		{"StatefulSet", "apps", "/apis/apps/v1/namespaces/test/statefulsets", &appsv1.StatefulSet{ObjectMeta: meta, Spec: appsv1.StatefulSetSpec{Replicas: new(int32), ServiceName: "peers", Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "probe"}}, Template: template}}},
		{"Job", "batch", "/apis/batch/v1/namespaces/test/jobs", &batchv1.Job{ObjectMeta: meta, Spec: batchv1.JobSpec{Template: template}}},
		{"CronJob", "batch", "/apis/batch/v1/namespaces/test/cronjobs", &batchv1.CronJob{ObjectMeta: meta, Spec: batchv1.CronJobSpec{Schedule: "0 0 1 1 *", JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: template}}}}},
		{"NetworkPolicy", "networking.k8s.io", "/apis/networking.k8s.io/v1/namespaces/test/networkpolicies", &networkingv1.NetworkPolicy{ObjectMeta: meta, Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "wire-probe"}}, PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}}}},
		{"Role", "rbac.authorization.k8s.io", "/apis/rbac.authorization.k8s.io/v1/namespaces/test/roles", &rbacv1.Role{ObjectMeta: meta, Rules: []rbacv1.PolicyRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, APIGroups: []string{""}}}}},
		{"RoleBinding", "rbac.authorization.k8s.io", "/apis/rbac.authorization.k8s.io/v1/namespaces/test/rolebindings", &rbacv1.RoleBinding{ObjectMeta: meta, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "probe"}, Subjects: []rbacv1.Subject{{Kind: "User", Name: "test"}}}},
		{"ClusterRole", "rbac.authorization.k8s.io", "/apis/rbac.authorization.k8s.io/v1/clusterroles", &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "probe"}, Rules: []rbacv1.PolicyRule{{Verbs: []string{"get"}, Resources: []string{"nodes"}, APIGroups: []string{""}}}}},
		{"ClusterRoleBinding", "rbac.authorization.k8s.io", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "probe"}, RoleRef: rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "probe"}, Subjects: []rbacv1.Subject{{Kind: "User", Name: "test"}}}},
	}
	for _, tt := range cases {
		t.Run(tt.kind, func(t *testing.T) {
			wire := encodeProto(t, tt.kind, tt.group, tt.obj)
			req := httptest.NewRequest(http.MethodPost, tt.path, bytes.NewReader(wire))
			data, err := translateProtobuf(req, wire, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			expected, _ := json.Marshal(tt.obj)
			if !bytes.Equal(expected, data) {
				t.Fatalf("official JSON representation changed\nwant %s\ngot %s", expected, data)
			}
		})
	}
}

func TestKubernetesProtobufStrictWireAndRoute(t *testing.T) {
	obj := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "probe"}, Data: map[string]string{"a": "b"}}
	good := encodeProto(t, "ConfigMap", "", obj)
	var original runtime.Unknown
	if err := original.Unmarshal(good[4:]); err != nil {
		t.Fatal(err)
	}
	withRaw := func(raw []byte) []byte {
		copy := original
		copy.Raw = raw
		return wrapUnknown(t, copy)
	}
	// Known ConfigMap metadata field 1 with an UNKNOWN field in ObjectMeta.
	nestedUnknown := withRaw(bytesField(1, append(bytesField(1, []byte("probe")), varintField(999, 1)...)))
	// Duplicate map "a" key should not be silently overwritten.
	entry := append(bytesField(1, []byte("a")), bytesField(2, []byte("first"))...)
	dupMap := withRaw(append(append(bytesField(1, bytesField(1, []byte("probe"))), bytesField(2, entry)...), bytesField(2, entry)...))
	unknownEnvelope := append(append([]byte(nil), good...), varintField(99, 1)...)
	unknownRoot := withRaw(append(append([]byte(nil), original.Raw...), varintField(999, 1)...))
	dupMeta := withRaw(append(append([]byte(nil), original.Raw...), bytesField(1, bytesField(1, []byte("duplicate")))...))
	badUTF8 := withRaw(bytesField(1, bytesField(1, []byte{0xff})))
	compressed := original
	compressed.ContentEncoding = "gzip"
	wrongContent := original
	wrongContent.ContentType = "application/json"
	for _, tt := range []struct {
		name, method, path string
		body               []byte
	}{
		{"bad magic", "POST", "/api/v1/namespaces/test/configmaps", append([]byte("x8s\x00"), good[4:]...)},
		{"malformed", "POST", "/api/v1/namespaces/test/configmaps", good[:len(good)-1]},
		{"unknown envelope", "POST", "/api/v1/namespaces/test/configmaps", unknownEnvelope},
		{"unknown nested", "POST", "/api/v1/namespaces/test/configmaps", nestedUnknown},
		{"unknown root", "POST", "/api/v1/namespaces/test/configmaps", unknownRoot},
		{"duplicate map", "POST", "/api/v1/namespaces/test/configmaps", dupMap},
		{"duplicate singular", "POST", "/api/v1/namespaces/test/configmaps", dupMeta},
		{"invalid utf8", "POST", "/api/v1/namespaces/test/configmaps", badUTF8},
		{"compressed envelope", "POST", "/api/v1/namespaces/test/configmaps", wrapUnknown(t, compressed)},
		{"wrong envelope media", "POST", "/api/v1/namespaces/test/configmaps", wrapUnknown(t, wrongContent)},
		{"kind mismatch", "POST", "/api/v1/namespaces/test/pods", good},
		{"unregistered route", "POST", "/api/v1/namespaces/test/persistentvolumeclaims", good},
		{"item write refused", "PUT", "/api/v1/namespaces/test/configmaps/probe", good},
		{"encoded path", "POST", "/api/v1/namespaces/test/config%6daps", good},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, bytes.NewReader(tt.body))
			if _, err := translateProtobuf(req, tt.body, 1<<20); err == nil {
				t.Fatal("ambiguous wire request accepted")
			}
		})
	}
	req := httptest.NewRequest("POST", "/api/v1/namespaces/test/configmaps", bytes.NewReader(good))
	if _, err := translateProtobuf(req, good, 12); err != errProtoBodyLimit {
		t.Fatalf("translated size limit: %v", err)
	}
}

func TestKubernetesProtobufTransportNoPartialForward(t *testing.T) {
	var calls atomic.Int32
	p, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer synthetic-test-token" || r.URL.RawQuery != "fieldManager=kubectl-create" {
			t.Error("wire rewrite changed credential/query or left protobuf content type")
			http.Error(w, "bad", 400)
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || int64(len(b)) != r.ContentLength {
			t.Error("invalid translated request framing")
		}
		var object map[string]any
		if json.Unmarshal(b, &object) != nil || object["kind"] != "ConfigMap" || object["apiVersion"] != "v1" {
			t.Error("invalid translated object")
		}
		w.WriteHeader(201)
	}, defaultLimits, nil)
	wire := encodeProto(t, "ConfigMap", "", &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "probe"}, Data: map[string]string{"value": "abc"}})
	request := func(path string, body []byte, media string) *http.Request {
		req, _ := http.NewRequest("POST", p.URL+path+"?fieldManager=kubectl-create", bytes.NewReader(body))
		req.Header.Set("Content-Type", media)
		req.Header.Set("Authorization", "Bearer synthetic-test-token")
		return req
	}
	doStatus(t, client, request("/api/v1/namespaces/test/configmaps", wire, runtime.ContentTypeProtobuf), 201)
	for _, bad := range [][]byte{nil, wire[:3], append(append([]byte(nil), wire...), varintField(999, 1)...)} {
		doStatus(t, client, request("/api/v1/namespaces/test/configmaps", bad, runtime.ContentTypeProtobuf), 400)
	}
	doStatus(t, client, request("/api/v1/namespaces/test/persistentvolumeclaims", wire, runtime.ContentTypeProtobuf), 415)
	doStatus(t, client, request("/api/v1/namespaces/test/configmaps", wire, runtime.ContentTypeProtobuf+";foo=bar"), 415)
	ambiguous := request("/api/v1/namespaces/test/configmaps", wire, runtime.ContentTypeProtobuf)
	ambiguous.Header.Add("Content-Type", "application/json")
	doStatus(t, client, ambiguous, 415)
	if calls.Load() != 1 {
		t.Fatal("rejected wire request reached native API")
	}
}

func TestKubernetesProtobufTranslatedExpansion(t *testing.T) {
	limits := defaultLimits
	limits.bodyBytes = 512
	var calls atomic.Int32
	p, client := testProxy(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(201) }, limits, nil)
	obj := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "probe"}, BinaryData: map[string][]byte{"raw": bytes.Repeat([]byte{0xaa}, 340)}}
	wire := encodeProto(t, "ConfigMap", "", obj)
	j, _ := json.Marshal(obj)
	if int64(len(wire)) > limits.bodyBytes || int64(len(j)) <= limits.bodyBytes {
		t.Fatalf("fixture sizes wire=%d JSON=%d", len(wire), len(j))
	}
	req, _ := http.NewRequest("POST", p.URL+"/api/v1/namespaces/test/configmaps", bytes.NewReader(wire))
	req.Header.Set("Content-Type", runtime.ContentTypeProtobuf)
	result := doStatus(t, client, req, 413)
	if !strings.Contains(result, "Translated JSON") || calls.Load() != 0 {
		t.Fatal("expanded JSON escaped request cap")
	}
}

// Fuzz only the decoder with bounded input; no network or native resources.
func FuzzKubernetesProtobufDecoder(f *testing.F) {
	obj := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "seed"}, Data: map[string]string{"key": "value"}}
	obj.GetObjectKind().SetGroupVersionKind(protoRoutes[2].gvk())
	var wire bytes.Buffer
	if err := protobufSerializer.Encode(obj, &wire); err != nil {
		f.Fatal(err)
	}
	f.Add(wire.Bytes())
	f.Add([]byte{'k', '8', 's', 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 1<<20 {
			return
		}
		req := httptest.NewRequest("POST", "/api/v1/namespaces/test/configmaps", bytes.NewReader(body))
		result, err := translateProtobuf(req, body, 1<<20)
		if err == nil {
			var got map[string]any
			if json.Unmarshal(result, &got) != nil || got["apiVersion"] != "v1" || got["kind"] != "ConfigMap" || len(result) > 1<<20 {
				t.Fatal("accepted body is not a bounded typed JSON request")
			}
		}
	})
}

func TestKubernetesProtobufNetworkPolicyEgressRoundTrip(t *testing.T) {
	protocol := corev1.ProtocolTCP
	port := intstr.FromInt32(443)
	obj := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "egress-probe", Namespace: "test"}, Spec: networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "wire-probe"}}, PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		Egress: []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "destination"}}}}, Ports: []networkingv1.NetworkPolicyPort{{Protocol: &protocol, Port: &port}}}},
	}}
	wire := encodeProto(t, "NetworkPolicy", "networking.k8s.io", obj)
	req := httptest.NewRequest(http.MethodPost, "/apis/networking.k8s.io/v1/namespaces/test/networkpolicies", bytes.NewReader(wire))
	got, err := translateProtobuf(req, wire, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(obj)
	if !bytes.Equal(got, want) {
		t.Fatalf("official egress JSON changed: %s", got)
	}
}

// Exact scope even before native admission: a typed request may not switch
// namespaced Role and ClusterRole collection paths.
func TestKubernetesProtobufClusterRBACScope(t *testing.T) {
	for _, path := range []string{
		"/apis/authorization.k8s.io/v1/namespaces/test/selfsubjectaccessreviews",
		"/apis/rbac.authorization.k8s.io/v1/namespaces/test/clusterroles",
		"/apis/rbac.authorization.k8s.io/v1/namespaces/test/clusterrolebindings",
		"/apis/rbac.authorization.k8s.io/v1/roles",
		"/apis/rbac.authorization.k8s.io/v1/rolebindings",
		"/apis/apps/v1/clusterroles",
		"/apis/rbac.authorization.k8s.io/v1/clusterroles/probe",
	} {
		if _, ok := matchProtoRoute(httptest.NewRequest(http.MethodPost, path, nil)); ok {
			t.Fatalf("accepted invalid RBAC scope: %s", path)
		}
	}
}
