// Kubernetes protobuf request transport. Only the exact built-in collection
// create routes below translate to JSON; Blood remains the authoritative
// admission, authorization, storage and reconciliation implementation.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"math"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kubeproto "k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
)

// Generated from checksum-verified k8s.io/api and apimachinery v0.37.4 via
// scripts/generate-protobuf-schema.sh. Official descriptors avoid a guessed
// or lossy reflection schema. Kubernetes' generated unmarshalers alone skip
// unknown fields; this preflight rejects them at every nested wire level.
//
//go:embed kubernetes-protobuf.pb
var kubernetesWireDescriptors []byte

type protoRoute struct {
	group, kind, resource string
	desc                  protoreflect.FullName
	object                runtime.Object
}

// No Kubernetes server, controller, storage or defaults are imported.
var protoRoutes = []protoRoute{
	{"authorization.k8s.io", "SelfSubjectAccessReview", "selfsubjectaccessreviews", "k8s.io.api.authorization.v1.SelfSubjectAccessReview", &authorizationv1.SelfSubjectAccessReview{}},
	{"", "Namespace", "namespaces", "k8s.io.api.core.v1.Namespace", &corev1.Namespace{}},
	{"", "Pod", "pods", "k8s.io.api.core.v1.Pod", &corev1.Pod{}},
	{"", "ConfigMap", "configmaps", "k8s.io.api.core.v1.ConfigMap", &corev1.ConfigMap{}},
	// The native API owns the authenticated encrypted storage gate.
	{"", "Secret", "secrets", "k8s.io.api.core.v1.Secret", &corev1.Secret{}},
	{"", "Service", "services", "k8s.io.api.core.v1.Service", &corev1.Service{}},
	{"apps", "Deployment", "deployments", "k8s.io.api.apps.v1.Deployment", &appsv1.Deployment{}},
	{"apps", "ReplicaSet", "replicasets", "k8s.io.api.apps.v1.ReplicaSet", &appsv1.ReplicaSet{}},
	{"apps", "DaemonSet", "daemonsets", "k8s.io.api.apps.v1.DaemonSet", &appsv1.DaemonSet{}},
	{"apps", "StatefulSet", "statefulsets", "k8s.io.api.apps.v1.StatefulSet", &appsv1.StatefulSet{}},
	{"batch", "Job", "jobs", "k8s.io.api.batch.v1.Job", &batchv1.Job{}},
	{"batch", "CronJob", "cronjobs", "k8s.io.api.batch.v1.CronJob", &batchv1.CronJob{}},
	// The native API owns the guarded-network runtime and authorization gates.
	{"networking.k8s.io", "NetworkPolicy", "networkpolicies", "k8s.io.api.networking.v1.NetworkPolicy", &networkingv1.NetworkPolicy{}},
	{"rbac.authorization.k8s.io", "Role", "roles", "k8s.io.api.rbac.v1.Role", &rbacv1.Role{}},
	{"rbac.authorization.k8s.io", "RoleBinding", "rolebindings", "k8s.io.api.rbac.v1.RoleBinding", &rbacv1.RoleBinding{}},
	{"rbac.authorization.k8s.io", "ClusterRole", "clusterroles", "k8s.io.api.rbac.v1.ClusterRole", &rbacv1.ClusterRole{}},
	{"rbac.authorization.k8s.io", "ClusterRoleBinding", "clusterrolebindings", "k8s.io.api.rbac.v1.ClusterRoleBinding", &rbacv1.ClusterRoleBinding{}},
}

func (r protoRoute) gvk() schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: r.group, Version: "v1", Kind: r.kind}
}

func descriptorRegistry() *protoregistry.Files {
	fds := &descriptorpb.FileDescriptorSet{}
	if err := proto.Unmarshal(kubernetesWireDescriptors, fds); err != nil {
		panic("invalid embedded Kubernetes protobuf descriptors")
	}
	files, err := protodesc.NewFiles(fds)
	if err != nil {
		panic("unresolvable embedded Kubernetes protobuf descriptors: " + err.Error())
	}
	return files
}

var wireFiles = descriptorRegistry()
var envelopeDescriptor = mustMessage("k8s.io.apimachinery.pkg.runtime.Unknown")
var protobufSerializer = newProtobufSerializer()

func mustMessage(name protoreflect.FullName) protoreflect.MessageDescriptor {
	d, err := wireFiles.FindDescriptorByName(name)
	if err != nil {
		panic("missing embedded Kubernetes protobuf descriptor: " + string(name))
	}
	m, ok := d.(protoreflect.MessageDescriptor)
	if !ok {
		panic("invalid embedded Kubernetes protobuf message descriptor")
	}
	return m
}

func newProtobufSerializer() *kubeproto.Serializer {
	scheme := runtime.NewScheme()
	for _, r := range protoRoutes {
		_ = mustMessage(r.desc)
		scheme.AddKnownTypeWithName(r.gvk(), r.object)
	}
	return kubeproto.NewSerializer(scheme, scheme)
}

func matchProtoRoute(req *http.Request) (protoRoute, bool) {
	if req.Method != http.MethodPost || (req.URL.RawPath != "" && req.URL.RawPath != req.URL.Path) {
		return protoRoute{}, false
	}
	p := strings.Split(strings.TrimPrefix(req.URL.Path, "/"), "/")
	var g, resource string
	switch {
	case len(p) == 3 && p[0] == "api" && p[1] == "v1" && p[2] == "namespaces":
		resource = p[2]
	case len(p) == 5 && p[0] == "api" && p[1] == "v1" && p[2] == "namespaces" && p[3] != "":
		resource = p[4]
	case len(p) == 4 && p[0] == "apis" && p[1] == "authorization.k8s.io" && p[2] == "v1" && p[3] == "selfsubjectaccessreviews":
		g, resource = p[1], p[3]
	case len(p) == 4 && p[0] == "apis" && p[1] == "rbac.authorization.k8s.io" && p[2] == "v1" && (p[3] == "clusterroles" || p[3] == "clusterrolebindings"):
		g, resource = p[1], p[3]
	case len(p) == 6 && p[0] == "apis" && p[1] != "" && p[2] == "v1" && p[3] == "namespaces" && p[4] != "":
		g, resource = p[1], p[5]
	default:
		return protoRoute{}, false
	}
	for _, r := range protoRoutes {
		clusterScoped := r.kind == "ClusterRole" || r.kind == "ClusterRoleBinding" || r.kind == "SelfSubjectAccessReview"
		if r.group == g && r.resource == resource && (r.kind != "Namespace" || len(p) == 3) && (!clusterScoped || len(p) == 4) {
			return r, true
		}
	}
	return protoRoute{}, false
}

var errBadWire = errors.New("Malformed, duplicate, or unsupported Kubernetes protobuf wire field")
var errWireLimit = errors.New("Kubernetes protobuf message exceeds structural limits")
var errUnsupportedProto = errors.New("Kubernetes protobuf is supported only for registered built-in collection creates")
var errProtoBodyLimit = errors.New("Translated JSON request body exceeds limit")

func expectedWire(k protoreflect.Kind) protowire.Type {
	switch k {
	case protoreflect.BoolKind, protoreflect.EnumKind, protoreflect.Int32Kind,
		protoreflect.Sint32Kind, protoreflect.Uint32Kind, protoreflect.Int64Kind,
		protoreflect.Sint64Kind, protoreflect.Uint64Kind:
		return protowire.VarintType
	case protoreflect.Fixed32Kind, protoreflect.Sfixed32Kind, protoreflect.FloatKind:
		return protowire.Fixed32Type
	case protoreflect.Fixed64Kind, protoreflect.Sfixed64Kind, protoreflect.DoubleKind:
		return protowire.Fixed64Type
	case protoreflect.StringKind, protoreflect.BytesKind, protoreflect.MessageKind:
		return protowire.BytesType
	default:
		return -1
	}
}

func checkVarint(field protoreflect.FieldDescriptor, value uint64) bool {
	switch field.Kind() {
	case protoreflect.BoolKind:
		return value <= 1
	case protoreflect.Uint32Kind, protoreflect.Sint32Kind:
		return value <= math.MaxUint32
	case protoreflect.Int32Kind:
		return value <= math.MaxInt32 || value >= math.MaxUint64-math.MaxInt32
	case protoreflect.EnumKind:
		return (value <= math.MaxInt32 || value >= math.MaxUint64-math.MaxInt32) && field.Enum().Values().ByNumber(protoreflect.EnumNumber(int32(value))) != nil
	default:
		return true
	}
}

// Strict protobuf preflight: bounded recursion and field visits, exact type
// checking, no unknown fields/groups, repeated singular fields, ambiguous
// duplicate map keys, numeric truncation or invalid UTF-8.
func validateWire(data []byte, descriptor protoreflect.MessageDescriptor, depth int, remaining *int) error {
	if depth > 48 {
		return errWireLimit
	}
	seen := make(map[protowire.Number]bool)
	mapKeys := make(map[protowire.Number]map[string]bool)
	for len(data) != 0 {
		*remaining--
		if *remaining < 0 {
			return errWireLimit
		}
		num, typ, n := protowire.ConsumeTag(data)
		if n < 0 || !num.IsValid() {
			return errBadWire
		}
		data = data[n:]
		field := descriptor.Fields().ByNumber(protoreflect.FieldNumber(num))
		if field == nil || (!field.IsList() && !field.IsMap() && seen[num]) {
			return errBadWire
		}
		seen[num] = true
		want := expectedWire(field.Kind())
		if typ != want {
			// Accept only schema-declared packed scalar collections. No
			// arbitrary packed interpretation or opaque nested messages.
			if typ == protowire.BytesType && field.IsList() && field.IsPacked() && want != protowire.BytesType {
				packed, size := protowire.ConsumeBytes(data)
				if size < 0 {
					return errBadWire
				}
				for len(packed) > 0 {
					*remaining--
					if *remaining < 0 {
						return errWireLimit
					}
					var size int
					switch want {
					case protowire.VarintType:
						value, count := protowire.ConsumeVarint(packed)
						if count < 0 || !checkVarint(field, value) {
							return errBadWire
						}
						size = count
					case protowire.Fixed32Type:
						_, size = protowire.ConsumeFixed32(packed)
					case protowire.Fixed64Type:
						_, size = protowire.ConsumeFixed64(packed)
					default:
						return errBadWire
					}
					if size < 0 {
						return errBadWire
					}
					packed = packed[size:]
				}
				data = data[size:]
				continue
			}
			return errBadWire
		}
		var size int
		switch typ {
		case protowire.VarintType:
			value, count := protowire.ConsumeVarint(data)
			if count < 0 || !checkVarint(field, value) {
				return errBadWire
			}
			size = count
		case protowire.Fixed32Type:
			_, size = protowire.ConsumeFixed32(data)
		case protowire.Fixed64Type:
			_, size = protowire.ConsumeFixed64(data)
		case protowire.BytesType:
			value, count := protowire.ConsumeBytes(data)
			if count < 0 {
				return errBadWire
			}
			size = count
			switch field.Kind() {
			case protoreflect.StringKind:
				if !utf8.Valid(value) {
					return errBadWire
				}
			case protoreflect.MessageKind:
				if err := validateWire(value, field.Message(), depth+1, remaining); err != nil {
					return err
				}
				if field.IsMap() {
					// Kubernetes API maps in these schemas use string keys.
					// A duplicate is ambiguous after JSON translation.
					if field.MapKey().Kind() != protoreflect.StringKind {
						return errBadWire
					}
					key, ok := mapEntryKey(value)
					if !ok {
						return errBadWire
					}
					if mapKeys[num] == nil {
						mapKeys[num] = make(map[string]bool)
					}
					if mapKeys[num][key] {
						return errBadWire
					}
					mapKeys[num][key] = true
				}
			}
		default:
			return errBadWire
		}
		if size < 0 {
			return errBadWire
		}
		data = data[size:]
	}
	return nil
}

func mapEntryKey(data []byte) (string, bool) {
	for len(data) != 0 {
		num, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return "", false
		}
		data = data[n:]
		if num == 1 {
			key, size := protowire.ConsumeBytes(data)
			return string(key), typ == protowire.BytesType && size >= 0
		}
		n = protowire.ConsumeFieldValue(num, typ, data)
		if n < 0 {
			return "", false
		}
		data = data[n:]
	}
	return "", true // protobuf default key
}

func wantsProtobuf(req *http.Request) (bool, error) {
	values := req.Header.Values("Content-Type")
	for _, value := range values {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), runtime.ContentTypeProtobuf) {
			media, params, err := mime.ParseMediaType(value)
			if len(values) != 1 || err != nil || media != runtime.ContentTypeProtobuf || len(params) != 0 {
				return true, errUnsupportedProto
			}
			return true, nil
		}
	}
	return false, nil
}

func translateProtobuf(req *http.Request, data []byte, maxBytes int64) ([]byte, error) {
	r, ok := matchProtoRoute(req)
	if !ok {
		return nil, errUnsupportedProto
	}
	if len(data) < 5 || !bytes.Equal(data[:4], []byte{'k', '8', 's', 0}) {
		return nil, errBadWire
	}
	budget := 65536
	if err := validateWire(data[4:], envelopeDescriptor, 0, &budget); err != nil {
		return nil, err
	}
	var unknown runtime.Unknown
	// Release the decoded envelope copy as early as possible. The official
	// serializer and Go strings may retain additional copies, so this is
	// not a promise of complete process-memory erasure.
	defer func() { clear(unknown.Raw) }()
	if err := unknown.Unmarshal(data[4:]); err != nil {
		return nil, errBadWire
	}
	if unknown.ContentEncoding != "" || (unknown.ContentType != "" && unknown.ContentType != runtime.ContentTypeProtobuf) ||
		unknown.GroupVersionKind() != r.gvk() || len(unknown.Raw) == 0 {
		return nil, errBadWire
	}
	if err := validateWire(unknown.Raw, mustMessage(r.desc), 0, &budget); err != nil {
		return nil, err
	}
	// Official Kubernetes serializer restores type metadata. Standard JSON
	// representation retains all non-default supported fields. Native Blood
	// rejects unsupported API semantics, client-supplied status and ownership.
	object, actual, err := protobufSerializer.Decode(data, nil, nil)
	if err != nil || actual == nil || *actual != r.gvk() {
		return nil, errBadWire
	}
	if secret, ok := object.(*corev1.Secret); ok {
		defer func() {
			for _, value := range secret.Data {
				clear(value)
			}
		}()
	}
	body, err := json.Marshal(object)
	if err != nil {
		return nil, errBadWire
	}
	if int64(len(body)) > maxBytes {
		return nil, errProtoBodyLimit
	}
	return body, nil
}

func rejectProtobuf(w http.ResponseWriter, req *http.Request, err error) {
	switch {
	case errors.Is(err, errUnsupportedProto):
		reject(w, req, http.StatusUnsupportedMediaType, "UnsupportedMediaType", err.Error())
	case errors.Is(err, errProtoBodyLimit), errors.Is(err, errWireLimit):
		reject(w, req, http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", err.Error())
	default:
		reject(w, req, http.StatusBadRequest, "BadRequest", errBadWire.Error())
	}
}
