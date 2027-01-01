# Troubleshooting

Start with a dedicated kubeconfig and do not expose tokens, certificates, private state or etcd credentials in issue reports.

| Symptom | Check |
| --- | --- |
| API unreachable | `systemctl status bloodk8s-api.service` and its journal; verify API certificate and loopback port. |
| Node NotReady | `kubectl get nodes -o yaml`; inspect actual CRI and DNS readiness, node policy, and component logs. |
| Pod Pending | `kubectl get pod NAME -o yaml`; check capacity, selectors/taints, image pull and required ConfigMap references. |
| Pod not Ready | Inspect native status and actual dedicated containerd; do not infer readiness from API creation. |
| Service unreachable | Check Service selector, Endpoints/EndpointSlices, actual Pod readiness/IP, dedicated bridge, DNS and dataplane. |
| Restart refused | Verify state ownership, encryption markers, keyring and configured etcd writer lease; do not delete state or markers. |
| HTTP 401/403 | Verify the dedicated kubeconfig, expiry and granted namespace permissions. |
| HTTP 409 | Re-read the resource and retry only after checking UID and resourceVersion. |
| HTTP 415/422 | Confirm the [client support](kubectl-matrix.md), supported operations and schema. |

For a systemd installation:

```bash
sudo systemctl status bloodk8s.target bloodk8s-api.service bloodk8s-containerd.service bloodk8s-dns.service
sudo journalctl -u bloodk8s-api.service -n 100 --no-pager
sudo journalctl -u bloodk8s-containerd.service -n 100 --no-pager
kubectl get nodes -o wide
kubectl get pods -A -o wide
kubectl get --raw /readyz
kubectl get --raw /metrics
```

Never use reset, iptables flush, manual runtime deletion or state restoration as the first diagnostic step. Consult [runtime ownership](runtime-owner.md), [state recovery](state-recovery.md), and the [operator guide](operator-manual.md). Include sanitized commands, observed status and exact commit when filing an issue.
