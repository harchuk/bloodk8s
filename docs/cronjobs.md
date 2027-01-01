# Scheduled batch workloads

```sh
kubectl create cronjob example --image=busybox:1.36.1 --schedule='*/5 * * * *' -- sh -c 'echo scheduled'
kubectl get cronjobs
kubectl get jobs
kubectl patch cronjob example --type=merge -p '{"spec":{"suspend":true}}'
kubectl delete cronjob example
```

Native `batch/v1 CronJob` supports discovery, CRUD/list/watch, OpenAPI v2/v3,
persistent state and explicit namespaced RBAC. The scheduler reads the real
host wall clock; UTC (`Etc/UTC` or `UTC`) is fixed to avoid host-timezone drift.
Schedules use five numeric fields (minute, hour, day-of-month, month,
day-of-week), inclusive ranges, comma-separated lists, wildcards and steps.
Sunday is 0 or 7; `?` is accepted as a day-field wildcard. When both day fields
are restricted, their matches are ORed; otherwise they are ANDed.
Names are limited to 52 DNS-label characters.

The independently implemented controller creates Jobs using deterministic
`<cronjob-name>-<epoch-minute>` names and UID owner references. The private,
durable progress record advances monotonically and records scheduled slots
before history pruning. Recovery recognizes already-created children using
both name and owner identity. The API also remembers a scheduled child before
allowing its deletion. A backward wall-clock adjustment or a process restart
cannot run the same recorded slot again; user-created name collisions are
skipped without overwriting or adopting them. Generated JobTemplate metadata
names are overwritten (standard kubectl emits one).

The supported concurrency policies are `Allow` and `Forbid`. At most sixteen
active Jobs per schedule are permitted. Forbid skips a due slot when previous
Jobs remain active. Suspension prevents future schedules but does not cancel
previous Jobs. Changes to schedule/template/policy are prospective; missed
suspended slots are not replayed. On downtime recovery, at most the latest
eligible slot in the previous seven days is scheduled, not a burst of all
missed slots. Optional `startingDeadlineSeconds` (0–604800) further restricts
lateness. A zero deadline requires the controller to observe the actual
scheduled second.

`successfulJobsHistoryLimit` (default 3) and `failedJobsHistoryLimit` (default
1) retain up to sixteen finished Jobs each. History pruning uses the genuine
terminal Job conditions and older scheduled slots first. CronJob status lists
its active child references and the last actual scheduled minute. CronJob
deletion cascades through owned Jobs to Pods and actual runtime resources;
deleting a recorded Job cannot force an old scheduled slot to run again.

Not implemented: named month/weekdays, @aliases, non-UTC timezones/DST,
Replace concurrency policy, full upstream missed-schedule replay behavior,
lastSuccessfulTime, manual selectors or unsupported Job features. These fields
or unsupported schedule formats fail admission rather than being ignored.
As with Jobs, the workload itself must tolerate at-least-once execution.

Reference: [Kubernetes CronJob](https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/).
