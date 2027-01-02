"""Pure bounded attribution of fixed native controller spans to gateway shapes.

No raw log/requests, timestamps, record keys, response bodies or credentials
are returned. Live caller supplies a same-host CLOCK_MONOTONIC bracket.
"""
import collections
import json
import unittest

LABELS=frozenset((
    "work-flags","expiry","remote","cron","deployment-ordinary","deployment-legacy",
    "replicaset-ordinary","replicaset-legacy","job","daemonset","statefulset",
    "local-volume-check","scheduler","daemon-status","stateful-status","ordinary-status","endpoints",
))
PREFIX=b"bloodk8s-family-v1 "
MAX_SPANS=65536
MAX_TRACE_ROWS=250000
MAX_TRACE_BYTES=64*1024*1024
MAX_LOG_BYTES=16*1024*1024


def bounded_read(path,limit):
    with path.open("rb") as f:data=f.read(limit+1)
    if len(data)>limit:raise ValueError("profile file exceeds bound")
    return data


def load_rows(path):
    raw=bounded_read(path,MAX_TRACE_BYTES)
    rows=[json.loads(line) for line in raw.splitlines(keepends=True) if line.endswith(b"\n") and line.strip()]
    if len(rows)>MAX_TRACE_ROWS:raise ValueError("gateway trace row limit")
    return rows


def operation(row,layout):
    if row["operation"]=="lease-keepalive":return "lease_renew"
    if row["operation"]=="txn":
        if row.get("bounded_root"):return "bounded_owner_proof"
        if row["put_ops"] or row["delete_ops"]:return "mutation_txn"
        if row["range_ops"]>0 and row["range_ops"]==row["success_ops"]:
            expected={"records-v1":9,"snapshot-v2":6}[layout]
            if row["range_ops"]==expected and row["compare"]==[]:return "full_payload_range"
            return "other_payload_range"
    return "other"


def aggregate(log,rows,host_floor,window_start,window_end,host_ceiling,layout):
    valid=0<host_floor<=window_start<=window_end<=host_ceiling and layout in ("records-v1","snapshot-v2")
    if len(log)>MAX_LOG_BYTES or len(rows)>MAX_TRACE_ROWS:
        return {"valid":False,"bounded_input_exceeded":True}
    previous=0;spans=[];opened=None;incomplete=collections.Counter();boundary=0;enabled=0
    for line in log.splitlines(keepends=True):
        if not line.endswith(b"\n") or not line.startswith(PREFIX):continue
        if line.strip()==PREFIX+b"enabled":
            enabled+=1;continue
        try:
            op,label,raw=line[len(PREFIX):].decode("ascii").split()
            timestamp=int(raw)
            if label not in LABELS or op not in ("begin","end") or str(timestamp)!=raw:
                raise ValueError
        except (ValueError,UnicodeError):
            valid=False;continue
        if timestamp<host_floor or timestamp<previous or timestamp>host_ceiling:
            valid=False;continue
        previous=timestamp
        if op=="begin":
            if opened is not None:
                # A previously aborted family did not emit a completion.
                if opened[1]<window_end and timestamp>window_start:
                    incomplete[opened[0]]+=1;valid=False
            opened=(label,timestamp)
        else:
            if opened is None or opened[0]!=label:
                valid=False;opened=None;continue
            start=opened[1];opened=None
            if timestamp<=window_start or start>=window_end:
                continue
            if start<window_start or timestamp>window_end:
                boundary+=1;continue
            if len(spans)>=MAX_SPANS:
                valid=False;break
            spans.append((start,timestamp,label))
    if opened is not None and opened[1]<window_end:
        if opened[1]>=window_start:incomplete[opened[0]]+=1
        else:boundary+=1
    if enabled!=1:valid=False
    report={};unassigned=collections.Counter();assigned=0;total=0;index=0
    for start,end,label in spans:
        item=report.setdefault(label,{"completed_spans":0,"wall_ms":0.0,"gateway_calls":0,
                                     "gateway_rc_nonzero":0,"operations":collections.Counter()})
        item["completed_spans"]+=1;item["wall_ms"]+=(end-start)/1e6
    previous_end=0
    for row in sorted(rows,key=lambda r:r["start_ns"]):
        start,end=row["start_ns"],row["end_ns"]
        if start<host_floor or end<start or end>host_ceiling:
            valid=False;continue
        if start<previous_end:
            valid=False
        previous_end=max(previous_end,end)
        if start<window_start or end>window_end:continue
        total+=1;kind=operation(row,layout)
        while index<len(spans) and spans[index][1]<end:
            index+=1
        if index<len(spans) and spans[index][0]<=start and end<=spans[index][1]:
            entry=report[spans[index][2]]
            entry["gateway_calls"]+=1;entry["operations"][kind]+=1
            entry["gateway_rc_nonzero"]+=int(row["gateway_rc"]!=0);assigned+=1
        else:unassigned[kind]+=1
    for item in report.values():
        item["wall_ms"]=round(item["wall_ms"],3)
        item["operations"]=dict(item["operations"])
    return {"valid":valid,"completed_spans":len(spans),"profiled_families":report,
            "open_or_incomplete_families":dict(incomplete),"boundary_spans_excluded":boundary,
            "gateway_calls_in_window":total,"attributed_gateway_calls":assigned,
            "unattributed_operations":dict(unassigned)}


class AttributionTests(unittest.TestCase):
    def test_partition_and_exclusion(self):
        log=(b"bloodk8s-family-v1 enabled\n"
             b"bloodk8s-family-v1 begin job 10\nbloodk8s-family-v1 end job 20\n"
             b"bloodk8s-family-v1 begin scheduler 25\nbloodk8s-family-v1 end scheduler 40\n")
        def r(a,b,operation="txn",bounded=False):
            return dict(start_ns=a,end_ns=b,operation=operation,bounded_root="format" if bounded else None,
                        put_ops=0,delete_ops=0,range_ops=1 if bounded else 9,success_ops=1 if bounded else 9,
                        compare=[] if not bounded else ["epoch:VALUE"],gateway_rc=0)
        result=aggregate(log,[r(12,18),r(21,24),r(27,28,bounded=True),r(31,39,"lease-keepalive")],1,9,45,50,"records-v1")
        self.assertTrue(result["valid"])
        self.assertEqual(result["profiled_families"]["job"]["operations"],{"full_payload_range":1})
        self.assertEqual(result["profiled_families"]["scheduler"]["operations"],{"bounded_owner_proof":1,"lease_renew":1})
        self.assertEqual(result["unattributed_operations"],{"full_payload_range":1})
        self.assertEqual(result["attributed_gateway_calls"],3)
        self.assertEqual(result["gateway_calls_in_window"],4)
    def test_incomplete_unattributed_and_bounds(self):
        log=(b"bloodk8s-family-v1 enabled\n"
             b"bloodk8s-family-v1 begin job 10\nbloodk8s-family-v1 end job 20\n"
             b"bloodk8s-family-v1 begin scheduler 25\n")
        result=aggregate(log,[],1,15,30,35,"snapshot-v2")
        self.assertTrue(result["valid"])
        self.assertEqual(result["boundary_spans_excluded"],1)
        self.assertEqual(result["open_or_incomplete_families"],{"scheduler":1})
        self.assertEqual(result["completed_spans"],0)
        self.assertFalse(aggregate(log,[],15,15,30,35,"snapshot-v2")["valid"])
    def test_late_complete_is_boundary_not_failed(self):
        log=(b"bloodk8s-family-v1 enabled\n"
             b"bloodk8s-family-v1 begin job 10\nbloodk8s-family-v1 end job 15\n"
             b"bloodk8s-family-v1 begin daemonset 20\nbloodk8s-family-v1 end daemonset 25\n"
             b"bloodk8s-family-v1 begin scheduler 28\nbloodk8s-family-v1 end scheduler 35\n"
             b"bloodk8s-family-v1 begin job 40\n")
        result=aggregate(log,[],1,18,30,45,"snapshot-v2")
        self.assertTrue(result["valid"])
        self.assertEqual(result["completed_spans"],1)
        self.assertEqual(result["boundary_spans_excluded"],1)
        self.assertEqual(result["open_or_incomplete_families"],{})
        self.assertEqual(set(result["profiled_families"]),{"daemonset"})
    def test_overlap_and_other_range(self):
        log=(b"bloodk8s-family-v1 enabled\n"
             b"bloodk8s-family-v1 begin job 10\nbloodk8s-family-v1 end job 20\n")
        row=dict(start_ns=12,end_ns=18,operation="txn",bounded_root=None,
                 put_ops=0,delete_ops=0,range_ops=1,success_ops=1,compare=[],gateway_rc=0)
        result=aggregate(log,[row],1,1,25,26,"records-v1")
        self.assertTrue(result["valid"])
        self.assertEqual(result["profiled_families"]["job"]["operations"],{"other_payload_range":1})
        result=aggregate(log,[row,dict(row,start_ns=17,end_ns=19)],1,1,25,26,"records-v1")
        self.assertFalse(result["valid"])
    def test_unknown_and_mismatched(self):
        base=b"bloodk8s-family-v1 enabled\n"
        for bad in (b"bloodk8s-family-v1 begin private 12\n",
                    b"bloodk8s-family-v1 begin job 12\nbloodk8s-family-v1 end scheduler 13\n",
                    b"bloodk8s-family-v1 begin job 12\nbloodk8s-family-v1 begin scheduler 13\n"):
            self.assertFalse(aggregate(base+bad,[],1,1,20,21,"snapshot-v2")["valid"])


if __name__=="__main__":unittest.main()
