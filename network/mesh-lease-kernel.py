#!/usr/bin/env python3
"""Narrow independent peer/local traffic lease, expiring in the Linux kernel.

Not an ACK issuer or policy engine. An authenticated native worker may arm
only the exact dedicated interface after bounded receipt/clock confirmation.
No rules outside the two fixed owned inet tables are modified.
"""
import json, subprocess, time

TABLE="bloodk8s_peer_lease_v1"
LOCAL_TABLE="bloodk8s_local_lease_v1"
TABLES=(TABLE,LOCAL_TABLE)
CHAIN="forward"
SET="active"
IFACE="bloodwg0"
LOCAL_IFACE="blood0"
SECOND=1_000_000_000
MAX_SECONDS=30
COMMAND_SECONDS=2
# Conservative bound: even if the netlink transaction uses its entire
# command budget, no newly inserted element outlives the ACK clock deadline.
MARGIN_NS=3*SECOND


def require(ok):
    if not ok:raise ValueError("worker traffic lease kernel proof invalid")


def nft(*args, data=None):
    return subprocess.run(["nft",*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          check=True,text=True,timeout=COMMAND_SECONDS).stdout


def items(*args):
    value=json.loads(nft("-j",*args))
    require(isinstance(value,dict) and set(value)=={"nftables"} and isinstance(value["nftables"],list))
    return value["nftables"]


def iface(table):
    require(table in TABLES)
    return IFACE if table==TABLE else LOCAL_IFACE

def exists(table=TABLE):
    require(table in TABLES)
    names=[row["table"] for row in items("list","tables") if "table" in row]
    return any(row.get("family")=="inet" and row.get("name")==table for row in names)


def match(key,right):
    return {"match":{"op":"==","left":{"meta":{"key":key}},"right":right}}


def expected_rules(table=TABLE):
    if table==LOCAL_TABLE:
        both=[match("iifname",LOCAL_IFACE),match("oifname",LOCAL_IFACE)]
        return [[*both,match("iifname","@"+SET),{"return":None}],[*both,{"drop":None}]]
    require(table==TABLE)
    return [[match("iifname",IFACE),match("iifname","@"+SET),{"return":None}],
            [match("iifname",IFACE),{"drop":None}],
            [match("oifname",IFACE),match("oifname","@"+SET),{"return":None}],
            [match("oifname",IFACE),{"drop":None}]]


def check_rows(rows,active=None,table=TABLE):
    member=iface(table)
    # Exact table/chain/set/rule identities and ordering. Ignore only kernel
    # object handles, metadata version and transient timed-set values.
    grouped={k:[] for k in ("table","set","chain","rule")}
    for row in rows:
        require(isinstance(row,dict) and len(row)==1)
        kind,value=next(iter(row.items()))
        if kind=="metainfo":continue
        require(kind in grouped and isinstance(value,dict))
        value=dict(value);value.pop("handle",None)
        if kind=="rule":
            # libnftables may print a set lookup as in rather than ==.
            for expr in value.get("expr",[]):
                m=expr.get("match",{})
                if m.get("right")=="@"+SET and m.get("op")=="in":m["op"]="=="
        grouped[kind].append(value)
    require(grouped["table"]==[{"family":"inet","name":table}])
    require(len(grouped["chain"])==1 and grouped["chain"][0]=={"family":"inet","table":table,"name":CHAIN,"type":"filter","hook":"forward","prio":-150,"policy":"accept"})
    require(len(grouped["set"])==1)
    spec=dict(grouped["set"][0]);elems=spec.pop("elem",[])
    require(spec=={"family":"inet","table":table,"name":SET,"type":"ifname","flags":["timeout"],"timeout":MAX_SECONDS})
    expected=[{"family":"inet","table":table,"chain":CHAIN,"expr":expr} for expr in expected_rules(table)]
    require(grouped["rule"]==expected)
    require(isinstance(elems,list) and len(elems)<=1)
    if elems:
        item=elems[0];require(isinstance(item,dict) and set(item)=={"elem"})
        val=item["elem"];require(isinstance(val,dict) and set(val)=={"val","timeout","expires"} and val["val"]==member)
        require(type(val["timeout"]) in (int,float) and type(val["expires"]) in (int,float) and 0<=val["expires"]<=val["timeout"]<=MAX_SECONDS)
        observed=val["expires"]>0
    else:observed=False
    if active is not None:require(observed==active)
    return observed


def verify_shapes(active=None):
    # Forwarding flowtable offload can bypass later filter base hooks. A
    # dedicated worker refuses any such foreign configuration.
    require(all(isinstance(row,dict) and len(row)==1 and ("metainfo" in row or "table" in row) for row in items("list","flowtables")))
    return [check_rows(items("list","table","inet",table),active,table) for table in TABLES]


def verify(active=None):
    observations=verify_shapes(active)
    require(observations[0]==observations[1])
    return observations[0]


def create_script(table):
    member=iface(table)
    common=f"create table inet {table}\nadd set inet {table} {SET} {{ type ifname; flags timeout; timeout 30s; }}\nadd chain inet {table} {CHAIN} {{ type filter hook forward priority -150; policy accept; }}\n"
    if table==LOCAL_TABLE:
        scope=f'iifname "{member}" oifname "{member}"'
        return common+f'add rule inet {table} {CHAIN} {scope} iifname @{SET} return\nadd rule inet {table} {CHAIN} {scope} drop\n'
    return common+f'add rule inet {table} {CHAIN} iifname "{member}" iifname @{SET} return\nadd rule inet {table} {CHAIN} iifname "{member}" drop\nadd rule inet {table} {CHAIN} oifname "{member}" oifname @{SET} return\nadd rule inet {table} {CHAIN} oifname "{member}" drop\n'


def prepare_closed():
    missing=[table for table in TABLES if not exists(table)]
    if missing:
        # Existing peer-v1 schema is unchanged. A newly installed local
        # table starts empty before any local forwarding can be allowed.
        nft("-f","-",data="".join(create_script(table) for table in missing))
    # At upgrade/startup the old peer marker may still be active while the
    # newly created local marker is closed. Verify shapes separately then
    # close both atomically, never adopting unrelated rules.
    verify_shapes()
    nft("-f","-",data="".join(f"flush set inet {table} {SET}\n" for table in TABLES))
    verify(False)

def remaining_ms(deadline_ns, at_ns):
    require(type(deadline_ns) is int and type(at_ns) is int and deadline_ns>at_ns>=0)
    remaining=(deadline_ns-at_ns-MARGIN_NS)//1_000_000
    require(1000<=remaining<=MAX_SECONDS*1000)
    return remaining


def arm(deadline_ns):
    verify()
    remaining=remaining_ms(deadline_ns,time.monotonic_ns())//1000
    # One atomic netlink transaction, replacing only our exact timed member.
    # Timeout uses kernel jiffies, independent of wall clock and userland.
    nft("-f","-",data="".join(f'flush set inet {table} {SET}\nadd element inet {table} {SET} {{ "{iface(table)}" timeout {remaining}s }}\n' for table in TABLES))
    verify(True)
