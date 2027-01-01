#!/usr/bin/env python3
"""Narrow independent peer-traffic lease, expiring in the Linux kernel.

Not an ACK issuer or policy engine. An authenticated native worker may arm
only the exact dedicated interface after bounded receipt/clock confirmation.
No rules outside the fixed owned inet table are modified.
"""
import json, subprocess, time

TABLE="bloodk8s_peer_lease_v1"
CHAIN="forward"
SET="active"
IFACE="bloodwg0"
SECOND=1_000_000_000
MAX_SECONDS=30
COMMAND_SECONDS=2
# Conservative bound: even if the netlink transaction uses its entire
# command budget, no newly inserted element outlives the ACK clock deadline.
MARGIN_NS=3*SECOND


def require(ok):
    if not ok:raise ValueError("worker peer lease kernel proof invalid")


def nft(*args, data=None):
    return subprocess.run(["nft",*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          check=True,text=True,timeout=COMMAND_SECONDS).stdout


def items(*args):
    value=json.loads(nft("-j",*args))
    require(isinstance(value,dict) and set(value)=={"nftables"} and isinstance(value["nftables"],list))
    return value["nftables"]


def exists():
    names=[row["table"] for row in items("list","tables") if "table" in row]
    return any(row.get("family")=="inet" and row.get("name")==TABLE for row in names)


def match(key,right):
    return {"match":{"op":"==","left":{"meta":{"key":key}},"right":right}}


def expected_rules():
    return [[match("iifname",IFACE),match("iifname","@"+SET),{"return":None}],
            [match("iifname",IFACE),{"drop":None}],
            [match("oifname",IFACE),match("oifname","@"+SET),{"return":None}],
            [match("oifname",IFACE),{"drop":None}]]


def check_rows(rows,active=None):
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
    require(grouped["table"]==[{"family":"inet","name":TABLE}])
    require(len(grouped["chain"])==1 and grouped["chain"][0]=={"family":"inet","table":TABLE,"name":CHAIN,"type":"filter","hook":"forward","prio":-150,"policy":"accept"})
    require(len(grouped["set"])==1)
    spec=dict(grouped["set"][0]);elems=spec.pop("elem",[])
    require(spec=={"family":"inet","table":TABLE,"name":SET,"type":"ifname","flags":["timeout"],"timeout":MAX_SECONDS})
    expected=[{"family":"inet","table":TABLE,"chain":CHAIN,"expr":expr} for expr in expected_rules()]
    require(grouped["rule"]==expected)
    require(isinstance(elems,list) and len(elems)<=1)
    if elems:
        item=elems[0];require(isinstance(item,dict) and set(item)=={"elem"})
        val=item["elem"];require(isinstance(val,dict) and set(val)=={"val","timeout","expires"} and val["val"]==IFACE)
        require(type(val["timeout"]) in (int,float) and type(val["expires"]) in (int,float) and 0<=val["expires"]<=val["timeout"]<=MAX_SECONDS)
        observed=val["expires"]>0
    else:observed=False
    if active is not None:require(observed==active)
    return observed


def verify(active=None):
    # Forwarding flowtable offload can bypass later filter base hooks. A
    # dedicated worker refuses any such foreign configuration.
    require(all(isinstance(row,dict) and len(row)==1 and ("metainfo" in row or "table" in row) for row in items("list","flowtables")))
    return check_rows(items("list","table","inet",TABLE),active)


def prepare_closed():
    if not exists():
        # Atomic fixed dedicated table creation. A matching name alone does
        # not establish ownership; any unexpected existing shape is refused.
        nft("-f","-",data=f'''create table inet {TABLE}
add set inet {TABLE} {SET} {{ type ifname; flags timeout; timeout 30s; }}
add chain inet {TABLE} {CHAIN} {{ type filter hook forward priority -150; policy accept; }}
add rule inet {TABLE} {CHAIN} iifname "{IFACE}" iifname @{SET} return
add rule inet {TABLE} {CHAIN} iifname "{IFACE}" drop
add rule inet {TABLE} {CHAIN} oifname "{IFACE}" oifname @{SET} return
add rule inet {TABLE} {CHAIN} oifname "{IFACE}" drop
''')
    verify()
    nft("flush","set","inet",TABLE,SET)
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
    nft("-f","-",data=f'flush set inet {TABLE} {SET}\nadd element inet {TABLE} {SET} {{ "{IFACE}" timeout {remaining}s }}\n')
    verify(True)
