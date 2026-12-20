#!/usr/bin/env python3
"""RU-YT PasarGuard pilot and staged group provisioning (experimental)."""
import argparse, base64, copy, fcntl, getpass, hashlib, ipaddress, json, os, re
import secrets, socket, subprocess, sys, time
from pathlib import Path
import ruyt

VERSION="pg-mass-0.2.0"
REQUEST_PREFIX="ruytpg-req2."
BUNDLE_PREFIX="ruytpg-batch2."
ROOT=Path("/var/lib/ruyt")
PILOT="pg-pilot.json"
BATCH="pg-batch.json"
NEXT="pg-batch-next.json"
STAGE="pg-stage.json"
PENDING="pg-request.json"
MAX_NODES=32

# Run inside the existing, root-controlled PasarGuard panel container.
# No admin account changes, API-token creation, or panel password handling.
DB_HELPER=r"""
import json,os,asyncio
from sqlalchemy import MetaData, Table, inspect, select, insert, update, delete, func, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

class Safe(Exception): pass
def require(cond, msg):
    if not cond: raise Safe(msg)

def check_cache():
    try:
        from app.nats import is_nats_enabled, is_multi_worker
        require(not is_nats_enabled() and not is_multi_worker(),
                "NATS/cache or multi-worker is enabled. Direct database changes are refused; use supported panel API.")
    except Safe: raise
    except Exception:
        raise Safe("Cannot establish that this panel version reloads cores from DB. No write performed.")

def cfg_value(raw):
    obj=json.loads(raw) if isinstance(raw,str) else raw
    require(isinstance(obj,dict) and isinstance(obj.get("outbounds"),list) and bool(obj["outbounds"])
            and isinstance(obj.get("inbounds"),list) and bool(obj["inbounds"]),
            "Selected Core is not a recognized full Xray config.")
    return obj

def work(conn):
    check_cache()
    insp=inspect(conn); names=insp.get_table_names()
    require("core_configs" in names and "nodes" in names,"Unsupported database schema.")
    core=Table("core_configs",MetaData(),autoload_with=conn,resolve_fks=False)
    nodes=Table("nodes",MetaData(),autoload_with=conn,resolve_fks=False)
    needed={"id","name","config","exclude_inbound_tags","fallbacks_inbound_tags"}
    allowed=needed|{"type","sort_order","created_at"}
    require(needed.issubset(core.c.keys()) and set(core.c.keys()).issubset(allowed),
            "Unknown Core fields: refusing to copy a potentially incomplete record.")
    require({"id","name","address","core_config_id","status","xray_version"}.issubset(nodes.c.keys()),
            "Unknown Node columns.")
    require(insp.get_pk_constraint("core_configs")["constrained_columns"]==["id"],"Unknown Core primary key.")
    # Only the node-to-core relationship has been implemented. Stop for unexpected dependent tables.
    for table in names:
        for fk in insp.get_foreign_keys(table):
            if fk.get("referred_table")=="core_configs":
                require(table=="nodes" and fk.get("constrained_columns")==["core_config_id"],
                        "Unexpected table references Core configs. No changes were made.")
    def inventory():
        keys=["id","name","address","core_config_id","status","xray_version"]
        ns=[dict(x) for x in conn.execute(select(*(nodes.c[k] for k in keys))).mappings()]
        for n in ns:
            n["core_id"]=n.pop("core_config_id")
            n["status"]=str(n.get("status","")).lower().split(".")[-1]
        cs=[dict(x) for x in conn.execute(select(core.c.id,core.c.name)).mappings()]
        return {"nodes":ns,"cores":cs}
    def core_row(cid,lock=False):
        stmt=select(core).where(core.c.id==cid)
        if lock:stmt=stmt.with_for_update()
        row=conn.execute(stmt).mappings().one_or_none()
        require(row is not None,"Original Core missing.")
        if "type" in row:
            require(str(row["type"]).lower().split(".")[-1]=="xray","Selected Core is not Xray.")
        return dict(row)
    def validate_plan(plan):
        old=plan["old"];after=plan["after"]
        require(cfg_value(old)==old and cfg_value(after)==after,"Invalid Xray config.")
        require(old["inbounds"]==after["inbounds"],"Inbound/user configuration changed; refusing.")
        tag=plan["tag"]
        require(tag.startswith("ruyt-") and plan["clone_name"].startswith("ruyt-managed-"),"Invalid managed identifier.")
        require(all(o.get("tag")!=tag for o in old["outbounds"]),"Managed tag already exists.")
        require(after["outbounds"][:-1]==old["outbounds"] and after["outbounds"][-1].get("tag")==tag and after["outbounds"][-1].get("protocol")=="wireguard",
                "Existing outbounds changed.")
        old_rules=old.get("routing",{}).get("rules",[])
        new_rules=after.get("routing",{}).get("rules",[])
        require([r for r in new_rules if r.get("outboundTag")!=tag]==old_rules and
                len([r for r in new_rules if r.get("outboundTag")==tag])==1,"Existing routing rules changed.")
        require({k:v for k,v in old.items() if k not in ("outbounds","routing")}==
                {k:v for k,v in after.items() if k not in ("outbounds","routing")},
                "Unrelated Core configuration changed.")
        require({k:v for k,v in old.get("routing",{}).items() if k!="rules"}==
                {k:v for k,v in after.get("routing",{}).items() if k!="rules"},
                "Existing routing options changed.")
    op=payload["op"]
    if op=="inventory":return inventory()
    if op=="get":
        return {"config":cfg_value(core_row(payload["core"])["config"])}
    plans=payload.get("plans",[])
    require(0<len(plans)<=32,"Invalid number of planned nodes.")
    require(len({p["node"]["id"] for p in plans})==len(plans),"Duplicate Node ids.")
    require(len({p["clone_name"] for p in plans})==len(plans),"Duplicate Core names.")
    if op=="clone":
        results=[]
        # Transaction spans every planned clone; any error rolls back all inserts/assignments.
        for p in sorted(plans,key=lambda x:x["node"]["id"]):
            validate_plan(p)
            n=p["node"]; node_row=conn.execute(select(nodes.c.id,nodes.c.name,nodes.c.address,nodes.c.core_config_id,nodes.c.status,nodes.c.xray_version)
                  .where(nodes.c.id==n["id"]).with_for_update()).mappings().one_or_none()
            require(node_row is not None and node_row["core_config_id"]==n["core_id"]
                    and node_row["name"]==n["name"] and node_row["address"]==n["address"]
                    and node_row["xray_version"]==n["xray_version"],
                    "Node metadata/core changed since preview. No write.")
            require(str(node_row["status"]).lower().split(".")[-1] in ("connected","connecting"),"Node is disabled, limited, or offline.")
            original=core_row(n["core_id"],True)
            require(cfg_value(original["config"])==p["old"],"Original Core config changed since preview.")
            require(conn.execute(select(core.c.id).where(core.c.name==p["clone_name"])).first() is None,"Managed Core name already exists.")
            raw=original["config"]
            values={"name":p["clone_name"],
                    "config":json.dumps(p["after"],ensure_ascii=False) if isinstance(raw,str) else p["after"],
                    "exclude_inbound_tags":original["exclude_inbound_tags"],
                    "fallbacks_inbound_tags":original["fallbacks_inbound_tags"]}
            if "type" in core.c:values["type"]=original["type"]
            if "created_at" in core.c:values["created_at"]=func.now()
            if "sort_order" in core.c:values["sort_order"]=conn.execute(select(func.coalesce(func.max(core.c.sort_order),0)+1)).scalar_one()
            new=conn.execute(insert(core).values(**values).returning(core.c.id)).scalar_one()
            affected=conn.execute(update(nodes).where(nodes.c.id==n["id"],nodes.c.core_config_id==n["core_id"]).values(core_config_id=new)).rowcount
            require(affected==1,"Unexpected Node reassignment count.")
            results.append({"node_id":n["id"],"core_id":new})
        return {"created":results}
    if op in ("verify","rollback"):
        results=[]
        for p in sorted(plans,key=lambda x:x["node"]["id"]):
            n=p["node"]
            validate_plan(p)
            current=conn.execute(select(nodes.c.id,nodes.c.core_config_id).where(nodes.c.id==n["id"]).with_for_update()).mappings().one_or_none()
            require(current is not None,"Node missing; refusing rollback.")
            clones=conn.execute(select(core.c.id,core.c.config).where(core.c.name==p["clone_name"]).with_for_update()).mappings().all()
            require(len(clones)<=1,"Ambiguous managed Core.")
            if not clones:
                require(current["core_config_id"]==n["core_id"],"Managed Core missing but Node moved outside RU-YT.")
                if op=="verify":raise Safe("Managed Core not found.")
                results.append({"node_id":n["id"],"state":"already restored"})
                continue
            c=clones[0];cid=c["id"]
            require(cfg_value(c["config"])==p["after"],"Managed Core changed externally; refusing to overwrite or delete.")
            refs=conn.execute(select(nodes.c.id).where(nodes.c.core_config_id==cid).with_for_update()).scalars().all()
            if op=="verify":
                require(current["core_config_id"]==cid and refs==[n["id"]],"Managed Core is not exclusively assigned to target Node.")
            else:
                require(current["core_config_id"] in (n["core_id"],cid) and all(x==n["id"] for x in refs),
                        "Node reassigned / Core shared externally. No unsafe rollback.")
                core_row(n["core_id"],True)
                if current["core_config_id"]==cid:
                    require(conn.execute(update(nodes).where(nodes.c.id==n["id"],nodes.c.core_config_id==cid).values(core_config_id=n["core_id"])).rowcount==1,"Rollback Node count mismatch.")
                require(conn.execute(select(nodes.c.id).where(nodes.c.core_config_id==cid)).first() is None,"Managed Core still referenced.")
                require(conn.execute(delete(core).where(core.c.id==cid)).rowcount==1,"Rollback Core count mismatch.")
            results.append({"node_id":n["id"],"core_id":cid,"state":"assigned" if op=="verify" else "restored"})
        return {"results":results}
    raise Safe("Unrecognized database operation.")

async def async_run(url):
    engine=create_async_engine(url)
    try:
        async with engine.begin() as conn:return await conn.run_sync(work)
    finally:await engine.dispose()
try:
    url=os.environ.get("SQLALCHEMY_DATABASE_URL")
    if not url:raise Safe("Missing DB connection in running panel container.")
    u=make_url(url)
    if u.get_backend_name()!="postgresql":raise Safe("This pilot supports PostgreSQL only.")
    if u.get_driver_name() in ("asyncpg","psycopg_async"):
        ans=asyncio.run(async_run(url))
    else:
        engine=create_engine(url)
        try:
            with engine.begin() as conn:ans=work(conn)
        finally:engine.dispose()
    print(json.dumps({"ok":True,"result":ans},default=str))
except Safe as e:
    print(json.dumps({"ok":False,"error":str(e)}))
except Exception as e:
    # SQLAlchemy error details may contain DB credentials or Core values.
    print(json.dumps({"ok":False,"error":"Database operation failed: "+type(e).__name__}))
"""

def problem(message):raise ruyt.Problem(message)
def call(container,payload,timeout=60):
    encoded=base64.b64encode(json.dumps(payload,separators=(",",":"),ensure_ascii=False).encode()).decode()
    script="import base64,json\npayload=json.loads(base64.b64decode("+repr(encoded)+"))\n"+DB_HELPER
    try:
        p=subprocess.run(["docker","exec","-i",container,"python3","-"],input=script,capture_output=True,text=True,timeout=timeout)
        if p.returncode:problem("Panel helper process failed; inspect container state.")
        res=json.loads(p.stdout.strip().splitlines()[-1])
        if res.get("ok") is not True:problem(str(res.get("error","Unknown DB helper error")))
        return res["result"]
    except (ValueError,TypeError,IndexError,KeyError,subprocess.TimeoutExpired):
        problem("Panel helper did not return a valid result. If applying, use rollback/recovery.")

def panel_containers():
    ps,ns=ruyt.containers()
    if len(ps)!=1 or len(ns)!=1:problem("This staged mode needs exactly one local official PasarGuard panel and one local node container.")
    return ps[0][0],ns[0][0]

def local_addrs():
    local={"localhost","127.0.0.1","::1",socket.gethostname().lower(),socket.getfqdn().lower()}
    try:local.add(ruyt.public_ipv4())
    except ruyt.Problem:pass
    try:
        for iface in json.loads(ruyt.cmd("ip","-j","-4","addr","show").stdout):
            for a in iface.get("addr_info",[]):local.add(a.get("local",""))
    except Exception:pass
    return local

def select_local(meta,addresses):
    nodes=[n for n in meta["nodes"] if str(n["address"]).strip("[]").lower() in addresses]
    if len(nodes)!=1:problem("Cannot uniquely identify the local Node. No Core will be changed.")
    n=nodes[0]
    if n.get("core_id") is None or n.get("status")!="connected":problem("Local Node has no assigned Core or is not connected.")
    return n

def make_plan(node,cfg,t,geosite=False):
    ruyt.validate_cfg(cfg)
    # Reject an endpoint that is actually the Russia exit, even if a request is tampered with.
    if str(node["address"]).strip("[]")==t["host"]:problem("Russia exit cannot be a target Node.")
    out,rule=ruyt.objects(t,[],ruyt.DEFAULT_GROUPS,geosite=geosite)
    updated=ruyt.merge(cfg,out,rule)
    return {"node":copy.deepcopy(node),"old":cfg,"after":updated,"clone_name":f"ruyt-managed-{node['id']}-{t['id']}","tag":out["tag"],"peer_id":t["id"],"peer_name":t["name"]}

def docker_core_test(node,cfg):
    # PasarGuard's Xray accepts stdin:. Avoid mktemp inside a possibly
    # read-only/nonstandard container filesystem. Do not expose Core contents
    # or unredacted Xray errors in process args or terminal output.
    shell='x=$(command -v xray || true); [ -n "$x" ] || x=/usr/local/bin/xray; exec "$x" run -test -config stdin:'
    try:
        result=subprocess.run(["docker","exec","-i",node,"sh","-c",shell],
                              input=json.dumps(cfg),capture_output=True,text=True,timeout=60)
        if result.returncode:
            ruyt.say("Xray standalone test exit code: "+str(result.returncode))
        return result.returncode==0
    except (OSError,subprocess.TimeoutExpired):
        ruyt.say("Unable to complete Xray standalone test.")
        return False

def verify_configs(node_container,plans):
    for p in plans:
        ruyt.say("Validating Xray config for "+str(p["node"]["name"])+" (no live apply)...")
        if not docker_core_test(node_container,p["old"]):problem("Original template failed local Xray validation; stopped.")
        if not docker_core_test(node_container,p["after"]):problem("New config failed local Xray validation; all live settings unchanged.")

def write_journal(path,obj):ruyt.save(path,obj)
def journal(path):
    v=ruyt.read(path)
    if not v:problem("No journal found: "+path.name)
    return v

def reload_panel(panel,node=None,plans=None,expected="verify"):
    ruyt.cmd("docker","restart","--time","10",panel)
    ok=False
    for _ in range(25):
        try:
            # Retry reads while panel restarts; do not print DB credentials.
            if expected=="verify" and plans:call(panel,{"op":"verify","plans":plans},timeout=10)
            else:call(panel,{"op":"inventory"},timeout=10)
            ok=True;break
        except ruyt.Problem:time.sleep(2)
    if not ok:problem("Panel did not become ready after restart.")
    if node:ruyt.cmd("docker","restart","--time","10",node)

def apply_transaction(panel,node,plans,journal_path,kind):
    if journal_path.exists():
        if journal(journal_path).get("phase")!="restored":
            problem("Existing journal: "+journal_path.name+". Use status or rollback first.")
        journal_path.rename(journal_path.with_name(journal_path.name+"."+secrets.token_hex(8)+".restored"))
    backup={"version":VERSION,"phase":"prepared","kind":kind,"created":int(time.time()),"plans":plans}
    write_journal(journal_path,backup)
    try:
        result=call(panel,{"op":"clone","plans":plans},timeout=180)
        backup["phase"]="assigned";backup["ids"]=result["created"];write_journal(journal_path,backup)
        reload_panel(panel,node,plans)
        call(panel,{"op":"verify","plans":plans},timeout=60)
        backup["phase"]="awaiting-real-verification";write_journal(journal_path,backup)
        ruyt.say("Database assignment verified. Test actual WireGuard handshakes and playback before continuing.")
    except BaseException as e:
        if isinstance(e,(KeyboardInterrupt,SystemExit)):
            ruyt.say("Interrupted: journal preserved. Use status / rollback before retrying.")
            raise
        ruyt.say("Apply not confirmed: "+(str(e) if isinstance(e,ruyt.Problem) else type(e).__name__))
        # A transport failure can mean the commit happened. Deterministic clone names permit safe recovery.
        try:
            restored=call(panel,{"op":"rollback","plans":plans},timeout=180)
            if any(x["state"]=="restored" for x in restored["results"]):
                reload_panel(panel,node,expected="restore")
            backup["phase"]="restored";write_journal(journal_path,backup)
            ruyt.say("Original Core assignments restored. Managed clone(s) removed.")
        except Exception as err:
            backup["phase"]="recovery-required";write_journal(journal_path,backup)
            ruyt.say("Automatic rollback not verified. Do not retry apply. Run rollback; journal is "+str(journal_path))
        problem("Apply failed. Check displayed result.")

def pilot(root):
    panel,node=panel_containers()
    meta=call(panel,{"op":"inventory"})
    n=select_local(meta,local_addrs())
    cfg=call(panel,{"op":"get","core":n["core_id"]})["config"]
    # Reuse the already-generated single-peer code if it has not been used on another core.
    ruyt.say("Local-only pilot: "+str(n["name"])+" (Node "+str(n["id"])+", original Core "+str(n["core_id"])+")")
    ruyt.say("Shared original Core will remain unchanged; only this Node gets a cloned Core.")
    t=ruyt.token_decode(getpass.getpass("Paste unused Russia connection code (hidden): ").strip(),False)
    if t["host"] in local_addrs():problem("Russia and the target host appear identical. No changes made.")
    plan=make_plan(n,cfg,t)
    verify_configs(node,[plan])
    ruyt.say("Warning: panel restart may reconnect management sessions for other Nodes; local target Node will restart.")
    if not ruyt.yes("Create dedicated Core and assign ONLY this Node?"):return
    apply_transaction(panel,node,[plan],root/PILOT,"pilot")
    ruyt.say("Play a YouTube video via the local target Node; on Russia run: wg show ruyt0")
    ruyt.say("After real success: python3 pg_mass.py confirm-pilot")

def confirm_pilot(root):
    j=journal(root/PILOT)
    if j["phase"]=="verified":
        ruyt.say("Pilot already verified.");return
    if j["phase"]!="awaiting-real-verification":problem("Pilot is not ready to confirm.")
    panel,_=panel_containers()
    call(panel,{"op":"verify","plans":j["plans"]})
    if not ruyt.yes("Have you verified actual YouTube playback and WG traffic on Russia for this Node?"):return
    j["phase"]="verified";write_journal(root/PILOT,j);ruyt.say("Pilot marked verified. Batch request is now available.")

def pack(prefix,obj):
    raw=json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
    return prefix+base64.urlsafe_b64encode(raw).decode().rstrip("=")
def unpack(prefix,code):
    if not code.startswith(prefix) or len(code)>131072:problem("Invalid or oversized group code.")
    try:
        raw=code[len(prefix):];return json.loads(base64.urlsafe_b64decode(raw+"="*(-len(raw)%4)))
    except Exception:problem("Invalid group code encoding.")
def digest(obj):return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()

def request_batch(root):
    j=journal(root/PILOT)
    if j["phase"]!="verified":problem("A verified real pilot is required before issuing a batch request.")
    if any((root/x).exists() for x in (BATCH,NEXT,STAGE)):problem("Batch journal already exists. Use status or rollback; do not overwrite it.")
    if (root/PENDING).exists():problem("An existing request is pending. Reprint it with show-request; don't generate duplicate peers.")
    panel,_=panel_containers();meta=call(panel,{"op":"inventory"});pnode=j["plans"][0]["node"]
    call(panel,{"op":"verify","plans":j["plans"]})
    local=next((x for x in meta["nodes"] if x["id"]==pnode["id"]),None)
    if not local or not local.get("xray_version") or local["xray_version"]!=pnode["xray_version"] or local.get("status")!="connected":
        problem("Verified pilot Xray version or connected status changed; re-test before group provisioning.")
    if not 1<=len(meta["nodes"])<=MAX_NODES+1:problem("Too many Nodes for one staged batch.")
    req={"v":2,"id":secrets.token_hex(8),"pilot_node":pnode["id"],"pilot_version":local["xray_version"],"nodes":meta["nodes"]}
    write_journal(root/PENDING,req)
    ruyt.say("Copy the following request code to Russia. It contains Node inventory, not panel credentials.")
    ruyt.say(pack(REQUEST_PREFIX,req))

def validate_inventory(req):
    if not isinstance(req,dict) or req.get("v")!=2 or not re.fullmatch(r"[a-f0-9]{16}",str(req.get("id",""))):problem("Invalid request format.")
    if not isinstance(req.get("nodes"),list) or not 1<=len(req["nodes"])<=MAX_NODES+1:problem("Invalid Node inventory.")
    ids=[]
    for n in req["nodes"]:
        if not isinstance(n,dict) or not isinstance(n.get("id"),int) or not isinstance(n.get("name"),str) or not isinstance(n.get("address"),str) or len(n["name"])>256 or len(n["address"])>512:problem("Invalid requested Node metadata.")
        if any(ord(c)<32 or ord(c)==127 for c in n["name"]+n["address"]):problem("Node metadata contains control characters.")
        version=n.get("xray_version")
        if version is not None and (not isinstance(version,str) or len(version)>128 or any(ord(c)<32 or ord(c)==127 for c in version)):problem("Invalid Xray version metadata.")
        ids.append(n["id"])
    if len(ids)!=len(set(ids)) or req.get("pilot_node") not in ids or not req.get("pilot_version"):problem("Invalid pilot or duplicate Nodes.")
    return req

def choose_batch_nodes(req,source_addresses):
    validate_inventory(req)
    match=[n for n in req["nodes"] if n["address"].strip("[]").lower() in source_addresses]
    if len(match)!=1:problem("Could not uniquely identify Russia in the Node inventory; no peers generated.")
    source=match[0]
    if source["id"]==req["pilot_node"]:problem("Russia exit cannot be the pilot.")
    eligible=[];skipped=[]
    for n in req["nodes"]:
        why=None
        if n["id"]==source["id"]:why="Russia exit"
        elif n["id"]==req["pilot_node"]:why="pilot already configured"
        elif n.get("status")!="connected":why="Node not connected"
        elif not isinstance(n.get("xray_version"),str) or not n["xray_version"].strip():why="Xray version unknown"
        elif not isinstance(n.get("core_id"),int):why="No existing Core"
        if why:skipped.append({"id":n["id"],"name":n["name"],"reason":why})
        else:eligible.append(n)
    if not eligible:problem("No remaining eligible Node.")
    return source,eligible,skipped

def issue_batch(root):
    req=validate_inventory(unpack(REQUEST_PREFIX,getpass.getpass("Paste panel request code (hidden): ").strip()))
    manager=ruyt.Manager(root,False);s=ruyt.read(manager.server)
    if not s:problem("RU-YT Russia server is not initialized.")
    # Match the configured endpoint exactly; differing detected public IPs do not silently change it.
    src,eligible,skipped=choose_batch_nodes(req,{s["host"]})
    for x in skipped:ruyt.say(f"Skip {x['name']}: {x['reason']}")
    for n in eligible:ruyt.say(f"Allocate peer for {n['name']} (Node {n['id']})")
    # Keep one private bundle for recovery only, mode 0600, until consumed/removed.
    recovery=root/("pg-issued-"+req["id"]+".json")
    if recovery.exists():problem("This request already has a recovery bundle; use show-bundle rather than allocating duplicate peers.")
    used={p["ip"] for p in s["peers"]};available=[str(a) for a in list(ruyt.NET.hosts())[1:] if str(a) not in used]
    if len(available)<len(eligible):problem("Insufficient free WireGuard IP addresses.")
    if not ruyt.yes(f"Create {len(eligible)} unique peers in one update?"):return
    new=copy.deepcopy(s);entries=[]
    for n,addr in zip(eligible,available):
        priv,pub=ruyt.keypair(False);pid=secrets.token_hex(8)
        slug=re.sub(r"[^A-Za-z0-9_.-]","-",n["name"]).strip("-")[:35] or "node"
        name=f"pg-{slug}-{n['id']}-{pid[:6]}"
        try:external=str(ipaddress.IPv4Address(n["address"]))
        except ValueError:external=""
        new["peers"].append({"id":pid,"name":name,"external":external,"ip":addr,"public":pub})
        token={"v":2,"demo":False,"id":pid,"name":name,"host":s["host"],"port":s["port"],"ip":addr,"private":priv,"server":s["public"]}
        entries.append({"node":n,"token":token})
    bundle={"v":2,"request_id":req["id"],"request_hash":digest(req),"source_id":src["id"],"source_address":src["address"],"entries":entries,"skipped":skipped}
    # Preserve recovery only before apply; mark ready only after kernel/config state confirmed.
    write_journal(recovery,{"phase":"prepared","bundle":bundle})
    try:manager.apply_peers(s,new)
    except Exception:
        state=ruyt.read(manager.server)
        ids={p["id"] for p in state["peers"]} if state else set()
        if not ids.intersection({e["token"]["id"] for e in entries}):recovery.unlink(missing_ok=True)
        raise
    write_journal(recovery,{"phase":"issued","bundle":bundle})
    ruyt.say("SECRET group code, contains one separate WireGuard key per Node. Keep it private.")
    ruyt.say(pack(BUNDLE_PREFIX,bundle))
    ruyt.say("After the panel has applied it, securely remove the recovery bundle using forget-bundle (without removing peers).")

def show_bundle(root,forget=False):
    files=sorted(root.glob("pg-issued-*.json"))
    if not files:problem("No issuance recovery files.")
    for i,f in enumerate(files,1):ruyt.say(f"{i}. {f.name}")
    f=files[ruyt.choose(files,"Select bundle")]
    rec=journal(f)
    if rec.get("phase")!="issued":problem("Bundle not confirmed as issued. Check Russia peer state first.")
    if forget:
        if ruyt.yes("Delete private recovery bundle only? Existing peers remain active."):f.unlink()
    elif ruyt.yes("Display secret batch code in this terminal?"):
        server=ruyt.read(ruyt.Manager(root,False).server)
        active={p["id"] for p in (server or {}).get("peers",[])}
        if not {e["token"]["id"] for e in rec["bundle"]["entries"]}.issubset(active):
            problem("One or more issued peers have been revoked; do not reuse this group code.")
        prefix=BUNDLE_PREFIX if rec["bundle"].get("v")==2 else "ruytpg-batch1."
        ruyt.say(pack(prefix,rec["bundle"]))

def validate_bundle(bundle,req):
    validate_inventory(req)
    if not isinstance(bundle,dict) or bundle.get("v")!=2 or bundle.get("request_id")!=req["id"] or bundle.get("request_hash")!=digest(req):problem("Bundle does not match pending panel request.")
    nodes={n["id"]:n for n in req["nodes"]}
    source=nodes.get(bundle.get("source_id"))
    if not source or source["address"]!=bundle.get("source_address"):problem("Invalid Russia exclusion.")
    expected_src,wanted,skipped=choose_batch_nodes(req,{source["address"].strip("[]").lower()})
    if expected_src["id"]!=source["id"] or bundle.get("skipped")!=skipped:problem("Invalid source identity or exclusion roster.")
    entries=bundle.get("entries")
    if not isinstance(entries,list) or len(entries)!=len(wanted):problem("Unexpected bundle roster.")
    expected={n["id"]:n for n in wanted};seen=set();keys=set();ips=set();ids=set();endpoints=set()
    for e in entries:
        if not isinstance(e,dict):problem("Invalid bundle entry.")
        n=e.get("node");t=e.get("token")
        if not isinstance(t,dict):problem("Invalid peer token.")
        if not isinstance(n,dict) or n.get("id") not in expected or n!=expected[n["id"]] or n["id"] in seen:problem("Unexpected or duplicate target Node.")
        t=ruyt.token_decode(ruyt.token_encode(t),False)
        if t["host"]!=source["address"].strip("[]") or t["private"] in keys or t["ip"] in ips or t["id"] in ids:problem("Source mismatch or duplicate WireGuard identity.")
        # Request includes source IP exactly; if it is a DNS name, current batch issuer refuses automatic source selection.
        endpoints.add((t["host"],t["port"],t["server"]))
        keys.add(t["private"]);ips.add(t["ip"]);ids.add(t["id"]);seen.add(n["id"])
    if len(endpoints)!=1:problem("Multiple Russia WireGuard endpoints in batch.")
    return entries

def split_waves(plans,pilot_version):
    """First wave: known version plus exactly one representative of every new version."""
    seen={pilot_version}; first=[]; later=[]
    for p in sorted(plans,key=lambda x:x["node"]["id"]):
        version=p["node"]["xray_version"]
        if version==pilot_version or version not in seen:
            first.append(p);seen.add(version)
        else:later.append(p)
    return first,later

def apply_batch(root):
    if any((root/f).exists() and journal(root/f).get("phase")!="restored" for f in (BATCH,NEXT)):
        problem("A batch is already configured. Use status / confirm batch / rollback.")
    pilotj=journal(root/PILOT)
    if pilotj["phase"]!="verified":problem("Pilot not verified.")
    req=journal(root/PENDING)
    bundle=unpack(BUNDLE_PREFIX,getpass.getpass("Paste group code from Russia (hidden): ").strip())
    entries=validate_bundle(bundle,req)
    panel,node=panel_containers();call(panel,{"op":"verify","plans":pilotj["plans"]})
    meta=call(panel,{"op":"inventory"});current={n["id"]:n for n in meta["nodes"]}
    local=current.get(req["pilot_node"])
    if not local or local["xray_version"]!=req["pilot_version"]:problem("Pilot Xray version changed since the request.")
    source=next(n for n in req["nodes"] if n["id"]==bundle["source_id"])
    if current.get(source["id"])!=source:problem("Russia Node inventory changed since request.")
    pilot_out=next(o for o in pilotj["plans"][0]["after"]["outbounds"] if o.get("tag")==pilotj["plans"][0]["tag"])
    pilot_settings=pilot_out["settings"]; pilot_peer=pilot_settings["peers"][0]
    for e in entries:
        t=e["token"]
        if (f"{t['host']}:{t['port']}"!=pilot_peer["endpoint"] or t["server"]!=pilot_peer["publicKey"]
                or t["private"]==pilot_settings["secretKey"] or t["ip"]+"/32" in pilot_settings["address"]):
            problem("Batch is not using the verified pilot's Russia endpoint, or reuses its identity.")
    plans=[]
    for e in entries:
        n=e["node"]
        if current.get(n["id"])!=n:problem("Node inventory changed since request. No batch update made.")
        cfg=call(panel,{"op":"get","core":n["core_id"]})["config"]
        plans.append(make_plan(n,cfg,ruyt.token_decode(ruyt.token_encode(e["token"]),False)))
    first,later=split_waves(plans,req["pilot_version"])
    verify_configs(node,first)
    for p in first:ruyt.say(f"Stage 1: {p['node']['name']} | Xray {p['node']['xray_version']}")
    for p in later:ruyt.say(f"Stage 2 (after real verification): {p['node']['name']} | Xray {p['node']['xray_version']}")
    for x in bundle["skipped"]:ruyt.say(f"Skip: {x['name']} ({x['reason']})")
    ruyt.say("Stage 1 includes one representative per previously untested Xray version. Panel restarts; test actual playback on EVERY Stage 1 Node.")
    if not ruyt.yes(f"Apply first stage to {len(first)} Nodes only?"):return
    stage={"version":VERSION,"phase":"prepared","request_hash":digest(req),"first_ids":sorted(p["node"]["id"] for p in first),
           "remaining":later,"source":source,"pilot_version":req["pilot_version"]}
    if (root/STAGE).exists() and journal(root/STAGE).get("request_hash")!=stage["request_hash"]:
        problem("Existing staging record belongs to a different request.")
    write_journal(root/STAGE,stage)
    apply_transaction(panel,None,first,root/BATCH,"batch-stage-1")
    stage["phase"]="awaiting-real-verification";write_journal(root/STAGE,stage)
    ruyt.say("Test every Stage 1 Node. When confirmed, select Confirm stage 1 / apply remaining. Do not generate another group code.")

def confirm_batch(root):
    stage=journal(root/STAGE);first=journal(root/BATCH);pilotj=journal(root/PILOT)
    if stage["phase"] in ("completed","final-verified"):ruyt.say("No remaining Nodes in this batch.");return
    if pilotj["phase"]!="verified" or first["phase"] not in ("awaiting-real-verification","verified"):
        problem("Pilot or Stage 1 is not ready for verification.")
    if sorted(p["node"]["id"] for p in first["plans"])!=stage["first_ids"]:
        problem("Stage 1 roster changed; refusing to apply remaining Nodes.")
    panel,node=panel_containers()
    call(panel,{"op":"verify","plans":pilotj["plans"]})
    call(panel,{"op":"verify","plans":first["plans"]})
    meta=call(panel,{"op":"inventory"});current={n["id"]:n for n in meta["nodes"]}
    if current.get(stage["source"]["id"])!=stage["source"]:problem("Russia Node inventory changed.")
    for p in [*pilotj["plans"],*first["plans"]]:
        n=current.get(p["node"]["id"],{})
        if n.get("xray_version")!=p["node"]["xray_version"] or n.get("status")!="connected":
            problem("A pilot changed version or is no longer connected.")
    for p in first["plans"]:ruyt.say(f"Verify actual traffic: {p['node']['name']} | Xray {p['node']['xray_version']}")
    if not ruyt.yes("Have ALL these Nodes passed real playback and Russia WireGuard traffic tests?"):return
    first["phase"]="verified";write_journal(root/BATCH,first)
    later=stage["remaining"]
    if later:
        if (root/NEXT).exists() and journal(root/NEXT).get("phase")!="restored":
            problem("Stage 2 already assigned or awaiting recovery; use status.")
        for p in later:
            if current.get(p["node"]["id"])!=p["node"]:problem("Remaining Node inventory changed; no further changes applied.")
            if call(panel,{"op":"get","core":p["node"]["core_id"]})["config"]!=p["old"]:
                problem("Original Core changed since first stage; no further changes applied.")
        verify_configs(node,later)
        for p in later:ruyt.say("Remaining target: "+p["node"]["name"])
        if not ruyt.yes(f"Apply remaining {len(later)} Nodes? Panel will restart."):return
        apply_transaction(panel,None,later,root/NEXT,"batch-stage-2")
        ruyt.say("Test actual traffic individually on every remaining Node.")
    stage["phase"]="completed";write_journal(root/STAGE,stage)
    ruyt.say("Batch assignments completed. Original Core and Russia Node were never edited.")


def confirm_final(root):
    stage=journal(root/STAGE)
    if stage["phase"]=="final-verified":ruyt.say("Batch already verified.");return
    if stage["phase"]!="completed":problem("Complete the preceding batch stages first.")
    panel,_=panel_containers()
    checks=[journal(root/PILOT),journal(root/BATCH)]
    if stage["remaining"]:checks.append(journal(root/NEXT))
    actual=call(panel,{"op":"inventory"});current={n["id"]:n for n in actual["nodes"]}
    for j in checks:
        if j["phase"] not in ("verified","awaiting-real-verification"):problem("A managed operation is not ready.")
        call(panel,{"op":"verify","plans":j["plans"]})
        for p in j["plans"]:
            n=current.get(p["node"]["id"],{})
            if n.get("status")!="connected" or n.get("xray_version")!=p["node"]["xray_version"]:
                problem("A managed Node changed version or is not connected.")
            ruyt.say("Check "+p["node"]["name"])
    if not ruyt.yes("Have ALL managed Nodes passed real playback and Russia WireGuard traffic tests?"):return
    if stage["remaining"]:
        j=checks[-1];j["phase"]="verified";write_journal(root/NEXT,j)
    stage["phase"]="final-verified";write_journal(root/STAGE,stage)
    ruyt.say("All managed Nodes verified by operator.")


def status(root):
    panel,_=panel_containers()
    if (root/STAGE).exists():
        stage=journal(root/STAGE);ruyt.say("Group stage: "+stage["phase"])
        if stage["phase"] not in ("completed","final-verified"):
            for p in stage["remaining"]:ruyt.say(" - Pending: "+p["node"]["name"])
    for path in (root/PILOT,root/BATCH,root/NEXT):
        if not path.exists():continue
        j=journal(path);ruyt.say(f"{path.name}: {j['phase']}")
        for p in j["plans"]:ruyt.say(f" - {p['node']['name']} | original Core {p['node']['core_id']} | {p['clone_name']} | peer {p['peer_name']}")
        if j["phase"] in ("awaiting-real-verification","verified","assigned"):
            try:call(panel,{"op":"verify","plans":j["plans"]});ruyt.say("DB assignment OK (not proof of live traffic).")
            except ruyt.Problem as e:ruyt.say("Verification: "+str(e))

def rollback(root,individual=False):
    paths=[p for p in (root/PILOT,root/BATCH,root/NEXT) if p.exists() and journal(p)["phase"]!="restored"]
    if not paths:problem("No active or pending pilot/batch to restore.")
    for i,p in enumerate(paths,1):ruyt.say(f"{i}. {p.name}")
    path=paths[0] if len(paths)==1 else paths[ruyt.choose(paths,"Which operation to restore")]
    j=journal(path);plans=j["plans"]
    if individual:
        for i,p in enumerate(plans,1):ruyt.say(f"{i}. {p['node']['name']}")
        plans=[plans[ruyt.choose(plans,"Restore only this Node")]]
    if not ruyt.yes("Restore original Core assignment(s), remove only exact managed clones, restart panel?"):return
    panel,node=panel_containers()
    call(panel,{"op":"rollback","plans":plans},timeout=180)
    reload_panel(panel,node if path.name==PILOT else None,expected="restore")
    if individual and len(j["plans"])>1:
        ids={p["node"]["id"] for p in plans};j["plans"]=[p for p in j["plans"] if p["node"]["id"] not in ids]
    else:j["phase"]="restored"
    write_journal(path,j)
    ruyt.say("Original Core assignment(s) restored. Revoke corresponding peers on Russia separately.")
    for p in plans:ruyt.say("Peer: "+p["peer_name"])

def preflight(root):
    p,node=panel_containers();m=call(p,{"op":"inventory"});n=select_local(m,local_addrs())
    cfg=call(p,{"op":"get","core":n["core_id"]})["config"]
    if not docker_core_test(node,cfg):problem("Existing Core failed standalone Xray validation; no changes made.")
    ruyt.say("PASS: known schema, PostgreSQL, no shared cache, local Node "+str(n["name"]))
    ruyt.say("Core "+str(n["core_id"])+" assigned to "+str(sum(x["core_id"]==n["core_id"] for x in m["nodes"]))+" Nodes")
    for x in m["nodes"]:ruyt.say(f"{x['id']} | {x['name']} | {x['status']} | Xray {x['xray_version']} | Core {x['core_id']}")
    ruyt.say("No changes made.")

def show_request(root):
    req=journal(root/PENDING)
    ruyt.say(pack(REQUEST_PREFIX if req.get("v")==2 else "ruytpg-req1.",req))

ACTIONS={"preflight":preflight,"pilot":pilot,"confirm-pilot":confirm_pilot,
         "request":request_batch,"show-request":show_request,"issue":issue_batch,
         "show-bundle":show_bundle,"forget-bundle":lambda root:show_bundle(root,True),
         "apply":apply_batch,"confirm-batch":confirm_batch,"confirm-final":confirm_final,"status":status,
         "rollback":rollback,"remove":lambda root:rollback(root,True)}

def run(action,root):
    if os.geteuid()!=0:problem("PasarGuard Mass Connect needs authorized root access.")
    ACTIONS[action](root)

def menu(root,role):
    if os.geteuid()!=0:problem("PasarGuard Mass Connect needs authorized root access.")
    options=(
        [("Generate peers from group request","issue"),("Show saved group code","show-bundle"),("Forget saved secret code (keep peers)","forget-bundle")]
        if role=="russia" else
        [("Read-only preflight","preflight"),("Configure local pilot","pilot"),("Confirm successful pilot","confirm-pilot"),
         ("Generate group request","request"),("Show saved group request","show-request"),("Import group code / Stage 1","apply"),
         ("Confirm Stage 1 / apply remaining Nodes","confirm-batch"),("Confirm all Nodes after final checks","confirm-final"),("List managed Nodes / status","status"),
         ("Remove one Node integration","remove"),("Rollback one operation","rollback")]
    )
    while True:
        ruyt.say("\n=== PASARGUARD MASS CONNECT / "+role.upper()+" ===")
        for i,(label,action) in enumerate(options,1):ruyt.say(f"{i}) {label}")
        ruyt.say("0) Back")
        c=ruyt.ask("Select")
        if c=="0":return
        try:i=int(c)-1
        except ValueError:i=-1
        if not 0<=i<len(options):ruyt.say("Invalid selection.");continue
        ruyt.guard(lambda:run(options[i][1],root))

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=list(ACTIONS))
    opt=parser.parse_args(argv)
    if os.geteuid()!=0:problem("Run as root.")
    os.umask(0o077);ROOT.mkdir(parents=True,exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid!=0:problem("Unsafe state directory.")
    ROOT.chmod(0o700)
    with (ROOT/".lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        ruyt.say("RU-YT PasarGuard staged connector "+VERSION)
        run(opt.action,ROOT)

if __name__=="__main__":
    try:main()
    except BlockingIOError:ruyt.say("ERROR: Close other RU-YT menu/process before continuing.");sys.exit(1)
    except ruyt.Problem as e:ruyt.say("ERROR: "+str(e));sys.exit(1)
    except (KeyboardInterrupt,EOFError):ruyt.say("Cancelled.");sys.exit(1)
    except Exception as e:ruyt.say("ERROR: "+type(e).__name__+"; no secret values were printed. Check journal/status before retrying.");sys.exit(1)
