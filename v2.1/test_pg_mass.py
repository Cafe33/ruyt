"""Offline regression tests; never connects to real nodes or changes a live database."""
import base64, copy, json, subprocess, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import pg_mass as m
import ruyt

def node(i,name,addr,version="25.12.1",status="connected",core=1):
    return {"id":i,"name":name,"address":addr,"status":status,"xray_version":version,"core_id":core}

def request():
    return {"v":2,"id":"0123456789abcdef","pilot_node":2,"pilot_version":"25.12.1","nodes":[
        node(2,"local","127.0.0.1",core=3),
        node(36,"ru","192.0.2.100"),
        *[node(i,"node-"+str(i),"198.51.100."+str(i)) for i in range(10,20)]
    ]}

def key(i):return base64.b64encode(bytes([i])*32).decode()
def token(i):
    return {"v":2,"demo":False,"id":f"{i:016x}","name":f"peer-{i}","host":"192.0.2.100","port":51820,"ip":f"10.203.197.{i}","private":key(i),"server":key(255)}
def bundle(req):
    source,eligible,skipped=m.choose_batch_nodes(req,{"192.0.2.100"})
    return {"v":2,"request_id":req["id"],"request_hash":m.digest(req),"source_id":source["id"],"source_address":source["address"],"entries":[{"node":n,"token":token(n["id"])} for n in eligible],"skipped":skipped}

class TestMass(unittest.TestCase):
    def test_group_excludes_russia_and_pilot(self):
        src,wanted,skipped=m.choose_batch_nodes(request(),{"192.0.2.100"})
        self.assertEqual(src["id"],36)
        self.assertEqual(len(wanted),10)
        self.assertEqual({x["id"] for x in skipped},{2,36})
    def test_source_not_found_or_ambiguous(self):
        r=request()
        with self.assertRaises(ruyt.Problem):m.choose_batch_nodes(r,{"192.0.2.50"})
        r["nodes"][2]["address"]="192.0.2.100"
        with self.assertRaises(ruyt.Problem):m.choose_batch_nodes(r,{"192.0.2.100"})
    def test_skip_unsupported(self):
        r=request();r["nodes"][2]["status"]="disabled";r["nodes"][3]["xray_version"]=""
        self.assertEqual(len(m.choose_batch_nodes(r,{"192.0.2.100"})[1]),8)
    def test_multi_version_waves(self):
        r=request()
        r["nodes"][2]["xray_version"]="26.10.21"
        r["nodes"][3]["xray_version"]="26.10.21"
        r["nodes"][4]["xray_version"]="26.10.31"
        r["nodes"][5]["xray_version"]="26.10.31"
        src,wanted,skipped=m.choose_batch_nodes(r,{"192.0.2.100"})
        self.assertEqual(len(wanted),10)
        first,later=m.split_waves([{"node":n} for n in wanted],r["pilot_version"])
        self.assertEqual(len(first),8)
        self.assertEqual(len(later),2)
        self.assertEqual({p["node"]["xray_version"] for p in later},{"26.10.21","26.10.31"})
        self.assertEqual({p["node"]["id"] for p in first+later},{n["id"] for n in wanted})
    def test_user_inventory_all_11(self):
        r=request()
        versions=["26.10.21","26.10.31","26.3.27","26.10.31","26.10.31","26.10.31","26.10.21","26.10.31","26.3.27","26.10.31"]
        for n,version in zip(r["nodes"][2:],versions):n["xray_version"]=version
        r["pilot_version"]="26.3.27";r["nodes"][0]["xray_version"]="26.3.27"
        b=bundle(r)
        self.assertEqual(len(m.validate_bundle(b,r)),10)
        first,later=m.split_waves([{"node":e["node"]} for e in b["entries"]],r["pilot_version"])
        self.assertEqual((len(first),len(later)),(4,6))
    def test_staged_batch_end_to_end_mock(self):
        r=request()
        versions=["26.10.21","26.10.31","26.3.27","26.10.31","26.10.31","26.10.31","26.10.21","26.10.31","26.3.27","26.10.31"]
        for n,v in zip(r["nodes"][2:],versions):n["xray_version"]=v
        r["pilot_version"]="26.3.27";r["nodes"][0]["xray_version"]="26.3.27"
        cfg={"inbounds":[{"tag":"proxy","protocol":"vless","settings":{"clients":[]}}],
             "outbounds":[{"tag":"direct","protocol":"freedom"}]}
        current=copy.deepcopy(r["nodes"])
        applied=[]
        def fake_call(panel,payload,timeout=60):
            if payload["op"]=="inventory":return {"nodes":copy.deepcopy(current)}
            if payload["op"]=="get":return {"config":copy.deepcopy(cfg)}
            if payload["op"]=="verify":return {"results":[]}
            raise AssertionError(payload["op"])
        def fake_apply(panel,node,plans,path,kind):
            applied.append([p["node"]["id"] for p in plans])
            m.write_journal(path,{"phase":"awaiting-real-verification","plans":plans})
            for p in plans:
                next(n for n in current if n["id"]==p["node"]["id"])["core_id"]=100+p["node"]["id"]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);pilot=copy.deepcopy(r["nodes"][0]);pilot["core_id"]=1
            m.write_journal(root/m.PILOT,{"phase":"verified","plans":[m.make_plan(pilot,cfg,token(2))]})
            m.write_journal(root/m.PENDING,r)
            with patch.object(m,"panel_containers",return_value=("panel","node")),patch.object(m,"call",side_effect=fake_call),patch.object(m,"apply_transaction",side_effect=fake_apply),patch.object(m,"verify_configs"),patch.object(m.getpass,"getpass",return_value=m.pack(m.BUNDLE_PREFIX,bundle(r))),patch.object(ruyt,"yes",return_value=True):
                m.apply_batch(root)
                self.assertEqual(len(applied[0]),4)
                self.assertEqual(m.journal(root/m.STAGE)["phase"],"awaiting-real-verification")
                # A changed representative must stop Stage 2.
                representative=next(n for n in current if n["id"]==applied[0][0])
                old=representative["xray_version"];representative["xray_version"]="changed"
                with self.assertRaises(ruyt.Problem):m.confirm_batch(root)
                self.assertEqual(len(applied),1)
                representative["xray_version"]=old
                m.confirm_batch(root)
                self.assertEqual(len(applied[1]),6)
                self.assertEqual(len(set(applied[0]+applied[1])),10)
                self.assertNotIn(36,applied[0]+applied[1]);self.assertNotIn(2,applied[0]+applied[1])
                m.confirm_final(root)
                self.assertEqual(m.journal(root/m.STAGE)["phase"],"final-verified")
    def test_local_selection(self):
        self.assertEqual(m.select_local({"nodes":request()["nodes"]},{"127.0.0.1"})["id"],2)
        with self.assertRaises(ruyt.Problem):m.select_local({"nodes":request()["nodes"]},{"127.0.0.1","192.0.2.100"})
    def test_bundle(self):
        r=request();b=bundle(r)
        self.assertEqual(m.unpack(m.BUNDLE_PREFIX,m.pack(m.BUNDLE_PREFIX,b)),b)
        self.assertEqual(len(m.validate_bundle(b,r)),10)
        for field in ("ip","private","id"):
            broken=copy.deepcopy(b);broken["entries"][1]["token"][field]=broken["entries"][0]["token"][field]
            with self.assertRaises(ruyt.Problem):m.validate_bundle(broken,r)
        broken=copy.deepcopy(b);broken["entries"][0]["token"]["server"]=key(253)
        with self.assertRaises(ruyt.Problem):m.validate_bundle(broken,r)
        broken=copy.deepcopy(b);broken["entries"][0]["node"]=r["nodes"][1]
        with self.assertRaises(ruyt.Problem):m.validate_bundle(broken,r)
    def test_no_shared_config_mutation(self):
        cfg={"inbounds":[{"tag":"proxy","protocol":"vless","settings":{"clients":[]}}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"block"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}}
        original=copy.deepcopy(cfg);r=request();plans=[m.make_plan(n,cfg,token(n["id"])) for n in r["nodes"][2:]]
        self.assertEqual(cfg,original)
        self.assertEqual(len({p["clone_name"] for p in plans}),10)
        self.assertEqual(len({p["after"]["outbounds"][-1]["settings"]["secretKey"] for p in plans}),10)
        for p in plans:
            self.assertEqual(p["after"]["inbounds"],cfg["inbounds"])
            self.assertEqual(p["after"]["outbounds"][:-1],cfg["outbounds"])
            self.assertEqual(p["after"]["routing"]["rules"][0],cfg["routing"]["rules"][0])
            self.assertEqual(p["after"]["routing"]["rules"][-1],cfg["routing"]["rules"][-1])
        with self.assertRaises(ruyt.Problem):m.make_plan(r["nodes"][1],cfg,token(36))
    def test_xray_stdin_validation(self):
        cfg={"confidential":"example secret"}
        for rc,expected in [(0,True),(1,False)]:
            with patch.object(m.subprocess,"run",return_value=subprocess.CompletedProcess([],rc,"","")) as run:
                self.assertIs(m.docker_core_test("node",cfg),expected)
                args,kwargs=run.call_args
                self.assertIn("run -test -config stdin:",args[0][-1])
                self.assertNotIn("mktemp",args[0][-1])
                self.assertEqual(json.loads(kwargs["input"]),cfg)
                self.assertNotIn("example secret",str(args))
    def test_transaction_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"j.json"
            with patch.object(m,"call",side_effect=[ruyt.Problem("test write refusal"),{"results":[{"state":"already restored"}]}]),patch.object(m,"reload_panel") as reload:
                with self.assertRaises(ruyt.Problem):m.apply_transaction("panel",None,[{}],f,"pilot")
            reload.assert_not_called()
            self.assertEqual(m.journal(f)["phase"],"restored")
    def test_transaction_rollback_after_reload_failure(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"j.json"
            with patch.object(m,"call",side_effect=[{"created":[{"node_id":2,"core_id":10}]},{"results":[{"state":"restored"}]}]),patch.object(m,"reload_panel",side_effect=[ruyt.Problem("test reload refusal"),None]) as reload:
                with self.assertRaises(ruyt.Problem):m.apply_transaction("panel",None,[{}],f,"pilot")
            self.assertEqual(reload.call_count,2)
            self.assertEqual(m.journal(f)["phase"],"restored")

if __name__=="__main__":unittest.main()
