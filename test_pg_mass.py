"""Offline regression tests; never connects to real nodes or changes a live database."""
import base64, copy, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import pg_mass as m
import ruyt

def node(i,name,addr,version="25.12.1",status="connected",core=1):
    return {"id":i,"name":name,"address":addr,"status":status,"xray_version":version,"core_id":core}

def request():
    return {"v":1,"id":"0123456789abcdef","pilot_node":2,"pilot_version":"25.12.1","nodes":[
        node(2,"local","127.0.0.1",core=3),
        node(36,"ru","192.0.2.100"),
        *[node(i,"node-"+str(i),"198.51.100."+str(i)) for i in range(10,20)]
    ]}

def key(i):return base64.b64encode(bytes([i])*32).decode()
def token(i):
    return {"v":2,"demo":False,"id":f"{i:016x}","name":f"peer-{i}","host":"192.0.2.100","port":51820,"ip":f"10.203.197.{i}","private":key(i),"server":key(255)}
def bundle(req):
    source,eligible,skipped=m.choose_batch_nodes(req,{"192.0.2.100"})
    return {"v":1,"request_id":req["id"],"request_hash":m.digest(req),"source_id":source["id"],"source_address":source["address"],"entries":[{"node":n,"token":token(n["id"])} for n in eligible],"skipped":skipped}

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
        r=request();r["nodes"][2]["status"]="disabled";r["nodes"][3]["xray_version"]="old"
        self.assertEqual(len(m.choose_batch_nodes(r,{"192.0.2.100"})[1]),8)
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
