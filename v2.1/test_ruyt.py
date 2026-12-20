#!/usr/bin/env python3
"""Offline v2 integration tests. No real panel, root, kernel or network required."""
import copy,json,re,sqlite3,subprocess,sys,tempfile,unittest
from pathlib import Path
import ruyt
ROOT=Path(__file__).resolve().parent
BASE={"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}],
      "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"blocked"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}}
def run(state,answers):
    p=subprocess.run([sys.executable,str(ROOT/'ruyt.py'),'--demo','--state',str(state)],input="\n".join(answers)+"\n",capture_output=True,text=True,check=True)
    assert "ERROR:" not in p.stdout, p.stdout
    return p.stdout
def red(s):return re.sub(r"ruyt[12]\.[A-Za-z0-9_-]+","ruyt2.[DEMO_CODE_REDACTED]",s)
class Tests(unittest.TestCase):
    def test_two_terminals(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);r=d/"russia";g=d/"germany";p=d/"panel.json";p.write_text(json.dumps(BASE))
            a=run(r,["1","1","0","0"]);code=re.search(r"ruyt2\.[A-Za-z0-9_-]+",a).group()
            print("\nRUSSIA TERMINAL\n",red(a))
            b=run(g,["2","1",code,str(p),"y","2","0","0"])
            print("\nDESTINATION TERMINAL\n",red(b))
            cfg=json.loads(p.read_text());out=cfg["outbounds"][-1]
            self.assertEqual(cfg["outbounds"][:-1],BASE["outbounds"])
            self.assertEqual(out["settings"]["mtu"],1280)
            self.assertEqual(set(cfg["routing"]["rules"][1]["domain"]),set(ruyt.group_domains(ruyt.DEFAULT_GROUPS)))
            for _ in range(9):run(r,["1","1","0","0"])
            peerlist=run(r,["1","2","0","0"]);print("\n10 PEERS\n",red(peerlist))
            state=json.loads((r/"server.json").read_text())
            self.assertEqual(len(state["peers"]),10);self.assertEqual(len({x["ip"] for x in state["peers"]}),10)
            run(r,["1","3","5","y","0","0"])
            after=json.loads((r/"server.json").read_text())
            self.assertEqual(after["peers"],[x for i,x in enumerate(state["peers"]) if i!=4])
            run(g,["2","4","1,3","y","0","0"])
            new=json.loads(p.read_text())
            self.assertEqual(set(new["routing"]["rules"][1]["domain"]),set(ruyt.group_domains(["youtube","speedtest"])))
            self.assertEqual(new["outbounds"][-1]["settings"]["secretKey"],out["settings"]["secretKey"])
            run(g,["2","3","1","y","0","0"])
            self.assertEqual(json.loads(p.read_text()),BASE)
            run(r,["1","4","y","0","0"])
            self.assertFalse((r/"server.json").exists())
            with self.assertRaises(ruyt.Problem):ruyt.token_decode(code,False)
            self.assertIn("MTU = 1280",ruyt.server_config({"wan":"net0","port":51820,"private":"dummy","peers":[]}))
            t=ruyt.token_decode(code,True);t["v"]=1
            old=ruyt.token_encode(t).replace("ruyt2.","ruyt1.",1)
            self.assertEqual(ruyt.token_decode(old,True)["id"],t["id"])
    def test_sqlite_compare_and_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"x-ui.db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                db.execute("INSERT INTO settings VALUES(?,?)",("xrayTemplateConfig",json.dumps(BASE)))
                db.execute("INSERT INTO settings VALUES(?,?)",("unrelated","keep"))
            val=ruyt.sqlite_template(path)[1];self.assertEqual(val,BASE)
            candidate=copy.deepcopy(BASE);candidate["outbounds"].append({"tag":"ruyt-demo","protocol":"wireguard"})
            ruyt.sqlite_cas(path,BASE,candidate)
            self.assertEqual(ruyt.sqlite_template(path)[1],candidate)
            with self.assertRaises(ruyt.Problem):ruyt.sqlite_cas(path,BASE,BASE)
            ruyt.sqlite_cas(path,candidate,BASE)
            with sqlite3.connect(path) as db:self.assertEqual(db.execute("SELECT value FROM settings WHERE key='unrelated'").fetchone()[0],"keep")
    def test_failed_apply_rollback(self):
        class FailAfterWrite(ruyt.FilePanel):
            def put(self,cfg,expected=None):
                super().put(cfg,expected)
                if cfg!=BASE:raise ruyt.Problem("simulated reload failure")
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"panel.json";path.write_text(json.dumps(BASE))
            panel=FailAfterWrite(path,True)
            priv,pub=ruyt.keypair(True)
            outbound,rule=ruyt.objects({"id":"0123456789abcdef","private":priv,"server":pub,"ip":"10.203.197.2","host":"203.0.113.1","port":51820},[])
            change=ruyt.merge(BASE,outbound,rule)
            with self.assertRaises(ruyt.Problem):
                ruyt.apply_checked(panel,BASE,change,outbound["tag"],True,Path(temp)/"backup.json")
            self.assertEqual(panel.get(),BASE)

    def test_pg_dedicated_node(self):
        meta={"cores":[{"id":1,"name":"DE"},{"id":2,"name":"OTHER"}],"nodes":[{"id":11,"name":"DE","address":"de.local","core_id":1},{"id":22,"name":"OTHER","address":"remote","core_id":2}]}
        self.assertEqual(ruyt.select_pg_node(meta,{"de.local"})["id"],11)
        with self.assertRaises(ruyt.Problem):ruyt.select_pg_node(meta,{"elsewhere"})
        meta["nodes"].append({"id":33,"name":"SHARED","address":"other","core_id":1})
        with self.assertRaises(ruyt.Problem):ruyt.select_pg_node(meta,{"de.local"})
        compile(ruyt.PG_BODY,"PG_BODY","exec")
    def test_group_scope_and_runtime(self):
        self.assertNotIn("domain:google.com",ruyt.group_domains(ruyt.DEFAULT_GROUPS))
        priv,pub=ruyt.keypair(True)
        out,rule=ruyt.objects({"id":"0123456789abcdef","private":priv,"server":pub,"ip":"10.203.197.2","host":"203.0.113.1","port":51820},[])
        change=ruyt.merge(BASE,out,rule)
        live=copy.deepcopy(BASE);live["outbounds"].append({"tag":"extra","protocol":"freedom"})
        result=ruyt.runtime_candidate(live,BASE,change)
        self.assertEqual(result["outbounds"][0],BASE["outbounds"][0])
        self.assertIn({"tag":"extra","protocol":"freedom"},result["outbounds"])
        self.assertEqual(ruyt.managed_signature(result),ruyt.managed_signature(change))
if __name__=="__main__":unittest.main(verbosity=2)
