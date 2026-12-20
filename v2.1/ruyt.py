#!/usr/bin/env python3
"""RU-YT: Russian WireGuard exit and selective Xray routing manager."""
import argparse, base64, copy, fcntl, getpass, ipaddress, json
import os, re, secrets, shutil, subprocess, sys, tempfile, time, socket, sqlite3, ipaddress
from pathlib import Path


IFACE = "ruyt0"
NET = ipaddress.IPv4Network("10.203.197.0/24")
PORT = 51820
CONF = Path("/etc/wireguard/ruyt0.conf")
SYSCTL = Path("/etc/sysctl.d/90-ruyt.conf")
DOMAINS = ["domain:youtube.com", "domain:youtu.be", "domain:youtube-nocookie.com",
           "domain:googlevideo.com", "domain:ytimg.com", "domain:yt.be",
           "full:youtubei.googleapis.com", "full:youtube.googleapis.com",
           "full:youtubeembeddedplayer.googleapis.com", "domain:youtubeeducation.com"]
PREFIX = "ruyt2."
MTU = 1280
ADS = ["domain:doubleclick.net","domain:googlesyndication.com","domain:googleadservices.com",
       "domain:adservice.google.com","domain:adform.net","domain:adnxs.com","domain:adsrvr.org",
       "domain:advertising.com","domain:amazon-adsystem.com","domain:criteo.com","domain:criteo.net",
       "domain:taboola.com","domain:outbrain.com","domain:pubmatic.com","domain:rubiconproject.com",
       "domain:openx.net","domain:smartadserver.com","domain:contextweb.com","domain:casalemedia.com",
       "domain:moatads.com","domain:adroll.com","domain:adcolony.com","domain:unityads.unity3d.com",
       "domain:applovin.com","domain:inmobi.com","domain:advertising.yahoo.com","domain:scorecardresearch.com",
       "domain:adserver.com","domain:adtech.de","domain:adsafeprotected.com","domain:adition.com",
       "domain:media.net","domain:yieldmo.com","domain:sharethrough.com","domain:bidtheatre.com",
       "domain:teads.tv","domain:sonobi.com","domain:sovrn.com","domain:lijit.com","domain:adtrafficquality.google",
       "domain:ads.linkedin.com","domain:ads-twitter.com","domain:ads.tiktok.com","domain:ads.reddit.com"]
SPEED = ["domain:speedtest.net","domain:ookla.com","domain:ooklaserver.net","domain:speedtestcustom.com",
         "domain:cdnst.net","domain:fast.com","domain:openspeedtest.com","domain:speedcheck.org",
         "domain:nperf.com","domain:testmy.net","domain:measurementlab.net","domain:speed.cloudflare.com",
         "domain:speedtest.org","domain:speedof.me"]
GROUPS = {"youtube":DOMAINS, "ads":ADS, "speedtest":SPEED}
GEO_GROUPS = {"youtube":"geosite:youtube","ads":"geosite:category-ads-all","speedtest":"geosite:category-speedtest"}
DEFAULT_GROUPS = tuple(GROUPS)

class Problem(Exception): pass
def say(s): print(s, flush=True)
def ask(s, default=None):
    val = input(s + (f" [{default}]" if default is not None else "") + ": ").strip()
    return val or default or ""
def yes(s): return ask(s + " (y/N)").lower() == "y"
def cmd(*args, data=None, allow=False):
    p = subprocess.run(args, input=data, text=True, capture_output=True)
    if p.returncode and not allow:
        detail=re.sub(r"[A-Za-z0-9+/]{43}=", "[KEY REDACTED]",p.stderr.strip())
        detail=re.sub(r"(?i)(password|token|secretKey)\s*[:=]\s*[^\s]+",r"\1=[REDACTED]",detail)
        say("DETAIL: "+detail[:400] if detail else "DETAIL: no error text")
        raise Problem(f"Command failed: {args[0]} {args[1] if len(args)>1 else ''} (exit {p.returncode}).")
    return p
def atomic(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ruyt-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def save(path, obj): atomic(path, json.dumps(obj, indent=2, ensure_ascii=False)+"\n")
def read(path, default=None):
    if not Path(path).exists(): return copy.deepcopy(default)
    return json.loads(Path(path).read_text())
def ipv4(s):
    try: return str(ipaddress.IPv4Address(s))
    except ValueError: raise Problem("Enter a valid IPv4 address.")
def port(s):
    try:
        x = int(s)
        if not 1 <= x <= 65535: raise ValueError()
        return x
    except ValueError: raise Problem("Port must be 1-65535.")
def label(s):
    if not s or len(s)>64 or any(ord(c)<32 or ord(c)==127 for c in s):
        raise Problem("Enter a name of 1-64 characters without control characters.")
    return s
def check_key(s):
    try:
        if len(base64.b64decode(s, validate=True)) != 32: raise ValueError()
    except Exception: raise Problem("Invalid WireGuard key.")
    return s
def keypair(demo):
    if demo:
        return tuple(base64.b64encode(secrets.token_bytes(32)).decode() for _ in range(2))
    priv = cmd("wg","genkey").stdout.strip()
    pub = cmd("wg","pubkey",data=priv+"\n").stdout.strip()
    return check_key(priv), check_key(pub)
def token_encode(o):
    return PREFIX+base64.urlsafe_b64encode(json.dumps(o,separators=(",",":")).encode()).decode().rstrip("=")
def token_decode(code, demo):
    try:
        if not code.startswith((PREFIX,"ruyt1.")) or len(code)>4096: raise ValueError()
        raw=code.split(".",1)[1]; o=json.loads(base64.urlsafe_b64decode(raw+"="*(-len(raw)%4)))
        if o["v"] not in (1,2) or o["demo"] is not demo: raise ValueError()
        if not re.fullmatch(r"[a-f0-9]{16}",o["id"]): raise ValueError()
        o["host"]=ipv4(o["host"]); o["port"]=port(o["port"]); label(o["name"])
        if ipaddress.IPv4Address(o["ip"]) not in NET or o["ip"] in (str(NET.network_address),str(NET.broadcast_address),str(NET[1])): raise ValueError()
        check_key(o["private"]); check_key(o["server"])
        return o
    except Exception: raise Problem("Invalid connection code, or demo/production mode mismatch.")
def server_config(s):
    wan=s["wan"]; p=s["port"]
    # Rules are dedicated to this interface and subnet. Do not flush global firewall tables.
    filters=[
      f"iptables -w -I INPUT 1 -p udp --dport {p} -m comment --comment RUYT-PORT -j ACCEPT",
      f"iptables -w -I INPUT 1 -i {IFACE} -j DROP",
      f"iptables -w -I FORWARD 1 -o {IFACE} -i {wan} -d {NET} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
      f"iptables -w -I FORWARD 1 -i {IFACE} -o {wan} -s {NET} -j ACCEPT",
    ]
    for block in ("0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8",
                  "169.254.0.0/16","172.16.0.0/12","192.168.0.0/16","224.0.0.0/4","240.0.0.0/4"):
        filters.append(f"iptables -w -I FORWARD 1 -i {IFACE} -d {block} -j DROP")
    # Block forwarding to interfaces other than the chosen uplink.
    filters.append(f"iptables -w -I FORWARD 1 -i {IFACE} ! -o {wan} -j DROP")
    nat=f"iptables -w -t nat -A POSTROUTING -s {NET} -o {wan} -m comment --comment RUYT-NAT -j MASQUERADE"
    filters.append(nat)
    def inverse(line):
        return line.replace(" -I "," -D ").replace(" 1 "," ",1) if " -I " in line else line.replace(" -A "," -D ")
    lines=["[Interface]",f"Address = {NET[1]}/24",f"ListenPort = {p}",f"PrivateKey = {s['private']}", f"MTU = {MTU}"]
    lines += ["PostUp = "+x for x in filters]
    lines += ["PostDown = "+inverse(x)+" || true" for x in reversed(filters)]
    for peer in s["peers"]:
        lines += ["","[Peer]",f"PublicKey = {peer['public']}",f"AllowedIPs = {peer['ip']}/32"]
    return "\n".join(lines)+"\n"

class Manager:
    def __init__(self, path, demo):
        self.path=path; self.demo=demo
        self.server=path/"server.json"; self.dest=path/"destinations.json"
        self.conf=path/"ruyt0.conf" if demo else CONF
    def require_root(self):
        if not self.demo and os.geteuid()!=0: raise Problem("Russia mode needs root: sudo ruyt")
    def ensure_server(self):
        old=read(self.server)
        if old: return old
        self.require_root()
        host="203.0.113.10" if self.demo else public_ipv4()
        p=PORT
        if not self.demo:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe_sock:
                try:probe_sock.bind(("0.0.0.0",PORT))
                except OSError:
                    probe_sock.bind(("0.0.0.0",0));p=probe_sock.getsockname()[1]
        say(f"Auto detected Russia endpoint: {host}:{p}/UDP")
        if self.conf.exists() or (not self.demo and SYSCTL.exists()):
            raise Problem("Existing RU-YT config detected; refusing to overwrite it.")
        if self.demo: wan="demo0"
        else:
            needed=[x for x in ("wg","wg-quick","iptables","ip","systemctl","sysctl") if not shutil.which(x)]
            if needed:
                if not yes("Install missing WireGuard/firewall packages using apt?"): raise Problem("Required packages missing.")
                cmd("apt-get","update"); cmd("apt-get","install","-y","wireguard-tools","iptables","iproute2","procps")
            if cmd("ip","link","show",IFACE,allow=True).returncode==0: raise Problem("Interface already exists.")
            routes=json.loads(cmd("ip","-j","route","show","default").stdout)
            options=list(dict.fromkeys(r.get("dev","") for r in routes if r.get("dev")))
            wan=route_info().get("dev") or (options[0] if options else "")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",wan) or wan==IFACE: raise Problem("Invalid uplink interface.")
            cmd("ip","link","show",wan)
            for route in json.loads(cmd("ip","-j","route","show","table","all").stdout):
                dest=route.get("dst","default")
                if dest=="default": continue
                try:
                    if ipaddress.ip_network(dest,strict=False).overlaps(NET): raise Problem(f"Tunnel subnet overlaps existing route: {dest}")
                except TypeError: pass
                except ValueError: pass
            if not yes(f"Create WireGuard on {host}:{p}/UDP, enable IPv4 forwarding and add dedicated firewall/NAT rules?"): raise Problem("Cancelled.")
        private,public=keypair(self.demo)
        s={"host":host,"port":p,"wan":wan,"private":private,"public":public,"peers":[]}
        atomic(self.conf,server_config(s))
        if not self.demo:
            prev=cmd("sysctl","-n","net.ipv4.ip_forward").stdout.strip()
            try:
                atomic(SYSCTL,"net.ipv4.ip_forward=1\n")
                cmd("sysctl","-w","net.ipv4.ip_forward=1")
                cmd("systemctl","enable","--now",f"wg-quick@{IFACE}.service")
                cmd("wg","show",IFACE)
            except Exception:
                cmd("systemctl","disable","--now",f"wg-quick@{IFACE}.service",allow=True)
                self.conf.unlink(missing_ok=True); SYSCTL.unlink(missing_ok=True)
                cmd("sysctl","-w",f"net.ipv4.ip_forward={prev}",allow=True)
                raise
        save(self.server,s)
        say("Russia WireGuard initialized." + (" (SIMULATED)" if self.demo else " Ensure provider firewall allows the UDP port."))
        return s
    def apply_peers(self, old, new):
        self.require_root()
        atomic(self.conf,server_config(new))
        try:
            if not self.demo:
                raw=cmd("wg-quick","strip",str(self.conf)).stdout
                cmd("wg","syncconf",IFACE,"/dev/stdin",data=raw)
                cmd("ip","link","set","dev",IFACE,"mtu",str(MTU))
            save(self.server,new)
        except Exception:
            atomic(self.conf,server_config(old))
            if not self.demo:
                raw=cmd("wg-quick","strip",str(self.conf),allow=True)
                if raw.returncode==0:
                    cmd("wg","syncconf",IFACE,"/dev/stdin",data=raw.stdout,allow=True)
            raise
    def add_peer(self):
        s=self.ensure_server()
        usednames={x["name"] for x in s["peers"]}
        name=next(f"destination-{i:03}" for i in range(1,10000) if f"destination-{i:03}" not in usednames)
        ip=""
        say(f"Auto-assigned peer: {name}; actual public endpoint shown after handshake.")
        used={x["ip"] for x in s["peers"]}
        addr=next((str(a) for a in list(NET.hosts())[1:] if str(a) not in used),None)
        if not addr: raise Problem("No free tunnel addresses.")
        priv,pub=keypair(self.demo)
        ident=secrets.token_hex(8)
        peer={"id":ident,"name":name,"external":ip,"ip":addr,"public":pub}
        new=copy.deepcopy(s); new["peers"].append(peer); self.apply_peers(s,new)
        o={"v":2,"demo":self.demo,"id":ident,"name":name,"host":s["host"],"port":s["port"],"ip":addr,"private":priv,"server":s["public"]}
        try:save(self.path/("peer-code-"+ident+".json"),o)
        except OSError:say("WARNING: Could not retain a private recovery copy; save this code now.")
        say(f"Peer added: {name} | {ip or '-'} | {addr}")
        say("Connection code (secret, use for only one destination):")
        say(token_encode(o))
    def recover_peer_code(self,forget=False):
        rows=self.peers()
        if not rows:return
        i=choose(rows,"Select destination")
        f=self.path/("peer-code-"+rows[i]["id"]+".json")
        if not f.exists():raise Problem("No saved code for this peer (older or group-issued peer).")
        if forget:
            if yes("Forget recovery code while keeping the peer active?"):f.unlink()
        elif yes("Display the secret code in this terminal?"):
            t=read(f);say(token_encode(t))
    def mass_menu(self,role):
        if self.demo:raise Problem("Mass Connect uses real panel state; demo refuses all live operations.")
        mass_module().menu(self.path,role)
    def peers(self):
        s=read(self.server)
        if not s: say("Russia service not configured."); return []
        rows=s["peers"]; endpoints={}; handshakes={}; transfers={}
        if not self.demo:
            ep=cmd("wg","show",IFACE,"endpoints",allow=True)
            hs=cmd("wg","show",IFACE,"latest-handshakes",allow=True)
            endpoints=dict(x.split("\t",1) for x in ep.stdout.splitlines() if "\t" in x)
            handshakes=dict(x.split("\t",1) for x in hs.stdout.splitlines() if "\t" in x)
            tr=cmd("wg","show",IFACE,"transfer",allow=True)
            for line in tr.stdout.splitlines():
                parts=line.split()
                if len(parts)==3:transfers[parts[0]]=parts[1:]
        say(f"Russia endpoint: {s['host']}:{s['port']} | peers: {len(rows)}")
        if not self.demo:
            running=cmd("systemctl","is-active",f"wg-quick@{IFACE}.service",allow=True).stdout.strip()
            say(f"WireGuard systemd service: {running or 'unknown'}")
        for i,r in enumerate(rows,1):
            t=int(handshakes.get(r["public"],"0") or "0")
            status=("demo / no handshake" if self.demo else f"last handshake {max(0,int(time.time())-t)}s ago" if t else "no handshake")
            rx,tx=transfers.get(r["public"],("0","0"))
            say(f"{i}. {r['name']} | public: {r['external'] or '-'} | WG: {r['ip']} | endpoint: {endpoints.get(r['public'],'-')} | {status} | RX {int(rx)/1048576:.2f} MiB TX {int(tx)/1048576:.2f} MiB")
        return rows
    def drop_peer(self):
        rows=self.peers()
        if not rows:return
        i=choose(rows,"Peer number to revoke"); peer=rows[i]
        if not yes(f"Revoke only {peer['name']} ({peer['ip']})?"):return
        s=read(self.server); new=copy.deepcopy(s); new["peers"].pop(i); self.apply_peers(s,new)
        (self.path/("peer-code-"+peer["id"]+".json")).unlink(missing_ok=True)
        say(f"Revoked: {peer['name']}; remaining peers: {len(new['peers'])}")
    def stop_server(self):
        s=read(self.server)
        if not s: say("Not configured.");return
        self.require_root()
        if not yes(f"Remove Russia service and ALL {len(s['peers'])} peers?"):return
        if not self.demo:
            cmd("systemctl","disable","--now",f"wg-quick@{IFACE}.service")
            if cmd("ip","link","show",IFACE,allow=True).returncode==0: raise Problem("Interface still exists; investigate before removing configuration.")
            SYSCTL.unlink(missing_ok=True)
            say("IPv4 forwarding remains enabled at runtime to avoid breaking other services; the RU-YT sysctl file is removed.")
        self.conf.unlink(missing_ok=True); self.server.unlink()
        for f in self.path.glob("peer-code-*.json"):f.unlink(missing_ok=True)
        say("Russia service removed. Remove destination rules separately.")
    def refresh_mtu(self):
        s=read(self.server)
        if not s:raise Problem("Russia service not configured.")
        self.require_root()
        current=self.conf.read_text()
        backup=self.path/f"wg-before-mtu-{time.time_ns()}.conf";atomic(backup,current)
        if not self.demo:cmd("ip","link","set","dev",IFACE,"mtu",str(MTU))
        atomic(self.conf,server_config(s))
        say(f"Persistent and runtime MTU set to {MTU}; peer keys retained.")

    def ru_menu(self):
        while True:
            say("\n=== RUN ON RUSSIA SERVER ===\n1) Add destination / generate code\n2) List destinations / status\n3) Delete one destination\n4) Remove whole Russia service\n5) Upgrade existing WireGuard MTU\n6) PasarGuard Mass Connect (Russia)\n7) Show saved single destination code\n8) Forget saved single destination code\n0) Back")
            c=ask("Select")
            if c=="0":return
            guard({"1":self.add_peer,"2":self.peers,"3":self.drop_peer,"4":self.stop_server,"5":self.refresh_mtu,"6":lambda:self.mass_menu("russia"),"7":self.recover_peer_code,
                   "8":lambda:self.recover_peer_code(True)}.get(c))
    def targets(self):
        rows=read(self.dest,[])
        if not rows:say("No local destination integrations.")
        for i,r in enumerate(rows,1):say(f"{i}. {r['name']} | {r['kind']} | {r['locator']} | {r['ip']} | {r['tag']}")
        return rows
    def add_dest(self):
        code=ask("Paste connection code") if self.demo else getpass.getpass("Paste connection code (hidden): ")
        t=token_decode(code.strip(),self.demo); rows=read(self.dest,[])
        if any(r["tag"]=="ruyt-"+t["id"] for r in rows):raise Problem("This code is already registered here.")
        say(f"Destination: {socket.gethostname()} | {('198.51.100.11' if self.demo else public_ipv4())}")
        panel=pick_panel_v2(self.demo)
        cfg=panel.get()
        groups=list(DEFAULT_GROUPS)
        outbound,rule=objects(t,[],groups,geosite=getattr(panel,"geosite",False))
        updated=merge(cfg,outbound,rule)
        rec={"tag":outbound["tag"],"name":socket.gethostname() if not self.demo else t["name"],"peerName":t["name"],"ip":t["ip"],"kind":panel.kind,"locator":panel.locator,"rule":rule,"groups":groups}
        if any(r["kind"]==rec["kind"] and r["locator"]==rec["locator"] for r in rows):raise Problem("This panel/core already has one RU-YT connection; upgrade the existing one instead.")
        say(f"Plan: append WireGuard outbound {outbound['tag']}; route YouTube, ads and speedtest categories; keep existing default outbound.")
        say("Existing earlier matching rules can take precedence. Inbound sniffing must expose domain names. Shared core configs must not be used by multiple physical nodes with this same key.")
        if not yes("Save and apply panel configuration? This may briefly reconnect clients."):return
        backup=self.path/f"backup-{t['id']}-{time.time_ns()}.json"; save(backup,cfg)
        apply_checked(panel,cfg,updated,outbound["tag"],True,backup)
        rows.append(rec); save(self.dest,rows)
        say(f"Destination configured: {t['name']} | {t['ip']} | backup: {backup.name}")
        say("Verify YouTube playback and WireGuard handshake on Russia. The new rule matches only configured categories; earlier rules may take precedence.")
    def drop_dest(self):
        rows=self.targets()
        if not rows:return
        i=choose(rows,"Destination integration number"); r=rows[i]
        panel=pick_panel_v2(self.demo,r)
        cfg=panel.get(); updated=unmerge(cfg,r)
        if not yes(f"Remove only {r['tag']} and its selective routing rule?"):return
        backup=self.path/f"backup-delete-{time.time_ns()}.json"; save(backup,cfg)
        if updated!=cfg:apply_checked(panel,cfg,updated,r["tag"],False,backup)
        rows.pop(i);save(self.dest,rows)
        say("Destination integration removed. Revoke its peer on Russia separately.")
    def upgrade_dest(self):
        rows=self.targets()
        if not rows:return
        i=0 if len(rows)==1 else choose(rows,"Integration number")
        rec=copy.deepcopy(rows[i]);panel=pick_panel_v2(self.demo,rec)
        cfg=panel.get();tag=rec["tag"]
        existing=[x for x in cfg["outbounds"] if x.get("tag")==tag and x.get("protocol")=="wireguard"]
        refs=[r for r in cfg.get("routing",{}).get("rules",[]) if r.get("outboundTag")==tag]
        if len(existing)!=1 or len(refs)!=1:raise Problem("Cannot identify one existing RU-YT outbound and rule.")
        current=refs[0]
        if set(current.get("domain",[]))!=set(rec["rule"]["domain"]) or set(current.get("inboundTag",[]))!=set(rec["rule"].get("inboundTag",[])):
            raise Problem("Routing rule changed outside RU-YT; review before migration.")
        say("Categories: 1) YouTube  2) advertising domains  3) speed tests")
        choice=ask("Select categories (e.g. 1,2,3; Enter = all)","1,2,3")
        mapping={"1":"youtube","2":"ads","3":"speedtest"}
        parts=[x.strip() for x in choice.split(",") if x.strip()]
        if not parts or any(x not in mapping for x in parts):raise Problem("Invalid category selection.")
        groups=list(dict.fromkeys(mapping[x] for x in parts))
        updated=copy.deepcopy(cfg)
        out=next(x for x in updated["outbounds"] if x.get("tag")==tag)
        out.setdefault("settings",{})["mtu"]=MTU
        rule=next(r for r in updated["routing"]["rules"] if r.get("outboundTag")==tag)
        rule["domain"]=group_domains(groups,getattr(panel,"geosite",False))
        if not yes("Upgrade this existing integration only? Panel may reconnect clients."):return
        backup=self.path/f"backup-upgrade-{time.time_ns()}.json";save(backup,cfg)
        apply_checked(panel,cfg,updated,tag,True,backup)
        rec.update({"kind":panel.kind,"locator":panel.locator,"rule":copy.deepcopy(rule),"groups":groups})
        rows[i]=rec;save(self.dest,rows)
        say("Existing tunnel upgraded; original keys and peer IPv4 retained.")

    def de_menu(self):
        while True:
            say("\n=== RUN ON DESTINATION SERVER ===\n1) Import connection code / configure Xray\n2) List local integrations\n3) Delete service / remove integration\n4) Upgrade existing integration / categories\n5) PasarGuard Mass Connect (panel)\n0) Back")
            c=ask("Select")
            if c=="0":return
            guard({"1":self.add_dest,"2":self.targets,"3":self.drop_dest,"4":self.upgrade_dest,"5":lambda:self.mass_menu("panel")}.get(c))

def choose(rows,prompt):
    try:i=int(ask(prompt))-1
    except ValueError:raise Problem("Invalid selection.")
    if not 0<=i<len(rows):raise Problem("Invalid selection.")
    return i
def objects(t,tags,groups=DEFAULT_GROUPS,geosite=False):
    tag="ruyt-"+t["id"]
    out={"tag":tag,"protocol":"wireguard","settings":{
        "secretKey":t["private"],"address":[t["ip"]+"/32"],"mtu":MTU,
        "noKernelTun":True,"domainStrategy":"ForceIPv4",
        "peers":[{"publicKey":t["server"],"endpoint":f"{t['host']}:{t['port']}",
                  "allowedIPs":["0.0.0.0/0"],"keepAlive":25}],"remoteDNS":["1.1.1.1","8.8.8.8"]}}
    rule={"type":"field","domain":group_domains(groups,geosite),"outboundTag":tag}
    if tags:rule["inboundTag"]=tags
    return out,rule
def validate_cfg(cfg):
    if not isinstance(cfg,dict) or not isinstance(cfg.get("outbounds"),list) or not cfg["outbounds"]:
        raise Problem("Expected raw Xray JSON with existing nonempty outbounds.")
    if not all(isinstance(x,dict) for x in cfg["outbounds"]):raise Problem("Invalid outbounds.")
    if "routing" in cfg and not isinstance(cfg["routing"],dict):raise Problem("Invalid routing.")
    if not isinstance(cfg.get("routing",{}).get("rules",[]),list):raise Problem("Invalid routing rules.")
    if not all(isinstance(x,dict) for x in cfg.get("routing",{}).get("rules",[])):raise Problem("Invalid routing rule.")
def merge(cfg,out,rule):
    validate_cfg(cfg); v=copy.deepcopy(cfg)
    if any(str(x.get("tag","")).startswith("ruyt-") for x in v["outbounds"]):
        raise Problem("A RU-YT outbound already exists in this core; remove it first.")
    v["outbounds"].append(out)
    rules=v.setdefault("routing",{}).setdefault("rules",[])
    # Preserve pre-existing safety/API rules and their relative order.
    # Place before first catch-all only; more specific prior rules retain priority.
    index=len(rules)
    selectors={"domain","ip","port","sourcePort","network","source","user","inboundTag","protocol","attrs","localIP","localPort","vlessRoute","process"}
    for i,r in enumerate(rules):
        active={k for k in selectors if r.get(k)}
        if not active or (active=={"network"} and set(str(r["network"]).split(","))=={"tcp","udp"}) or (active=={"port"} and str(r["port"])=="0-65535"):
            index=i;break
    rules.insert(index,rule)
    return v
def unmerge(cfg,rec):
    validate_cfg(cfg);v=copy.deepcopy(cfg);tag=rec["tag"]
    outs=[x for x in v["outbounds"] if x.get("tag")==tag]
    if outs and (len(outs)!=1 or outs[0].get("protocol")!="wireguard"):raise Problem("Tag has changed; refusing deletion.")
    rules=v.get("routing",{}).get("rules",[])
    refs=[r for r in rules if r.get("outboundTag")==tag]
    # Accept panel-added harmless fields but reject a rule that was repurposed.
    expected=rec["rule"]
    for r in refs:
        if set(r.get("domain",[]))!=set(expected["domain"]) or set(r.get("inboundTag",[]))!=set(expected.get("inboundTag",[])):
            raise Problem("RU-YT rule was edited or is referenced elsewhere; remove references manually first.")
    for b in v.get("routing",{}).get("balancers",[]):
        if any(tag.startswith(x) for x in b.get("selector",[]) if x):raise Problem("Outbound referenced by a balancer; remove that reference first.")
    if v["outbounds"][0].get("tag")==tag:raise Problem("RU-YT has become default outbound; restore default manually first.")
    v["outbounds"]=[x for x in v["outbounds"] if x.get("tag")!=tag]
    if "routing" in v and "rules" in v["routing"]:v["routing"]["rules"]=[r for r in rules if r.get("outboundTag")!=tag]
    return v

class FilePanel:
    kind="Xray JSON file"
    def __init__(self,path,demo=False):
        self.locator=str(Path(path).absolute());self.demo=demo
    def get(self):
        if not Path(self.locator).is_file():raise Problem("Xray JSON file not found.")
        cfg=read(self.locator);validate_cfg(cfg);return cfg
    def put(self,cfg,expected=None):
        if expected is not None and self.get()!=expected:raise Problem("JSON file changed concurrently.")
        save(self.locator,cfg)
        if not self.demo:say("JSON updated only; import it into your panel or reload Xray yourself.")
def apply_checked(panel,before,after,tag,present,backup):
    if panel.get()!=before:raise Problem("Panel config changed since preview; no write performed. Retry.")
    try:
        panel.put(after,expected=before)
        got=panel.get()
        found=[o for o in got["outbounds"] if o.get("tag")==tag and o.get("protocol")=="wireguard"]
        refs=[r for r in got.get("routing",{}).get("rules",[]) if r.get("outboundTag")==tag]
        if bool(found)!=present or bool(refs)!=present:raise Problem("Panel readback did not confirm both outbound and route.")
        if present:
            intended=next(o for o in after["outbounds"] if o.get("tag")==tag)
            expected=next(r for r in after["routing"]["rules"] if r.get("outboundTag")==tag)
            if len(found)!=1 or len(refs)!=1 or found[0].get("settings",{}).get("secretKey")!=intended["settings"]["secretKey"] or set(refs[0].get("domain",[]))!=set(expected["domain"]) or set(refs[0].get("inboundTag",[]))!=set(expected.get("inboundTag",[])):
                raise Problem("Panel did not retain the expected key or domain/inbound rule.")
    except Exception as failure:
        say("DETAIL: "+str(failure) if isinstance(failure,Problem) else "DETAIL: "+type(failure).__name__)
        say(f"Apply not confirmed. Backup is at {backup}. Checking whether a safe rollback is possible...")
        try:
            now=panel.get()
            if now==after:
                if hasattr(panel,"rollback"):panel.rollback(before,expected=after)
                else:panel.put(before,expected=after)
                say("Rollback applied." if panel.get()==before else "Rollback not verified.")
            elif now==before:say("Original config unchanged.")
            else:say("Panel config differs; automatic rollback skipped to avoid overwriting concurrent edits.")
        except Exception:say("Rollback not verified; restore backup via panel if needed.")
        raise Problem("Configuration update failed or could not be verified.")
def guard(fn):
    try:
        if fn:fn()
        else:say("Invalid selection.")
    except (Problem,OSError,ValueError,TypeError,KeyError) as e:
        if isinstance(e,Problem):say("ERROR: "+str(e))
        else:say("ERROR: Operation could not be completed. Check file permissions, inputs or panel logs.")
def route_info():
    v=json.loads(cmd("ip","-j","-4","route","get","1.1.1.1").stdout)
    if not v:raise Problem("Cannot detect default IPv4 route.")
    return v[0]

def public_ipv4():
    # A globally routed source usually equals the public IPv4. For NAT use HTTPS IP discovery.
    try:
        info=route_info(); local=info.get("prefsrc") or info.get("src")
        if local and ipaddress.IPv4Address(local).is_global: return local
    except Exception:pass
    if shutil.which("curl"):
        p=cmd("curl","-4","-fsS","--max-time","8","https://api.ipify.org",allow=True)
        try:
            a=ipaddress.IPv4Address(p.stdout.strip())
            if p.returncode==0 and a.is_global:return str(a)
        except ValueError:pass
    raise Problem("Could not auto-detect a public IPv4. Check default route and Internet connectivity.")

def group_domains(groups,geosite=False):
    items=[]
    for group in groups:
        if group not in GROUPS:raise Problem("Unknown routing category.")
        items.extend(GROUPS[group])
        if geosite:items.append(GEO_GROUPS[group])
    return list(dict.fromkeys(items))

# Local, OS-authorized panel adapters. Never read or modify panel admin accounts.
def safe_json_value(raw):
    value=json.loads(raw) if isinstance(raw,str) else copy.deepcopy(raw)
    validate_cfg(value)
    return value

def sqlite_template(path):
    if not path.is_file() or path.is_symlink():raise Problem("Native 3x-ui SQLite path is missing or unsupported.")
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=3) as db:
        rows=db.execute("SELECT value FROM settings WHERE key=?",("xrayTemplateConfig",)).fetchall()
    if len(rows)!=1:raise Problem("Unsupported 3x-ui template row count.")
    return rows[0][0],safe_json_value(rows[0][0])

def sqlite_cas(path,expected,new):
    db=sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,timeout=4)
    try:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT value FROM settings WHERE key=?",("xrayTemplateConfig",)).fetchall()
        if len(row)!=1 or safe_json_value(row[0][0])!=expected:
            raise Problem("3x-ui settings changed concurrently; no update made.")
        n=db.execute("UPDATE settings SET value=? WHERE key=? AND value=?",
                  (json.dumps(new,separators=(",",":"),ensure_ascii=False),"xrayTemplateConfig",row[0][0])).rowcount
        if n!=1:raise Problem("3x-ui update did not touch exactly one row.")
        db.commit()
    finally:
        if db.in_transaction:db.rollback()
        db.close()

def core_test_binary(binary,config):
    # A private temporary file, removed even on failure. Error output can contain secrets.
    with tempfile.TemporaryDirectory(prefix="ruyt-test-") as tmp:
        f=Path(tmp)/"candidate.json";save(f,config)
        try:
            p=subprocess.run([str(binary),"run","-test","-config",str(f)],
              cwd=str(Path(binary).parent),capture_output=True,text=True,timeout=25)
            return p.returncode==0
        except (OSError,subprocess.TimeoutExpired):return False

def runtime_candidate(runtime,old,new):
    """Apply only managed outbound/rule changes to the complete live config for validation."""
    candidate=copy.deepcopy(runtime);validate_cfg(candidate)
    oldtags={o.get("tag") for o in old["outbounds"] if str(o.get("tag","")).startswith("ruyt-")}
    newouts=[o for o in new["outbounds"] if str(o.get("tag","")).startswith("ruyt-")]
    alltags=oldtags|{o["tag"] for o in newouts}
    if candidate["outbounds"][0].get("tag") in alltags:raise Problem("Managed outbound is the live default; refusing edits.")
    candidate["outbounds"]=[o for o in candidate["outbounds"] if o.get("tag") not in alltags]
    candidate["outbounds"].extend(copy.deepcopy(newouts))
    rules=candidate.setdefault("routing",{}).setdefault("rules",[])
    rules[:]=[r for r in rules if r.get("outboundTag") not in alltags]
    desired=[r for r in new.get("routing",{}).get("rules",[]) if r.get("outboundTag") in alltags]
    # The original runtime order for unrelated rules remains intact.
    at=rule_position(rules)
    rules[at:at]=copy.deepcopy(desired)
    return candidate

def rule_position(rules):
    selectors={"domain","ip","port","sourcePort","network","source","user","inboundTag","protocol","attrs","localIP","localPort","vlessRoute","process"}
    for i,r in enumerate(rules):
        active={k for k in selectors if r.get(k)}
        if not active or (active=={"network"} and set(str(r["network"]).split(","))=={"tcp","udp"}) or (active=={"port"} and str(r["port"])=="0-65535"):
            return i
    return len(rules)

def managed_signature(cfg):
    managed={o["tag"]:o for o in cfg.get("outbounds",[]) if str(o.get("tag","")).startswith("ruyt-")}
    sig={}
    for tag,o in managed.items():
        rules=[r for r in cfg.get("routing",{}).get("rules",[]) if r.get("outboundTag")==tag]
        sig[tag]=(o.get("protocol"),o.get("settings",{}).get("secretKey"),
                  o.get("settings",{}).get("mtu"),
                  sorted((tuple(sorted(r.get("domain",[]))),tuple(sorted(r.get("inboundTag",[])))) for r in rules))
    return sig

class LocalSanaei:
    kind="3x-ui local"
    def __init__(self,path=Path("/etc/x-ui/x-ui.db")):
        self.db=Path(path);self.locator=str(self.db)
        if os.geteuid()!=0:raise Problem("Native panel integration requires root.")
        if cmd("systemctl","is-active","x-ui",allow=True).returncode:raise Problem("Native x-ui service isn't active.")
        self.binary,self.runtime=self.find_runtime()
        cfg=self.get()
        baseline=read(self.runtime)
        if not core_test_binary(self.binary,baseline):raise Problem("Current native Xray config could not be validated; refusing direct edits.")
        sample=copy.deepcopy(baseline)
        sample["outbounds"].append({"tag":"ruyt-geodata-probe","protocol":"blackhole"})
        sample.setdefault("routing",{}).setdefault("rules",[]).insert(0,{"type":"field","domain":list(GEO_GROUPS.values()),"outboundTag":"ruyt-geodata-probe"})
        self.geosite=core_test_binary(self.binary,sample)
        say("Detected native 3x-ui; geosite categories: "+("validated" if self.geosite else "unavailable; curated-domain fallback"))
    def find_runtime(self):
        # Native install only; do not edit an unknown container or generated JSON file.
        base=Path("/usr/local/x-ui/bin")
        cfg=base/"config.json"
        bins=[p for p in base.glob("xray*") if p.is_file() and os.access(p,os.X_OK) and not p.name.endswith(".dat")]
        if not cfg.is_file() or len(bins)!=1:raise Problem("Native Xray runtime layout not recognized; no changes made.")
        validate_cfg(read(cfg));return bins[0],cfg
    def get(self):
        return sqlite_template(self.db)[1]
    def put(self,cfg,expected=None):
        current=self.get()
        if expected is not None and current!=expected:raise Problem("3x-ui config changed concurrently.")
        candidate=runtime_candidate(read(self.runtime),current,cfg)
        if not core_test_binary(self.binary,candidate):raise Problem("Xray config validation failed; live database unchanged.")
        sqlite_cas(self.db,current,cfg)
        cmd("systemctl","restart","x-ui")
        # Confirm actual generated runtime contains the managed change, not just SQL readback.
        for _ in range(20):
            time.sleep(.5)
            if cmd("systemctl","is-active","x-ui",allow=True).returncode==0:
                try:
                    if managed_signature(read(self.runtime))==managed_signature(cfg):return
                except (OSError,ValueError,TypeError,KeyError):pass
        raise Problem("Panel restarted but managed Xray runtime could not be verified.")
    def rollback(self,cfg,expected):
        # The previous known-running template must be restorable even if the new core failed to start.
        sqlite_cas(self.db,expected,cfg)
        cmd("systemctl","restart","x-ui")

PG_BODY=r"""
import os,json,asyncio,sys
from sqlalchemy import inspect, MetaData, Table, select, update, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine
def work(conn):
    insp=inspect(conn); names=insp.get_table_names()
    if "core_configs" not in names or "nodes" not in names:raise RuntimeError("unsupported schema")
    core=Table("core_configs",MetaData(),autoload_with=conn,resolve_fks=False)
    nodes=Table("nodes",MetaData(),autoload_with=conn,resolve_fks=False)
    key="core_config_id" if "core_config_id" in nodes.c else "core_id" if "core_id" in nodes.c else None
    if not key or not {"id","name","config"}.issubset(core.c.keys()) or not {"id","name","address"}.issubset(nodes.c.keys()):
        raise RuntimeError("unsupported schema")
    node_rows=[dict(r) for r in conn.execute(select(nodes.c.id,nodes.c.name,nodes.c.address,nodes.c[key])).mappings()]
    core_rows=[dict(r) for r in conn.execute(select(core.c.id,core.c.name)).mappings()]
    if payload["op"]=="list":
        return {"cores":core_rows,"nodes":[{"id":r["id"],"name":r["name"],"address":r["address"],"core_id":r[key]} for r in node_rows]}
    c=payload["core"]
    matches=[r for r in node_rows if r[key]==c]
    if len(matches)!=1 or matches[0]["id"]!=payload["node"]:raise RuntimeError("not a dedicated node")
    stmt=select(core.c.config).where(core.c.id==c)
    if payload["op"]=="put":stmt=stmt.with_for_update()
    raw=conn.execute(stmt).scalar_one()
    cfg=json.loads(raw) if isinstance(raw,str) else raw
    if not isinstance(cfg,dict) or not isinstance(cfg.get("outbounds"),list) or not cfg["outbounds"]:raise RuntimeError("not Xray JSON")
    if payload["op"]=="get":return {"config":cfg}
    if payload["op"]!="put" or cfg!=payload["before"]:raise RuntimeError("config conflict")
    val=json.dumps(payload["after"],ensure_ascii=False) if isinstance(raw,str) else payload["after"]
    result=conn.execute(update(core).where(core.c.id==c).values(config=val))
    if result.rowcount!=1:raise RuntimeError("unexpected row count")
    return {"updated":True}
async def go_async(url):
    engine=create_async_engine(url)
    try:
        async with engine.begin() as conn:return await conn.run_sync(work)
    finally:await engine.dispose()
try:
    url=os.environ.get("SQLALCHEMY_DATABASE_URL")
    if not url:raise RuntimeError("missing DB URL")
    u=make_url(url)
    if u.get_driver_name() in ("asyncpg","asyncmy","aiomysql","aiosqlite","psycopg_async"):
        ans=asyncio.run(go_async(url))
    else:
        engine=create_engine(url)
        try:
            with engine.begin() as conn:ans=work(conn)
        finally:engine.dispose()
    print(json.dumps({"ok":True,"result":ans},default=str))
except Exception as e:
    # Never print DB URL, query parameters, core JSON, or SQLAlchemy exception text.
    print(json.dumps({"ok":False,"error":type(e).__name__}))
"""
def containers():
    if not shutil.which("docker"):return [],[]
    p=cmd("docker","ps","--format","{{.ID}}|{{.Image}}|{{.Names}}",allow=True)
    panel=[];node=[]
    if p.returncode:return panel,node
    for line in p.stdout.splitlines():
        bits=line.split("|",2)
        if len(bits)!=3:continue
        ident,image,name=bits
        if "pasarguard/panel" in image.lower():panel.append((ident,name))
        if "pasarguard/node" in image.lower():node.append((ident,name))
    return panel,node

def pgcall(container,payload):
    # Data are passed via stdin, not argv, with Python quoting.
    encoded=base64.b64encode(json.dumps(payload).encode()).decode()
    script='import base64,json\npayload=json.loads(base64.b64decode('+repr(encoded)+'))\n'+PG_BODY
    try:
        p=subprocess.run(["docker","exec","-i",container,"python3","-"],input=script,capture_output=True,text=True,timeout=45)
        if p.returncode:raise Problem("PasarGuard DB helper process failed.")
        lines=p.stdout.strip().splitlines();obj=json.loads(lines[-1])
        if obj.get("ok") is not True:raise Problem("PasarGuard DB helper refused operation: "+str(obj.get("error","unknown")))
        return obj["result"]
    except (ValueError,IndexError,KeyError,subprocess.TimeoutExpired):raise Problem("PasarGuard DB helper returned an invalid response.")

def select_pg_node(meta,local_addrs,record=None):
    nodes=meta["nodes"];cores={c["id"]:c for c in meta["cores"]}
    by_core={}
    for n in nodes:
        by_core.setdefault(n["core_id"],[]).append(n)
    matches=[n for n in nodes if str(n["address"]).strip("[]").lower() in local_addrs
                and n["core_id"] in cores and len(by_core[n["core_id"]])==1]
    if record:
        matches=[n for n in matches if str(n["core_id"])==str(record["core"]) and str(n["id"])==str(record["node"])]
    if len(matches)!=1:raise Problem("Cannot identify one dedicated local PasarGuard node/core. Shared, remote, or ambiguous nodes are not changed.")
    return matches[0]

def docker_core_test(node,cfg):
    shell='x=$(command -v xray || true); [ -n "$x" ] || x=/usr/local/bin/xray; exec "$x" run -test -config stdin:'
    try:
        r=subprocess.run(["docker","exec","-i",node,"sh","-c",shell],input=json.dumps(cfg),capture_output=True,text=True,timeout=60)
        return r.returncode==0
    except (OSError,subprocess.TimeoutExpired):return False

class LocalPasar:
    kind="PasarGuard local"
    def __init__(self,panels,nodes,record=None):
        if os.geteuid()!=0:raise Problem("PasarGuard integration requires root.")
        if len(panels)!=1 or len(nodes)!=1:raise Problem("Exactly one running local PasarGuard panel and node container are required for safe no-login apply.")
        self.panel=panels[0][0];self.node_container=nodes[0][0]
        self.locator_prefix=panels[0][1]
        local={socket.gethostname().lower(),socket.getfqdn().lower(),"127.0.0.1","localhost","::1"}
        try:local.add(public_ipv4().lower())
        except Problem:pass
        try:
            for interface in json.loads(cmd("ip","-j","-4","addr","show").stdout):
                for info in interface.get("addr_info",[]):local.add(info.get("local",""))
        except (Problem,ValueError,TypeError):pass
        # Resolve configured node DNS only to compare against already detected local addresses, never fetch a URL.
        meta=pgcall(self.panel,{"op":"list"})
        for n in meta["nodes"]:
            address=str(n["address"]).strip("[]").lower()
            try:
                # A DNS name resolving exactly to a local address is acceptable; avoid ambiguous multi-address matches.
                ips={info[4][0] for info in socket.getaddrinfo(address,None,socket.AF_INET)}
                if len(ips)==1 and ips.issubset(local):local.add(address)
            except OSError:pass
        self.sel=select_pg_node(meta,local,record)
        self.core=self.sel["core_id"];self.node=self.sel["id"]
        self.locator=f"{self.locator_prefix} | core {self.core} | node {self.node}"
        c=self.get()
        if not docker_core_test(self.node_container,c):raise Problem("Current local PasarGuard core could not be validated; no changes made.")
        sample=copy.deepcopy(c)
        sample["outbounds"].append({"tag":"ruyt-geodata-probe","protocol":"blackhole"})
        sample.setdefault("routing",{}).setdefault("rules",[]).insert(0,{"type":"field","domain":list(GEO_GROUPS.values()),"outboundTag":"ruyt-geodata-probe"})
        self.geosite=docker_core_test(self.node_container,sample)
        say(f"Detected PasarGuard dedicated local node: {self.sel['name']} (core {self.core}); geosite: "+("validated" if self.geosite else "curated fallback"))
    def get(self):
        v=pgcall(self.panel,{"op":"get","core":self.core,"node":self.node})["config"]
        validate_cfg(v);return v
    def put(self,cfg,expected=None):
        before=self.get()
        if expected is not None and before!=expected:raise Problem("PasarGuard config changed concurrently.")
        if not docker_core_test(self.node_container,cfg):raise Problem("Local node Xray validation failed; no DB update made.")
        say("Applying local PasarGuard core. Panel and selected local node will restart; clients may reconnect.")
        pgcall(self.panel,{"op":"put","core":self.core,"node":self.node,"before":before,"after":cfg})
        cmd("docker","restart","--time","10",self.panel)
        # Wait for the panel to connect to the DB again before forcing the selected node to reconnect.
        ready=False
        for _ in range(20):
            try:
                if self.get()==cfg:ready=True;break
            except Problem:pass
            time.sleep(2)
        if not ready:raise Problem("PasarGuard panel did not become ready after restart.")
        cmd("docker","restart","--time","10",self.node_container)
        say("Database verified; remote/runtime push must be verified by a real handshake and YouTube test.")
    def rollback(self,cfg,expected):
        pgcall(self.panel,{"op":"put","core":self.core,"node":self.node,"before":expected,"after":cfg})
        cmd("docker","restart","--time","10",self.panel)
        cmd("docker","restart","--time","10",self.node_container)

def pick_panel_v2(demo,rec=None):
    if demo:return FilePanel(rec["locator"] if rec else ask("Demo local Xray JSON path"),True)
    p=Path("/etc/x-ui/x-ui.db")
    panels,nodes=containers()
    kinds=[]
    if p.is_file():kinds.append("3x-ui")
    if panels:kinds.append("PasarGuard")
    if rec:
        if rec["kind"] in ("3x-ui","3x-ui local"):chosen="3x-ui"
        elif rec["kind"] in ("PasarGuard","PasarGuard local"):chosen="PasarGuard"
        elif rec["kind"]=="Xray JSON file":return FilePanel(rec["locator"])
        else:raise Problem("Unknown legacy integration.")
    elif len(kinds)==1:chosen=kinds[0]
    elif len(kinds)>1:
        say("Both panels detected. Use a different code for each core.")
        chosen={"1":"3x-ui","2":"PasarGuard"}.get(ask("1) Sanaei  2) PasarGuard"))
    else:raise Problem("No supported local panel detected. No credentials or remote API will be requested.")
    if chosen=="3x-ui":return LocalSanaei(p)
    if chosen=="PasarGuard":
        record=None
        if rec and rec["kind"]=="PasarGuard local":
            m=re.search(r"core (\d+) \| node (\d+)$",rec["locator"])
            if not m:raise Problem("Stored PasarGuard selector is malformed.")
            record={"core":m.group(1),"node":m.group(2)}
        elif rec and rec["kind"]=="PasarGuard":
            raise Problem("Legacy remote PasarGuard integration needs local core adoption before deletion.")
        return LocalPasar(panels,nodes,record)
    raise Problem("No panel selected.")

def mass_module():
    # Normal script and bundled executable must share the same Problem/Manager classes.
    sys.modules.setdefault("ruyt",sys.modules[__name__])
    import pg_mass
    return pg_mass

def main():
    if len(sys.argv)>1 and sys.argv[1]=="--pg":
        mass_module().main(sys.argv[2:])
        return
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version="RU-YT v2.1.0-rc.1")
    parser.add_argument("--check",action="store_true",help="read-only local panel compatibility check")
    parser.add_argument("--pg",metavar="ACTION",help="PasarGuard Mass Connect action (use --pg --help)")
    parser.add_argument("--demo",action="store_true",help="simulate server keys/firewall; edit local fixture only")
    parser.add_argument("--state",type=Path,help="separate state directory (demo only)")
    a=parser.parse_args()
    if a.check:
        say("Read-only local compatibility check; no config will be applied.")
        try:say("Public IPv4: "+public_ipv4())
        except Problem as e:say("IPv4 detection: "+str(e))
        count=0
        if Path("/etc/x-ui/x-ui.db").is_file():
            try:
                panel=LocalSanaei();panel.get();say("PASS: native 3x-ui config readable; runtime layout found.");count+=1
            except Problem as e:say("3x-ui: "+str(e))
        panels,nodes=containers()
        if panels:
            try:
                panel=LocalPasar(panels,nodes);panel.get();say("PASS: dedicated local PasarGuard core readable.");count+=1
            except Problem as e:
                say("PasarGuard: "+str(e))
                try:mass_module().preflight(Path("/var/lib/ruyt"));count+=1
                except Problem as err:say("PasarGuard Mass Connect: "+str(err))
        if not count:say("No supported local panel adapter confirmed.")
        return
    if a.state and not a.demo:parser.error("--state is demo-only")
    os.umask(0o077)
    path=a.state or (Path.cwd()/".ruyt-demo" if a.demo else Path("/var/lib/ruyt") if os.geteuid()==0 else Path.home()/".local/state/ruyt")
    path.mkdir(parents=True,exist_ok=True)
    if path.is_symlink() or path.stat().st_uid!=os.geteuid():raise Problem("State directory must be owned by the current user.")
    path.chmod(0o700)
    with (path/".lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        m=Manager(path,a.demo)
        say("RU-YT / WireGuard selective tunnel v2.1 RC"+(" [DEMO: NO REAL VPN]" if a.demo else ""))
        while True:
            say("\n1) Run on Russia server\n2) Run on destination server\n3) Delete service / revoke peer\n4) Status\n0) Exit")
            ch=ask("Select")
            if ch=="0":return
            if ch=="1":m.ru_menu()
            elif ch=="2":m.de_menu()
            elif ch=="3":
                say("1) Revoke one Russia peer\n2) Remove Russia service (all peers)\n3) Remove local destination integration")
                guard({"1":m.drop_peer,"2":m.stop_server,"3":m.drop_dest}.get(ask("Select")))
            elif ch=="4":guard(m.peers);guard(m.targets)
            else:say("Invalid selection.")
def cli():
    try:main()
    except (KeyboardInterrupt,EOFError):say("\nExited.")
    except BlockingIOError:say("ERROR: Another RU-YT process holds the state lock. Close its menu, or identify the owner with lslocks.");sys.exit(1)
    except Problem as e:say("ERROR: "+str(e));sys.exit(1)
    except OSError as e:say("ERROR: Local I/O error (errno "+str(e.errno)+"). Check installation, permissions and directories.");sys.exit(1)

if __name__=="__main__":cli()
