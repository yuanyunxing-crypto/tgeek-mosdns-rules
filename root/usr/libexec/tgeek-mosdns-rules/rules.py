#!/usr/bin/python3
"""TGEEK MosDNS Rules preview: independent subscription store and profile exporter."""
import argparse
import copy
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

VERSION = "1.0.0-preview.1"
ROOT = Path("/etc/tgeek-mosdns-rules")
CATALOG = Path("/usr/share/tgeek-mosdns-rules/sources.json")
NATIVE = Path("/var/etc/mosdns.json")
MAX_DOWNLOAD = 16 * 1024 * 1024
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
KINDS = ("domestic", "foreign", "ads")
FORMATS = ("auto", "plain", "mosdns", "clash", "adguard", "hosts")
# Shared video/auth domains are never automatically blocked by this plugin.
PROTECTED = ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
             "youtube-nocookie.com", "youtubei.googleapis.com", "accounts.google.com")


def fail(message):
    raise ValueError(message)


def atomic(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix="."+path.name+".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def readjson(path, default=None):
    if not path.exists():
        return copy.deepcopy(default)
    return json.loads(path.read_text())


def writejson(path, obj):
    atomic(path, json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True)+"\n")


def stamp():
    return time.strftime("%Y-%m-%d %H:%M:%S %z")


def validate_id(s):
    if not isinstance(s, str) or not ID_RE.fullmatch(s):
        fail("Invalid subscription ID")
    return s


def normalize_domain(name):
    name = name.strip().lower().rstrip(".")
    if not name or len(name) > 253 or "." not in name or "*" in name:
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        pass
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(name) > 253 or not all(LABEL_RE.fullmatch(x) for x in name.split(".")):
        return None
    return name


def parse_rule(line, fmt):
    line = line.strip().lstrip("\ufeff")
    if not line or line.startswith(("#", "!", ";", "[")) or line == "payload:":
        return None
    if line.startswith("- "):
        line = line[2:].strip().strip("'\"")
    line = line.split(" #", 1)[0].strip()
    exclude = line.startswith("@@")
    if exclude:
        line = line[2:]
    if line.startswith("||") and line.endswith("^"):
        typ, name = "domain", line[2:-1]
    elif line.startswith("domain:"):
        typ, name = "domain", line[7:]
    elif line.startswith("full:"):
        typ, name = "full", line[5:]
    elif line.startswith("DOMAIN-SUFFIX,"):
        typ, name = "domain", line.split(",", 1)[1]
    elif line.startswith("DOMAIN,"):
        typ, name = "full", line.split(",", 1)[1]
    elif line.startswith("+."):
        typ, name = "domain", line[2:]
    elif len(line.split()) >= 2:
        parts = line.split()
        try:
            addr = ipaddress.ip_address(parts[0])
        except ValueError:
            return None
        if not (addr.is_unspecified or addr.is_loopback):
            return None
        typ, name = "full", parts[1]
    else:
        typ = "full" if fmt in ("clash","adguard","hosts") else "domain"
        name = line
    domain = normalize_domain(name)
    if not domain:
        return None
    return exclude, typ, domain


def covers(rule, domain):
    typ, pattern = rule
    return pattern == domain or (typ == "domain" and domain.endswith("."+pattern))


def overlaps(a, b):
    return covers(a, b[1]) or covers(b, a[1])


def parse(text, fmt, kind):
    rules, exclusions = set(), set()
    skipped = 0
    for line in text.splitlines():
        result = parse_rule(line, fmt)
        if not result:
            if line.strip() and not line.lstrip().startswith(("#", "!", ";", "[")):
                skipped += 1
            continue
        exclude, typ, name = result
        (exclusions if exclude else rules).add((typ, name))
    protected = {("domain", p) for p in PROTECTED} if kind == "ads" else set()
    # Conservative: omit any rule overlapping an exception, even its parent.
    filters = exclusions | protected
    safe = {r for r in rules if not any(overlaps(r, e) for e in filters)}
    return ["%s:%s" % r for r in sorted(safe)], {
        "parsed":len(rules), "excluded":len(rules)-len(safe),
        "unsupported":skipped, "exceptions":len(exclusions)
    }


def check_url(url):
    if not isinstance(url, str) or len(url)>2048 or any(c in url for c in "\r\n\t"):
        fail("Invalid URL")
    p=urllib.parse.urlsplit(url)
    if p.scheme!="https" or not p.hostname or p.username or p.password or p.fragment:
        fail("Only credential-free HTTPS subscription URLs are accepted")
    return url


class Store:
    def __init__(self, root=ROOT, catalog=CATALOG, native=NATIVE):
        self.root, self.catalog, self.native = Path(root), Path(catalog), Path(native)
        self.root.mkdir(exist_ok=True, parents=True, mode=0o700)
        self.cfg = self.root/"sources.json"
        self.statepath = self.root/"state.json"
        self.sources = readjson(self.cfg, readjson(self.catalog, []))
        self.state = readjson(self.statepath, {})
        self.defaults = {x["id"]:x for x in readjson(self.catalog, [])}

    def save(self):
        writejson(self.cfg, self.sources)
        writejson(self.statepath, self.state)

    def get(self, ident):
        validate_id(ident)
        return next((s for s in self.sources if s["id"]==ident), None) or fail("Unknown source")

    def file(self, ident):
        return self.root/"subscriptions"/(validate_id(ident)+".txt")

    def update_one(self, s):
        ident=s["id"]
        path=self.file(ident)
        item=self.state.setdefault(ident,{})
        try:
            if "seed" in s:
                raw="\n".join(s["seed"])
            else:
                url=check_url(s["url"])
                with tempfile.TemporaryDirectory(dir=self.root) as work:
                    dest=Path(work)/"download"
                    subprocess.run(["curl","-fLsS","--proto","=https","--proto-redir","=https",
                                    "--connect-timeout","10","--max-time","70","--retry","1",
                                    "--max-filesize",str(MAX_DOWNLOAD),"-o",str(dest),"--",url],
                                   check=True, timeout=160, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE)
                    if not dest.exists() or dest.stat().st_size>MAX_DOWNLOAD:
                        fail("Download size rejected")
                    raw=dest.read_bytes().decode("utf-8-sig",errors="strict")
            if raw.lstrip().lower().startswith(("<html","<!doctype")):
                fail("HTML is not a rule list")
            rows, metrics=parse(raw,s["format"],s["kind"])
            old_count=len(path.read_text().splitlines()) if path.exists() else 0
            if len(rows)<s.get("min_rules",1) or (old_count>=20 and len(rows)<old_count*0.5):
                fail("Rule count too small or unexpected decrease; old rules retained")
            data="\n".join(rows)+"\n"
            changed=not path.exists() or path.read_text()!=data
            if changed:
                if path.exists():
                    atomic(path.with_suffix(".previous"),path.read_bytes())
                atomic(path,data)
            item.update({"count":len(rows),"last_success":stamp(),"last_attempt":stamp(),
                         "status":"ok","changed":changed,"sha256":hashlib.sha256(data.encode()).hexdigest(),
                         **metrics})
        except Exception as exc:
            item.update({"status":"error","last_attempt":stamp(),
                         "error":("Download failed; check HTTPS connectivity" if isinstance(exc,subprocess.CalledProcessError) else str(exc)[:240]),"count":len(path.read_text().splitlines()) if path.exists() else 0})
            self.save()
            return False
        item.pop("error",None)
        self.save()
        return True

    def update(self, ident="all"):
        selected=[s for s in self.sources if s.get("enabled")] if ident=="all" else [self.get(ident)]
        results={}
        for s in selected:
            results[s["id"]]=self.update_one(s)
        result=self.generate()
        return {"results":results,"generation":result}

    def configure(self, ident, enabled):
        s=self.get(ident)
        if not isinstance(enabled,bool):
            fail("Expected boolean enabled")
        s["enabled"]=enabled
        self.save()
        return self.generate()

    def add(self, s):
        ident=validate_id(s.get("id"))
        if any(x["id"]==ident for x in self.sources):
            fail("ID already exists")
        name=str(s.get("name","")).strip()
        if not name or len(name)>100 or s.get("kind") not in KINDS or s.get("format") not in FORMATS:
            fail("Invalid name, category or format")
        self.sources.append({"id":ident,"name":name,"kind":s["kind"],"format":s["format"],
                             "url":check_url(s.get("url")),"enabled":False,"min_rules":1})
        self.save()
        return self.status()

    def delete(self, ident):
        self.get(ident)
        if ident in self.defaults:
            fail("Built-in sources can be disabled, not deleted")
        self.sources=[s for s in self.sources if s["id"]!=ident]
        self.save()
        # historical file retained but never selected by generator
        return self.generate()

    def rollback(self, ident):
        s=self.get(ident)
        path=self.file(ident)
        prev=path.with_suffix(".previous")
        if not prev.exists():
            fail("No previous valid list")
        data=prev.read_bytes()
        if path.exists():
            old=path.read_bytes()
            atomic(prev,old)
        atomic(path,data)
        self.state[ident]={"status":"rolled_back","count":len(data.splitlines()),
                           "last_success":stamp(),"sha256":hashlib.sha256(data).hexdigest()}
        self.save()
        return self.generate()

    def set_manual(self, kind, data):
        if kind not in KINDS or not isinstance(data,str) or len(data)>1024*1024:
            fail("Invalid manual list")
        rows, stats=parse(data,"auto",kind)
        if stats["unsupported"]:
            fail("Manual list contains unsupported syntax")
        atomic(self.root/("manual-"+kind+".txt"),"\n".join(rows)+("\n" if rows else ""))
        return self.generate()

    def generate(self):
        buckets={k:set() for k in KINDS}
        missing=[]
        for s in self.sources:
            if not s.get("enabled"):
                continue
            path=self.file(s["id"])
            if path.exists():
                buckets[s["kind"]].update(path.read_text().splitlines())
            elif "seed" in s:
                rows,_=parse("\n".join(s["seed"]),s["format"],s["kind"])
                buckets[s["kind"]].update(rows)
            else:
                missing.append(s["id"])
        for k in KINDS:
            manual=self.root/("manual-"+k+".txt")
            if manual.exists():
                buckets[k].update(manual.read_text().splitlines())
        files={k:"\n".join(sorted(buckets[k]))+("\n" if buckets[k] else "") for k in KINDS}
        digest=hashlib.sha256(json.dumps(files,sort_keys=True).encode()).hexdigest()[:20]
        out=self.root/"generated"/digest
        for k,data in files.items():
            atomic(out/(k+".txt"),data)
        result={"id":digest,"paths":{k:str(out/(k+".txt")) for k in KINDS},
                "counts":{k:len(buckets[k]) for k in KINDS},"missing_enabled":missing,"created":stamp()}
        for k,data in files.items():
            atomic(self.root/"export"/(k+".txt"),data)
        result["native_ads_url"]="file://"+str(self.root/"export"/"ads.txt")
        writejson(self.root/"generation.json",result)
        # Keep immutable snapshots so an exported configuration never loses its source files.
        # Delete old snapshots only by explicit maintenance after checking active configurations.
        return result

    def status(self):
        entries=[]
        for s in self.sources:
            e={k:v for k,v in s.items() if k!="seed"}
            e["builtin"]=s["id"] in self.defaults
            e["local_seed"]="seed" in s
            p=self.file(s["id"])
            e["state"]=self.state.get(s["id"],{"status":"not_downloaded","count":0})
            e["has_previous"]=p.with_suffix(".previous").exists()
            entries.append(e)
        cron=Path("/etc/crontabs/root")
        scheduled=cron.exists() and "# TGEEK_MOSDNS_RULES" in cron.read_text()
        return {"version":VERSION,"mode":"preview-only","scheduled":scheduled,"sources":entries,
                "job":readjson(self.root/"job.json",{}),
                "generation":readjson(self.root/"generation.json",{}),
                "profile":readjson(self.root/"preview.json",{}),
                "test":readjson(self.root/"test-result.json",{}),
                "manual":{k:(self.root/("manual-"+k+".txt")).read_text()
                          if (self.root/("manual-"+k+".txt")).exists() else "" for k in KINDS}}

    def schedule(self, enabled):
        if not isinstance(enabled,bool):
            fail("Expected boolean enabled")
        path=Path("/etc/crontabs/root")
        lines=path.read_text().splitlines() if path.exists() else []
        lines=[x for x in lines if not x.endswith("# TGEEK_MOSDNS_RULES")]
        if enabled:
            lines.append("0 4 * * * /usr/bin/tgeek-mosdns-rules update all >/tmp/tgeek-mosdns-rules-cron.log 2>&1 # TGEEK_MOSDNS_RULES")
        subprocess.run(["crontab","-"],input="\n".join(lines)+"\n",text=True,check=True,timeout=10)
        return {"scheduled":bool(enabled),"time":"04:00 local"}

    def queue_update(self, ident="all"):
        if ident!="all":
            self.get(ident)
        job=readjson(self.root/"job.json",{})
        pid=job.get("pid")
        if isinstance(pid,int) and pid>0:
            try:
                cmdline=Path("/proc")/str(pid)/"cmdline"
                if b"rules.py" in cmdline.read_bytes() and b"worker" in cmdline.read_bytes():
                    fail("An update is already running")
            except FileNotFoundError:
                pass
        with (self.root/"worker.log").open("ab") as log:
            proc=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),"worker",ident],
                                  stdin=subprocess.DEVNULL,stdout=log,stderr=log,
                                  start_new_session=True,close_fds=True)
        job={"pid":proc.pid,"state":"running","started":stamp(),"source":ident}
        writejson(self.root/"job.json",job)
        return job

    def test_profile(self):
        info=readjson(self.root/"preview.json",{})
        source=self.root/"preview-profile.json"
        if not info or not source.exists():
            fail("Generate preview first")
        raw=source.read_bytes()
        conf=json.loads(raw)
        writejson(self.root/"test-result.json",{"ok":False,"tested":stamp(),"profile_sha256":hashlib.sha256(raw).hexdigest()})
        with tempfile.TemporaryDirectory(prefix="test-",dir=self.root) as tmp:
            tmp=Path(tmp)
            # Use isolated loopback ports and do not write production cache/log files.
            with socket.socket() as sk:
                sk.bind(("127.0.0.1",0))
                port=sk.getsockname()[1]
                with socket.socket() as api:
                    api.bind(("127.0.0.1",0))
                    api_port=api.getsockname()[1]
            conf["log"]={"level":"error","file":str(tmp/"mosdns.log")}
            conf["api"]={"http":"127.0.0.1:"+str(api_port)}
            for plug in conf["plugins"]:
                args=plug.get("args")
                if isinstance(args,dict):
                    if plug.get("type") in ("udp_server","tcp_server"):
                        args["listen"]="127.0.0.1:"+str(port)
                    if plug.get("type") in ("cache","stats_api"):
                        args.pop("dump_file",None)
                        args.pop("dump_interval",None)
            testfile=tmp/"test.json"
            writejson(testfile,conf)
            with (tmp/"process.log").open("wb") as log:
                process=subprocess.Popen(["mosdns","start","-c",str(testfile),"-d","/etc/mosdns"],
                                         stdout=log,stderr=log)
                try:
                    answer=None
                    for _ in range(6):
                        if process.poll() is not None:
                            fail("Isolated MosDNS exited; inspect logs on router")
                        time.sleep(0.6)
                        r=subprocess.run(["dig","@127.0.0.1","-p",str(port),"www.baidu.com","A",
                                          "+short","+time=2","+tries=1"],capture_output=True,text=True,timeout=5)
                        ips=[]
                        for line in r.stdout.splitlines():
                            try:
                                addr=ipaddress.ip_address(line.strip())
                                if addr.version==4 and not addr.is_unspecified and addr not in ipaddress.ip_network("198.18.0.0/15"):
                                    ips.append(str(addr))
                            except ValueError:
                                continue
                        if ips:
                            answer=ips
                            break
                    if not answer:
                        fail("Isolated resolver failed domestic real-IP test")
                    result={"ok":True,"tested":stamp(),"profile_sha256":hashlib.sha256(raw).hexdigest(),
                            "domestic_sample":"www.baidu.com","answer":answer,
                            "scope":"isolated-loopback-only; no production configuration changed"}
                    writejson(self.root/"test-result.json",result)
                    return result
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

    def preview(self, policy="domestic-default"):
        if policy not in ("domestic-default","native-fallback"):
            fail("Unknown policy")
        active=subprocess.run(["uci","-q","get","mosdns.config.configfile"],
                              capture_output=True,text=True,timeout=5).stdout.strip()
        if active!="/var/etc/mosdns.json":
            fail("Native generated MosDNS mode required. No runtime configuration changed.")
        native=json.loads(self.native.read_text())
        gen=self.generate()
        if gen["missing_enabled"]:
            fail("Enabled rules lack valid files: "+", ".join(gen["missing_enabled"]))
        profile=build_profile(native,gen["paths"],policy)
        native_hash=hashlib.sha256(self.native.read_bytes()).hexdigest()
        target=self.root/"preview-profile.json"
        writejson(target,profile)
        upstreams=[x.get("addr","") for p in native["plugins"] if p.get("tag")=="forward_remote"
                   for x in p.get("args",{}).get("upstreams",[])]
        warnings=[]
        if any("127.0.0.1:1053" in x or "[::1]:1053" in x for x in upstreams):
            warnings.append("Foreign upstream depends on Nikki 1053; disabling Nikki may break selected foreign queries and bypass devices may receive Fake-IP.")
        info={"mode":"preview-only","policy":policy,"created":stamp(),
              "base_sha256":native_hash,"generation":gen["id"],"path":str(target),
              "counts":gen["counts"],"warnings":warnings,"activated":False}
        writejson(self.root/"preview.json",info)
        return info


def build_profile(native, paths, policy):
    profile=copy.deepcopy(native)
    plugins=profile.get("plugins")
    if not isinstance(plugins,list):
        fail("Invalid native configuration")
    tags={p["tag"]:p for p in plugins if isinstance(p,dict) and "tag" in p}
    required={"main_sequence","query_is_reject_domain","query_is_greylist_domain",
              "query_is_local_domain","query_is_no_local_domain","fallback",
              "forward_local","forward_remote_upstream","whitelist","ddnslist","local_ptr",
              "greylist","has_resp_sequence","udp_server","tcp_server"}
    if not required<=tags.keys() or len(tags)!=len(plugins):
        fail("Unknown native tag layout")
    if any("tgeek_rules_" in tag for tag in tags):
        fail("Already managed configuration")
    seq=tags["main_sequence"].get("args")
    if not isinstance(seq,list):
        fail("Missing main sequence")
    def positions(exec_):
        return [i for i,x in enumerate(seq) if x.get("exec")==exec_]
    for name in ("$query_is_reject_domain","$query_is_greylist_domain","$query_is_local_domain",
                 "$query_is_no_local_domain","$fallback"):
        if len(positions(name))!=1:
            fail("Unexpected sequence layout: "+name)
    if not (positions("$query_is_reject_domain")[0]<positions("$query_is_greylist_domain")[0]<
            positions("$query_is_local_domain")[0]<positions("$fallback")[0]):
        fail("Unexpected native rule order")
    # Insert new domain sets before main sequence; keep all original plugin definitions.
    insert=plugins.index(tags["main_sequence"])
    for kind in KINDS:
        plugins.insert(insert,{"tag":"tgeek_rules_"+kind,"type":"domain_set",
                               "args":{"files":[paths[kind]]}})
        insert+=1
    def rule(match, execute):
        return {"matches":match,"exec":execute}
    # Managed advertisements checked before cache and Apple optimisation; preserve hosts
    # and original manual whitelist/DDNS exceptions without making domestic routes exemptions.
    ad_match=["qname $tgeek_rules_ads","!qname $whitelist","!qname $ddnslist","!qname $local_ptr"]
    anchor=next((i for i,x in enumerate(seq) if x.get("exec")=="$lazy_cache"), None)
    if anchor is None:
        anchor=next((i for i,x in enumerate(seq) if x.get("exec") in
                     ("$redirect","$query_is_apple_domain","$query_is_ddns_domain",
                      "$query_is_whitelist_domain","$query_is_reject_domain")),None)
    if anchor is None:
        fail("Unable to place pre-cache managed advertisements")
    seq[anchor:anchor]=[rule(ad_match,"black_hole 0.0.0.0 ::"),
                        rule(ad_match,"accept")]
    # Manual native greylist and managed explicit foreign take precedence over
    # automatic domestic subscriptions, but original whitelist remains deliberate exemption.
    anchor=positions("$query_is_greylist_domain")[0]
    if policy=="domestic-default":
        # Greylist must not fall through to domestic DNS on failure.
        seq[anchor:anchor+1]=[rule("qname $greylist","$forward_remote_upstream"),
                             {"exec":"jump has_resp_sequence"},
                             rule("qname $greylist","accept")]
        anchor+=3
    else:
        anchor+=1
        if anchor<len(seq) and seq[anchor].get("exec")=="jump has_resp_sequence":
            anchor+=1
    seq[anchor:anchor]=[
        rule("qname $tgeek_rules_foreign","$forward_remote_upstream"),
        {"exec":"jump has_resp_sequence"},
        rule("qname $tgeek_rules_foreign","accept"),
        rule("qname $tgeek_rules_domestic","$forward_local"),
        {"exec":"jump has_resp_sequence"},
        rule("qname $tgeek_rules_domestic","accept")]
    if policy=="domestic-default":
        # Explicit overseas list only; no geosite foreign, media-specific or
        # Apple alternative resolver, no parallel local/remote fallback.
        skip={"$query_is_no_local_domain","$query_is_stream_media_domain","$query_is_apple_domain"}
        seq[:]=[x for x in seq if x.get("exec") not in skip]
        seq[positions("$fallback")[0]]={"exec":"$forward_local"}
    # Original servers/API/upstreams stay unchanged; preview is never started by this tool.
    return profile


def rpc(method,args):
    handlers={"status":lambda s:s.status(),
              "update":lambda s:s.update(args.get("id","all")),
              "toggle":lambda s:s.configure(args["id"],args["enabled"]),
              "add":lambda s:s.add(args),
              "delete":lambda s:s.delete(args["id"]),
              "rollback":lambda s:s.rollback(args["id"]),
              "manual":lambda s:s.set_manual(args["kind"],args["data"]),
              "preview":lambda s:s.preview(args.get("policy","domestic-default")),
              "test":lambda s:s.test_profile(),
              "queue":lambda s:s.queue_update(args.get("id","all")),
              "schedule":lambda s:s.schedule(args["enabled"])}
    if method not in handlers:
        fail("Invalid method")
    ROOT.mkdir(exist_ok=True,parents=True,mode=0o700)
    if method=="status":
        return handlers[method](Store())
    with (ROOT/".lock").open("a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            fail("Rule update is running; retry later")
        return handlers[method](Store())


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("cmd",choices=["status","update","toggle","add","delete","rollback",
                                        "manual","preview","test","worker","schedule","rpc"])
    parser.add_argument("arg",nargs="?",default="")
    parser.add_argument("value",nargs="?",default="")
    ns=parser.parse_args()
    try:
        if ns.cmd=="worker":
            # Parent writes job record before releasing the lock.
            time.sleep(0.35)
            try:
                result=rpc("update",{"id":ns.arg or "all"})
                writejson(ROOT/"job.json",{"state":"done","finished":stamp(),"results":result["results"]})
            except Exception as exc:
                writejson(ROOT/"job.json",{"state":"error","finished":stamp(),"error":str(exc)[:240]})
                raise
        elif ns.cmd=="rpc":
            result=rpc(ns.arg,json.loads(sys.stdin.read() or "{}"))
        elif ns.cmd=="update":
            result=rpc("update",{"id":ns.arg or "all"})
        elif ns.cmd=="toggle":
            if ns.value not in ("0","1"):
                fail("Use toggle ID 0|1")
            result=rpc("toggle",{"id":ns.arg,"enabled":ns.value=="1"})
        elif ns.cmd in ("delete","rollback"):
            result=rpc(ns.cmd,{"id":ns.arg})
        elif ns.cmd=="preview":
            result=rpc("preview",{"policy":ns.arg or "domestic-default"})
        elif ns.cmd=="schedule":
            if ns.arg not in ("on","off"):
                fail("Use schedule on|off")
            result=rpc("schedule",{"enabled":ns.arg=="on"})
        elif ns.cmd in ("status","test"):
            result=rpc(ns.cmd,{})
        else:
            result=rpc(ns.cmd,json.load(sys.stdin))
        print(json.dumps({"ok":True,"result":result},ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({"ok":False,"error":str(exc)[:500]},ensure_ascii=False))
        return 1
    return 0


if __name__=="__main__":
    sys.exit(main())
