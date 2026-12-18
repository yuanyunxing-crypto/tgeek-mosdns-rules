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

VERSION = "1.0.0-preview.4"
ROOT = Path("/etc/tgeek-mosdns-rules")
CATALOG = Path("/usr/share/tgeek-mosdns-rules/sources.json")
NATIVE = Path("/var/etc/mosdns.json")
MAX_DOWNLOAD = 16 * 1024 * 1024
MAX_NATIVE_FILE = 64 * 1024 * 1024
MAX_NATIVE_TOTAL = 128 * 1024 * 1024
NATIVE_FILE_TYPES = ("domain_set", "ip_set", "adblock_set", "hosts", "redirect")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
KINDS = ("domestic", "foreign", "ads")
FORMATS = ("auto", "plain", "mosdns", "clash", "adguard", "hosts")
UPSTREAMS = {
    "ali": [{"addr":"https://223.5.5.5/dns-query","insecure_skip_verify":False},
            {"addr":"https://223.6.6.6/dns-query","insecure_skip_verify":False}],
    "tencent": [{"addr":"https://doh.pub/dns-query","bootstrap":"119.29.29.29","insecure_skip_verify":False}],
    "both": [{"addr":"https://223.5.5.5/dns-query","insecure_skip_verify":False},
             {"addr":"https://doh.pub/dns-query","bootstrap":"119.29.29.29","insecure_skip_verify":False}],
}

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


def profile_port(conf):
    ports=[]
    for p in conf["plugins"]:
        if p.get("type") in ("udp_server","tcp_server"):
            listen=p.get("args",{}).get("listen","")
            try:
                port=int(listen.rsplit(":",1)[1])
            except (ValueError,IndexError):
                fail("Unsupported DNS listener address")
            if not 1<=port<=65535:
                fail("Invalid DNS listener port")
            ports.append(port)
    if len(ports)!=2 or len(set(ports))!=1:
        fail("Expected one matching TCP and UDP listener")
    return ports[0]


def dns_sample(port,name,real=True,tcp=False):
    cmd=["dig","@127.0.0.1","-p",str(port),name,"A","+short","+time=2","+tries=1"]
    if tcp:
        cmd.append("+tcp")
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=5)
    if r.returncode:
        return []
    ips=[]
    for line in r.stdout.splitlines():
        try:
            addr=ipaddress.ip_address(line.strip())
        except ValueError:
            continue
        if addr.version==4 and (not real or (addr.is_global and not addr.is_multicast)):
            ips.append(str(addr))
    return ips


def ad_candidates(conf):
    tag=next((p for p in conf["plugins"] if p.get("tag")=="tgeek_rules_ads"),{})
    for f in tag.get("args",{}).get("files",[]):
        for line in Path(f).read_text().splitlines():
            if line.startswith(("domain:","full:")):
                name=normalize_domain(line.split(":",1)[1])
                if name:
                    yield name



def native_snapshot_path(root, source, sha):
    if not re.fullmatch(r"[0-9a-f]{64}",sha):
        fail("Invalid native rule snapshot hash")
    name=Path(source).name
    if not name or name in (".",".."):
        fail("Invalid native file name")
    return Path(root)/"native-data"/sha/name


def verify_native_snapshot(root, entries, full=True):
    if not isinstance(entries,list):
        fail("Native rule snapshot is missing; restore native mode and regenerate")
    seen=set()
    total=0
    for entry in entries:
        if not isinstance(entry,dict):
            fail("Invalid native rule snapshot entry")
        source=entry.get("source","")
        if not isinstance(source,str) or not Path(source).is_absolute() or source in seen:
            fail("Invalid native rule snapshot source")
        seen.add(source)
        sha=entry.get("sha256","")
        path=native_snapshot_path(root,source,sha)
        size=entry.get("size")
        if (str(path)!=entry.get("path") or not isinstance(size,int) or size<0 or
                size>MAX_NATIVE_FILE):
            fail("Invalid native rule snapshot metadata")
        total+=size
        if total>MAX_NATIVE_TOTAL:
            fail("Native rule snapshot exceeds size limit")
        if not path.is_file() or path.stat().st_size!=size:
            fail("Native rule snapshot file missing/size changed: "+str(path))
        if full and hashlib.sha256(path.read_bytes()).hexdigest()!=sha:
            fail("Native rule snapshot checksum mismatch: "+str(path))
    return True


def snapshot_native_inputs(native, root, saved=None):
    """Freeze ALL native rule input files before the native start hook runs.

    Native custom-mode startup can remove/recreate /var/mosdns and skip
    generating sets required by the automatic JSON (e.g. geosite_apple.txt).
    Both the isolated and production managed config must use the same
    immutable, durable copies, not a mix of original and snapshot files.
    When already managed, reuse the saved manifest even if /var was deleted.
    """
    profile=copy.deepcopy(native)
    if profile.get("include"):
        fail("Unsupported non-empty external include")
    if not isinstance(profile.get("plugins"),list):
        fail("Invalid native plugins")
    existing={}
    if saved is not None:
        verify_native_snapshot(root,saved)
        existing={x["source"]:x for x in saved}
    captured={}
    total=0
    for plug in profile["plugins"]:
        args=plug.get("args")
        if not isinstance(args,dict) or "files" not in args:
            continue
        if plug.get("type") not in NATIVE_FILE_TYPES or not isinstance(args["files"],list):
            fail("Unsupported native rule input plugin: "+str(plug.get("tag")))
        updated=[]
        for source in args["files"]:
            if not isinstance(source,str) or not Path(source).is_absolute():
                fail("Unsupported non-absolute or structured native rule input")
            if source not in captured:
                if saved is not None:
                    if source not in existing:
                        fail("Native rule source is missing from saved snapshot: "+source)
                    entry=copy.deepcopy(existing[source])
                else:
                    src=Path(source)
                    if not src.is_file():
                        fail("Native rule source missing before apply: "+source+
                             "; restore native auto mode/update GeoSite and retry")
                    if src.stat().st_size>MAX_NATIVE_FILE:
                        fail("Native rule input exceeds size limit: "+source)
                    raw=src.read_bytes()
                    if len(raw)>MAX_NATIVE_FILE:
                        fail("Native rule input exceeds size limit: "+source)
                    sha=hashlib.sha256(raw).hexdigest()
                    dest=native_snapshot_path(root,source,sha)
                    if not dest.is_file() or hashlib.sha256(dest.read_bytes()).hexdigest()!=sha:
                        if shutil.disk_usage(root).free<len(raw)+2*1024*1024:
                            fail("Not enough disk space to snapshot native rules")
                        atomic(dest,raw)
                    entry={"source":source,"path":str(dest),"sha256":sha,"size":len(raw)}
                captured[source]=entry
                total+=entry["size"]
                if total>MAX_NATIVE_TOTAL:
                    fail("Native rule inputs exceed total snapshot limit")
            updated.append(captured[source]["path"])
        args["files"]=updated
    manifest=list(captured.values())
    if saved is not None and set(existing)!=set(captured):
        fail("Saved native rule snapshot does not match captured base")
    verify_native_snapshot(root,manifest)
    return profile,manifest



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
        output={"results":results,"generation":result}
        # Automatic activation is opt-in and only when a managed instance is
        # already verified active. Updates never take over a native instance.
        state=readjson(self.root/"integration.json",{})
        prefs=readjson(self.root/"preferences.json",{})
        if (prefs.get("auto_apply") and state.get("phase")=="active"
                and not result["missing_enabled"] and state.get("generation")!=result["id"]):
            try:
                if self.current_config()==state.get("active_path") and self.running_config(state["active_path"]):
                    output["auto_apply"]=self.apply(state["policy"],state["upstream"])
            except Exception as exc:
                output["auto_apply_error"]=str(exc)[:500]
                writejson(self.root/"auto-apply-error.json",{"error":output["auto_apply_error"],"time":stamp()})
        return output

    def set_auto_apply(self, enabled):
        if not isinstance(enabled,bool):
            fail("Expected boolean enabled")
        writejson(self.root/"preferences.json",{"auto_apply":enabled})
        return {"auto_apply":enabled}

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
        job=readjson(self.root/"job.json",{})
        if job.get("state")=="running" and isinstance(job.get("pid"),int):
            try:
                args=(Path("/proc")/str(job["pid"])/"cmdline").read_bytes()
                if b"rules.py" not in args or b"worker" not in args:
                    job={**job,"state":"interrupted","error":"Worker exited before completion; check integration state"}
            except OSError:
                job={**job,"state":"interrupted","error":"Worker exited before completion; check integration state"}
        return {"version":VERSION,"mode":"managed-capable","scheduled":scheduled,"sources":entries,
                "integration":self.integration_status(),
                "auto_apply":bool(readjson(self.root/"preferences.json",{}).get("auto_apply")),
                "auto_apply_error":readjson(self.root/"auto-apply-error.json",{}),
                "job":job,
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

    def queue_job(self, operation, ident="all", upstream="native"):
        if operation not in ("update","apply","restore"):
            fail("Invalid background job")
        if operation=="update" and ident!="all":
            self.get(ident)
        if operation=="apply" and (ident not in ("native-fallback","domestic-default")
                                   or upstream not in ("native",*UPSTREAMS)):
            fail("Invalid policy/upstream")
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
            proc=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),"worker",operation,ident,upstream],
                                  stdin=subprocess.DEVNULL,stdout=log,stderr=log,
                                  start_new_session=True,close_fds=True)
        job={"pid":proc.pid,"state":"running","started":stamp(),"source":ident,"operation":operation}
        writejson(self.root/"job.json",job)
        return job

    def queue_update(self, ident="all"):
        return self.queue_job("update",ident)

    def test_profile(self):
        info=readjson(self.root/"preview.json",{})
        source=self.root/"preview-profile.json"
        if not info or not source.exists():
            fail("Generate preview first")
        raw=source.read_bytes()
        conf=json.loads(raw)
        verify_native_snapshot(self.root,info.get("native_snapshot"))
        if info.get("profile_sha256")!=hashlib.sha256(raw).hexdigest():
            fail("Preview profile changed; generate preview again")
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
                    for _ in range(8):
                        if process.poll() is not None:
                            detail=(tmp/"process.log").read_text(errors="replace")[-320:]
                            fail("Isolated MosDNS exited: "+detail)
                        time.sleep(0.6)
                        answer=dns_sample(port,"www.baidu.com",real=True)
                        if answer and dns_sample(port,"www.baidu.com",real=True,tcp=True):
                            break
                        answer=None
                    if not answer:
                        fail("Isolated resolver failed domestic UDP/TCP real-IP test")
                    ads_sample=""
                    candidates=ad_candidates(conf)
                    for i,name in enumerate(candidates):
                        if i>=4:
                            break
                        if "0.0.0.0" in dns_sample(port,name,real=False):
                            ads_sample=name
                            break
                    if info.get("counts",{}).get("ads",0) and not ads_sample:
                        fail("Isolated managed ad-rule sample did not return blackhole")
                    result={"ok":True,"tested":stamp(),"profile_sha256":hashlib.sha256(raw).hexdigest(),
                            "domestic_sample":"www.baidu.com","answer":answer,"ads_sample":ads_sample,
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

    def preview(self, policy="native-fallback", upstream="native"):
        if policy not in ("domestic-default","native-fallback") or upstream not in ("native",*UPSTREAMS):
            fail("Unknown policy or domestic DNS provider")
        raw,_=self.native_base()
        native=json.loads(raw)
        gen=self.generate()
        if gen["missing_enabled"]:
            fail("Enabled rules lack valid files: "+", ".join(gen["missing_enabled"]))
        if self.current_config()==str(self.native):
            stable,manifest=snapshot_native_inputs(native,self.root)
        else:
            saved=readjson(self.root/"integration.json",{}).get("native_snapshot")
            if saved is None:
                fail("Managed configuration predates durable native snapshots; restore native and reapply")
            stable,manifest=snapshot_native_inputs(native,self.root,saved)
        profile=build_profile(stable,gen["paths"],policy,upstream)
        native_hash=hashlib.sha256(raw).hexdigest()
        target=self.root/"preview-profile.json"
        writejson(target,profile)
        upstreams=[x.get("addr","") for p in native["plugins"] if p.get("tag")=="forward_remote"
                   for x in p.get("args",{}).get("upstreams",[])]
        warnings=[]
        if any("127.0.0.1:1053" in x or "[::1]:1053" in x for x in upstreams):
            warnings.append("Foreign upstream depends on Nikki 1053; disabling Nikki may break selected foreign queries and bypass devices may receive Fake-IP.")
        if policy=="domestic-default" and not gen["counts"]["foreign"]:
            warnings.append("Explicit foreign rule list is empty; unclassified domains will use domestic DNS.")
        info={"mode":"preview","policy":policy,"upstream":upstream,"created":stamp(),
              "base_sha256":native_hash,"generation":gen["id"],"path":str(target),
              "profile_sha256":hashlib.sha256(target.read_bytes()).hexdigest(),
              "native_snapshot":manifest,"native_snapshot_files":len(manifest),
              "native_snapshot_bytes":sum(x["size"] for x in manifest),
              "counts":gen["counts"],"warnings":warnings,"activated":False}
        writejson(self.root/"preview.json",info)
        return info

    def current_config(self):
        return subprocess.run(["uci","-q","get","mosdns.config.configfile"],
                              capture_output=True,text=True,timeout=5,check=True).stdout.strip()

    def uci_fingerprint(self):
        raw=subprocess.run(["uci","export","mosdns"],capture_output=True,text=True,
                           timeout=5,check=True).stdout
        # The only UCI option we change is configfile. All other native options
        # must remain unchanged while using a captured native configuration.
        lines=[line for line in raw.splitlines()
               if not re.match(r"^\s*option\s+configfile\s",line)]
        return hashlib.sha256("\n".join(lines).encode()).hexdigest()

    def clean_uci(self):
        p=subprocess.run(["uci","changes","mosdns"],capture_output=True,text=True,
                         timeout=5,check=True)
        if p.stdout.strip():
            fail("MosDNS has unapplied UCI changes; save or discard them first")

    def running_config(self, path):
        # Match the exact process command line, not just a pid or a config file.
        pids=[]
        for proc in Path("/proc").glob("[0-9]*"):
            try:
                args=(proc/"cmdline").read_bytes().decode(errors="replace").split("\0")
                if (len(args)>3 and Path(args[0]).name=="mosdns" and "start" in args
                        and "-c" in args and args[args.index("-c")+1]==str(path)):
                    pids.append(int(proc.name))
            except (OSError,ValueError,IndexError):
                continue
        return sorted(pids)

    def integration_status(self):
        state=readjson(self.root/"integration.json",{})
        result=copy.deepcopy(state)
        try:
            configured=self.current_config()
            result["configured_path"]=configured
            result["running_pids"]=self.running_config(configured)
            active=bool(state.get("active_path") and configured==state["active_path"]
                        and result["running_pids"])
            result["active"]=active
            result["pending_rules"]=bool(active and
                state.get("generation")!=readjson(self.root/"generation.json",{}).get("id"))
            if active:
                p=Path(configured)
                result["config_verified"]=p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()==state.get("profile_sha256")
                result["native_settings_changed"]=self.uci_fingerprint()!=state.get("native_uci_sha256")
                try:
                    result["native_snapshot_ok"]=verify_native_snapshot(self.root,state.get("native_snapshot"),full=False)
                except Exception as exc:
                    result["native_snapshot_ok"]=False
                    result["native_snapshot_error"]=str(exc)[:240]
        except Exception as exc:
            result["active"]=False
            result["status_error"]=str(exc)[:200]
        return result

    def native_base(self):
        configured=self.current_config()
        state=readjson(self.root/"integration.json",{})
        if configured==str(self.native):
            return self.native.read_bytes(),self.uci_fingerprint()
        if configured!=state.get("active_path"):
            fail("Unknown/custom MosDNS configuration. Restore native automatic mode first.")
        if self.uci_fingerprint()!=state.get("native_uci_sha256"):
            fail("Native MosDNS settings changed while managed. Restore native mode, then apply again.")
        base=(self.root/"base-native.json").read_bytes()
        if hashlib.sha256(base).hexdigest()!=state.get("native_sha256"):
            fail("Saved native base configuration failed integrity check")
        return base,state["native_uci_sha256"]

    def check_activation_support(self):
        if not shutil.which("dig"):
            fail("Install bind-dig before applying (dig is needed for DNS health checks)")
        init=Path("/etc/init.d/mosdns").read_text()
        # Stock sbwml native startup supports arbitrary config paths via -c,
        # and only regenerates /var/etc/mosdns.json in automatic mode.
        required=('/var/etc/mosdns.json','mosdns.config.configfile',
                  'procd_append_param command -c "$CONF"','generate_config')
        if not all(s in init for s in required):
            fail("Unsupported MosDNS startup script; no changes made")
        enabled=subprocess.run(["uci","-q","get","mosdns.config.enabled"],
                               capture_output=True,text=True,timeout=5).stdout.strip()
        if enabled!="1":
            fail("MosDNS must be enabled and running before applying")

    def set_config(self, path):
        self.clean_uci()
        try:
            subprocess.run(["uci","set","mosdns.config.configfile="+str(path)],
                           check=True,timeout=5,capture_output=True)
            subprocess.run(["uci","commit","mosdns"],check=True,timeout=10,capture_output=True)
        except Exception:
            subprocess.run(["uci","-q","revert","mosdns.config.configfile"],
                           timeout=5,capture_output=True)
            raise
        if self.current_config()!=str(path):
            fail("UCI configuration switch failed")

    def restart_service(self):
        subprocess.run(["/etc/init.d/mosdns","restart"],check=True,timeout=90,
                       capture_output=True)

    def live_health(self, path, port, ads_sample=None, real=True):
        last=""
        for _ in range(10):
            time.sleep(0.8)
            pids=self.running_config(path)
            if not pids:
                last="MosDNS not running with target config"
                continue
            try:
                answer=dns_sample(port,"www.baidu.com",real=real)
                if not answer:
                    last="Domestic DNS sample did not resolve"
                    continue
                if not dns_sample(port,"www.baidu.com",real=real,tcp=True):
                    last="TCP DNS sample did not resolve"
                    continue
                if ads_sample and "0.0.0.0" not in dns_sample(port,ads_sample,real=False):
                    last="Managed advertisement query did not return a blocked address"
                    continue
                return {"pids":pids,"domestic_sample":"www.baidu.com","answer":answer,
                        "ads_sample":ads_sample or "", "udp":True,"tcp":True}
            except (OSError,subprocess.SubprocessError) as exc:
                last=str(exc)
        fail("Runtime DNS health check failed: "+last)

    def capture_activation_logs(self, target):
        try:
            p=subprocess.run(["logread","-e","mosdns"],capture_output=True,text=True,timeout=5)
            lines=p.stdout.splitlines()[-120:]
            detail=[line for line in lines if str(target) in line or
                    re.search(r"failed to init|failed to load|FATAL|address already in use",line,re.I)]
            log=self.root/"last-activation-error.log"
            atomic(log,"\n".join(detail[-30:])+"\n")
            return str(log)
        except Exception:
            return ""

    def apply(self, policy="native-fallback", upstream="native"):
        self.check_activation_support()
        self.clean_uci()
        previous=self.current_config()
        if not self.running_config(previous):
            fail("Configured MosDNS is not currently running; no changes made")
        old=readjson(self.root/"integration.json",{})
        if old.get("phase") in ("activating","rollback_failed","restoring"):
            fail("An incomplete activation exists; restore native mode first")
        base,ucihash=self.native_base()
        info=self.preview(policy,upstream)
        proof=self.test_profile()
        raw=(self.root/"preview-profile.json").read_bytes()
        sha=hashlib.sha256(raw).hexdigest()
        if not proof.get("ok") or proof.get("profile_sha256")!=sha:
            fail("Isolated test did not validate this exact configuration")
        if self.current_config()!=previous or self.uci_fingerprint()!=ucihash:
            fail("MosDNS configuration changed during validation")
        if previous==str(self.native) and self.native.read_bytes()!=base:
            fail("Native configuration regenerated during validation; retry")
        verify_native_snapshot(self.root,info.get("native_snapshot"))
        if previous==str(self.native):
            atomic(self.root/"base-native.json",base)
        target=self.root/"managed"/(sha+".json")
        atomic(target,raw)
        port=profile_port(json.loads(raw))
        before=copy.deepcopy(old)
        if previous==str(self.native):
            before={"phase":"native","active_path":"","native_path":str(self.native)}
        journal={"phase":"activating","native_path":str(self.native),"active_path":str(target),
                 "previous_path":previous,"native_sha256":hashlib.sha256(base).hexdigest(),
                 "native_uci_sha256":ucihash,"profile_sha256":sha,
                 "generation":info["generation"],"counts":info["counts"],
                 "native_snapshot":info["native_snapshot"],
                 "native_snapshot_files":info["native_snapshot_files"],
                 "native_snapshot_bytes":info["native_snapshot_bytes"],
                 "policy":policy,"upstream":upstream,"port":port,
                 "updated":stamp(),"previous_state":before}
        writejson(self.root/"integration.json",journal)
        try:
            self.set_config(target)
            self.restart_service()
            health=self.live_health(target,port,proof.get("ads_sample"))
            journal.update({"phase":"active","health":health,"activated":stamp()})
            journal.pop("previous_state",None)
            writejson(self.root/"integration.json",journal)
            (self.root/"auto-apply-error.json").unlink(missing_ok=True)
            return self.integration_status()
        except Exception as exc:
            diagnostic=self.capture_activation_logs(target)
            try:
                self.set_config(previous)
                self.restart_service()
                self.live_health(previous,port,real=False)
                before.update({"last_error":str(exc)[:500],"last_rollback":stamp(),"diagnostic_log":diagnostic})
                writejson(self.root/"integration.json",before)
            except Exception as rollback_error:
                journal.update({"phase":"rollback_failed","last_error":str(exc)[:500],
                                "rollback_error":str(rollback_error)[:500],"diagnostic_log":diagnostic})
                writejson(self.root/"integration.json",journal)
                fail("Activation failed and native rollback could not be verified: "+str(rollback_error)[:200])
            fail("Activation failed; previous configuration restored: "+str(exc)[:300])

    def restore_native(self):
        self.clean_uci()
        state=readjson(self.root/"integration.json",{})
        configured=self.current_config()
        previous_state=state.get("previous_state",{})
        recoverable_previous=(state.get("phase") in ("activating","rollback_failed","restoring")
                              and configured==state.get("previous_path")
                              and configured==previous_state.get("active_path"))
        if configured!=str(self.native) and configured!=state.get("active_path") and not recoverable_previous:
            fail("Current configuration was changed outside TGEEK; refusing to overwrite it")
        # Recovery is allowed even after interrupted activation/rollback.
        if configured==str(self.native) and self.running_config(self.native):
            state.update({"phase":"native","active_path":"","restored":stamp()})
            writejson(self.root/"integration.json",state)
            return self.integration_status()
        state.update({"phase":"restoring","native_path":str(self.native)})
        writejson(self.root/"integration.json",state)
        try:
            port=int(subprocess.run(["uci","-q","get","mosdns.config.listen_port"],
                capture_output=True,text=True,timeout=5,check=True).stdout.strip())
            if not 1<=port<=65535:
                fail("Invalid native listen port")
            self.set_config(self.native)
            self.restart_service()
            health=self.live_health(self.native,port,real=False)
            state.update({"phase":"native","active_path":"","health":health,"restored":stamp()})
            writejson(self.root/"integration.json",state)
            return self.integration_status()
        except Exception as exc:
            state.update({"phase":"rollback_failed","last_error":str(exc)[:500]})
            writejson(self.root/"integration.json",state)
            fail("Native restoration could not be verified: "+str(exc)[:300])



def build_profile(native, paths, policy, upstream="native"):
    if native.get("include"):
        fail("Unsupported non-empty external include")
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
    # Unify Apple routing with the existing or selected domestic provider.
    # Remove the special Apple sequence even in native-fallback policy and
    # replace its otherwise unused 114 forwarder, eliminating its old upstreams.
    if upstream in UPSTREAMS:
        tags["forward_local"]["args"]={"concurrent":len(UPSTREAMS[upstream]),
                                         "upstreams":copy.deepcopy(UPSTREAMS[upstream])}
    elif upstream!="native":
        fail("Unknown domestic upstream preset")
    if "forward_xinfeng_udp" in tags:
        tags["forward_xinfeng_udp"]["args"]=copy.deepcopy(tags["forward_local"]["args"])
    seq[:]=[x for x in seq if x.get("exec")!="$query_is_apple_domain"]
    # Do not import stale cached Fake-IP/old route results into managed mode.
    # Keep in-memory caching and native statistics.
    for plug in plugins:
        if plug.get("type")=="cache":
            plug.get("args",{}).pop("dump_file",None)
            plug.get("args",{}).pop("dump_interval",None)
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
    if "geosite_cn" in tags:
        i=positions("$query_is_local_domain")[0]+1
        if i<len(seq) and seq[i].get("exec")=="jump has_resp_sequence":
            i+=1
        seq.insert(i,rule("qname $geosite_cn","accept"))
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
              "preview":lambda s:s.preview(args.get("policy","native-fallback"),args.get("upstream","native")),
              "apply":lambda s:s.apply(args.get("policy","native-fallback"),args.get("upstream","native")),
              "restore":lambda s:s.restore_native(),
              "auto_apply":lambda s:s.set_auto_apply(args["enabled"]),
              "queue_apply":lambda s:s.queue_job("apply",args.get("policy","native-fallback"),args.get("upstream","native")),
              "queue_restore":lambda s:s.queue_job("restore"),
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
                                        "manual","preview","test","apply","restore","auto_apply","worker","schedule","rpc"])
    parser.add_argument("arg",nargs="?",default="")
    parser.add_argument("value",nargs="?",default="")
    parser.add_argument("extra",nargs="?",default="")
    ns=parser.parse_args()
    try:
        if ns.cmd=="worker":
            # Parent writes job record before releasing the lock.
            time.sleep(0.35)
            try:
                operation=ns.arg
                if operation=="update":
                    result=rpc("update",{"id":ns.value or "all"})
                elif operation=="apply":
                    result=rpc("apply",{"policy":ns.value or "native-fallback","upstream":ns.extra or "native"})
                elif operation=="restore":
                    result=rpc("restore",{})
                else:
                    # Prior preview workers passed only a subscription ID.
                    operation="update"
                    result=rpc("update",{"id":ns.arg or "all"})
                writejson(ROOT/"job.json",{"state":"done","operation":operation,"finished":stamp(),
                                          "results":result.get("results",{}),
                                          "auto_apply_error":result.get("auto_apply_error","")})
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
        elif ns.cmd in ("preview","apply"):
            result=rpc(ns.cmd,{"policy":ns.arg or "native-fallback","upstream":ns.value or "native"})
        elif ns.cmd=="restore":
            result=rpc("restore",{})
        elif ns.cmd in ("schedule","auto_apply"):
            if ns.arg not in ("on","off"):
                fail("Use "+ns.cmd+" on|off")
            result=rpc(ns.cmd,{"enabled":ns.arg=="on"})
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
