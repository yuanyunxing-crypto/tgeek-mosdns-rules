#!/usr/bin/python3
"""TGEEK MosDNS Rules: independent subscriptions and validated MosDNS integration."""
import argparse
import copy
import fcntl
import gzip
import io
from bisect import bisect_left
from collections import Counter
import hashlib
import http.client
import ipaddress
import json
import os
import re
import resource
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

VERSION = "1.0.9"
PACKAGE_VERSION = "1.0.9-r2"
FEATURE_DEFAULTS = {"routing_enabled": True, "ads_enabled": True, "exempt": []}
ROOT = Path("/etc/tgeek-mosdns-rules")
CATALOG = Path("/usr/share/tgeek-mosdns-rules/sources.json")
NATIVE = Path("/var/etc/mosdns.json")
METRIC_NAMES = ("tgeek_total", "tgeek_ads", "tgeek_domestic", "tgeek_foreign")
MAX_DOWNLOAD = 16 * 1024 * 1024
MAX_NATIVE_FILE = 64 * 1024 * 1024
MAX_NATIVE_TOTAL = 128 * 1024 * 1024
NATIVE_FILE_TYPES = ("domain_set", "ip_set", "adblock_set", "hosts", "redirect")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
KINDS = ("domestic", "foreign", "foreign_auto", "ads")
MANUAL_KINDS = ("domestic", "foreign", "ads")
ROUTE_KINDS = KINDS + ("domestic_manual",)
FORMATS = ("auto", "plain", "mosdns", "clash", "adguard", "hosts", "mrs")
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


def native_ui_status(action="status"):
    try:
        p=subprocess.run([sys.executable,str(Path(__file__).with_name("native_luci.py")),action],
                         capture_output=True,text=True,timeout=5)
        return json.loads(p.stdout)
    except (OSError,ValueError,subprocess.SubprocessError):
        return {"state":"error","error":"Native LuCI compatibility check unavailable"}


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
        line = line[2:].strip()
    line = line.split(" #", 1)[0].strip().strip("'\"")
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
        typ = "full" if fmt in ("clash","mrs","adguard","hosts") else "domain"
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


def parse(text, fmt, kind, protect=True):
    rules, exclusions = set(), set()
    skipped = 0
    raw_count = 0
    duplicates = 0
    for line in text.splitlines():
        if line.strip() and not line.lstrip().startswith(("#", "!", ";", "[")) and line.strip() != "payload:":
            raw_count += 1
        result = parse_rule(line, fmt)
        if not result:
            if line.strip() and not line.lstrip().startswith(("#", "!", ";", "[")) and line.strip() != "payload:":
                skipped += 1
            continue
        exclude, typ, name = result
        bucket = exclusions if exclude else rules
        if (typ, name) in bucket:
            duplicates += 1
        bucket.add((typ, name))
    protected = {("domain", p) for p in PROTECTED} if kind == "ads" and protect else set()
    # Conservative: omit any rule overlapping an exception, even its parent.
    filters = exclusions | protected
    safe = {r for r in rules if not any(overlaps(r, e) for e in filters)}
    return ["%s:%s" % r for r in sorted(safe)], {
        "raw_count":raw_count, "duplicate_lines":duplicates, "parsed":len(rules), "excluded":len(rules)-len(safe), "protected_filtered":sum(any(overlaps(r, e) for e in protected) for r in rules if not any(overlaps(r, e) for e in exclusions)),
        "unsupported":skipped, "exceptions":len(exclusions)
    }


def check_url(url):
    if not isinstance(url, str) or len(url)>2048 or any(c in url for c in "\r\n\t"):
        fail("Invalid URL")
    p=urllib.parse.urlsplit(url)
    if p.scheme!="https" or not p.hostname or p.username or p.password or p.fragment:
        fail("Only credential-free HTTPS subscription URLs are accepted")
    return url


def text_equivalent(url):
    """Only known repositories publish interchangeable MRS and LIST files.
    Preserve an explicitly selected HTTPS mirror; never guess arbitrary URLs.
    """
    prefix = ""
    for mirror in ("https://gh-proxy.com/", "https://ghfast.top/"):
        if url.startswith(mirror):
            prefix, url = mirror, url[len(mirror):]
            if url.startswith(("github.com/","raw.githubusercontent.com/")):
                url="https://"+url
            break
    m = re.fullmatch(r"https://(?:raw\.githubusercontent\.com/MetaCubeX/meta-rules-dat/(?:refs/heads/)?meta/|github\.com/MetaCubeX/meta-rules-dat/raw/(?:refs/heads/)?meta/)geo/geosite/([a-zA-Z0-9@!_-]+)\.mrs", url, re.I)
    if m:
        return prefix+"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/"+m[1]+".list"
    if re.fullmatch(r"https://raw\.githubusercontent\.com/wwqgtxx/clash-rules/(?:refs/heads/)?release/fakeip-filter\.mrs", url, re.I):
        return prefix+"https://raw.githubusercontent.com/wwqgtxx/clash-rules/release/fakeip-filter.list"
    return None


LEGACY_SOURCE_IDS = frozenset(['google-cn', 'games-cn', 'electronics-cn', 'hp-candidate', 'openai', 'gemini', 'meta-ai', 'anthropic', 'xai', 'perplexity', 'groq', 'youtube', 'google', 'github', 'telegram', 'netflix', 'tiktok', 'amazon', 'paypal', 'onedrive', 'sony', 'pikpak', 'steam-global', 'microsoft-global', 'apple-global', 'speedtest', 'cn-geosite', 'cn-geolocation', 'google-cn-meta', 'game-download-cn', 'banks-cn', 'ai-cn', 'deepseek', 'private-trackers', 'public-trackers', 'meta-ads', 'acl4ssr-ads', 'hagezi-light', 'personal-openai', 'personal-gemini', 'personal-meta-ai', 'personal-sony', 'personal-steam-cn', 'personal-steam-global', 'personal-china', 'personal-direct', 'personal-proxy', 'personal-gfw', 'personal-pt', 'personal-pikpak', 'personal-apple', 'personal-ads'])
DOWNLOAD_DEFAULTS = {"mode":"direct","proxy":"http://127.0.0.1:7890","mirror":"https://gh-proxy.com/"}
KNOWN_MIRRORS = ("https://gh-proxy.com/", "https://ghfast.top/")
PROBE_URL = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/china-list.txt"
REPO_RE = re.compile(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+")
CURL_ERRORS = {
    1:"不支持的协议", 2:"curl 参数或功能不兼容", 3:"URL 格式错误",
    5:"代理 DNS 解析失败", 6:"目标 DNS 解析失败", 7:"无法连接",
    18:"传输不完整", 22:"HTTP 请求被拒绝", 23:"文件写入失败",
    28:"连接或下载超时", 35:"TLS 握手失败", 47:"重定向次数过多",
    51:"证书或主机名校验失败", 52:"服务器未返回数据", 55:"发送失败",
    56:"接收失败/连接被断开", 58:"本地证书错误", 60:"TLS 证书验证失败",
    63:"下载超过大小限制", 67:"认证失败", 77:"CA 证书文件不可用",
    80:"TLS 连接关闭失败", 90:"证书公钥验证失败", 97:"代理握手失败",
}


def validate_download_options(mode, proxy, mirror):
    if mode not in ("direct","proxy","mirror"):
        fail("未知下载方式")
    if not isinstance(proxy,str) or not re.fullmatch(r"(?:http|socks5h)://(?:127\.0\.0\.1|\[::1\]):[0-9]{1,5}",proxy):
        fail("Nikki 代理须为本机 HTTP 或 SOCKS5h 地址，如 http://127.0.0.1:7890")
    if not 1<=urllib.parse.urlsplit(proxy).port<=65535:
        fail("代理端口无效")
    check_url(mirror)
    p=urllib.parse.urlsplit(mirror)
    if p.query or not mirror.endswith("/") or any(c.isspace() for c in mirror):
        fail("GitHub 加速前缀须以 / 结尾的 HTTPS 地址，不能包含查询参数")
    return {"mode":mode,"proxy":proxy,"mirror":mirror}


def github_raw_parts(url):
    """Return exact GitHub repository, ref and path; never forward credentials to a mirror."""
    p=urllib.parse.urlsplit(url)
    if p.scheme!="https" or p.netloc.lower() not in ("raw.githubusercontent.com","github.com") or p.query or p.fragment:
        return None
    parts=p.path.strip("/").split("/")
    if len(parts)<4:
        return None
    owner,repo=parts[:2]
    if not REPO_RE.fullmatch(owner+"/"+repo) or repo in (".",".."):
        return None
    rest=parts[2:]
    if p.netloc.lower()=="github.com":
        if rest.pop(0)!="raw":
            return None
    if rest[:2] in (["refs","heads"],["refs","tags"]):
        rest=rest[2:]
    if len(rest)<2:
        return None
    decoded=[urllib.parse.unquote(x) for x in rest]
    if any(not x or x in (".","..") or "/" in x or "\\" in x or any(ord(c)<32 for c in x) for x in decoded):
        return None
    return owner+"/"+repo,decoded[0],"/".join(decoded[1:])


def unwrap_github(url, mirror):
    for prefix in sorted(set(KNOWN_MIRRORS+(mirror,)),key=len,reverse=True):
        if url.startswith(prefix):
            candidate=url[len(prefix):]
            if candidate.startswith(("github.com/","raw.githubusercontent.com/")):
                candidate="https://"+candidate
            if github_raw_parts(candidate):
                return candidate
    return url


def config_line(name,value):
    # curl config is fed via stdin, never in process arguments or RPC results.
    if not isinstance(value,str) or any(ord(c)<32 or ord(c)==127 for c in value):
        fail("认证字段含非法控制字符")
    return name+' = "'+value.replace("\\","\\\\").replace('"','\\"')+'"\n'


class DownloadFailure(ValueError):
    pass


def curl_diagnostic(proc, route):
    try:
        code,connect=map(int,(proc.stdout or "").strip().split())
    except (ValueError,AttributeError):
        code=connect=0
    ret=proc.returncode
    diag={"route":route,"curl_exit":ret,"http_code":code,"proxy_http_code":connect}
    if connect==407 or code==407:
        message="代理 HTTP 407：需要 Nikki 代理认证"
    elif code>=400:
        message="HTTP "+str(code)+("：文件不存在或私有仓库无访问权限" if code==404 else "：权限或限流，请检查认证" if code in (401,403,429) else "")
    elif ret:
        message="curl "+str(ret)+"："+CURL_ERRORS.get(ret,"下载失败")
    elif not 200<=code<300:
        message="HTTP "+str(code)+"：不是成功的文件响应"
    else:
        message=""
    return diag,message


def read_limited(path):
    with path.open("rb") as f:
        data = f.read(MAX_DOWNLOAD+1)
    if len(data)>MAX_DOWNLOAD:
        fail("规则文件超过 16 MiB 限制")
    return data


def limit_converter_output():
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_DOWNLOAD+1,MAX_DOWNLOAD+1))


def find_mihomo():
    return next((x for x in ("/usr/bin/mihomo","/usr/bin/clash_meta","/usr/bin/clash") if os.path.isfile(x) and os.access(x,os.X_OK)),None)


def decode_subscription(dest, url, fmt):
    data=read_limited(dest)
    effective=fmt
    binary=data.startswith(b"\x28\xb5\x2f\xfd")
    if binary and (fmt=="mrs" or urllib.parse.urlsplit(url).path.lower().endswith(".mrs")):
        # Use the locally installed Mihomo only as an offline format converter.
        # Never launch a core or change its configuration. Known public MRS
        # sources use their verified text counterpart and need no Mihomo.
        core=find_mihomo()
        if not core:
            fail("MRS 二进制域名规则需要已安装的 Mihomo 转换器，或使用该规则的 .list 文本地址")
        out=dest.with_name("converted.txt")
        try:
            subprocess.run([core,"convert-ruleset","domain","mrs",str(dest),str(out)],
                           cwd=dest.parent,check=True,timeout=45,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           preexec_fn=limit_converter_output)
        except (OSError,subprocess.SubprocessError):
            fail("MRS 域名转换失败：请检查 Mihomo 版本及规则行为（不支持 IP-CIDR MRS）")
        if not out.is_file():
            fail("MRS 转换器没有输出域名文本；请检查 Mihomo 版本")
        data=read_limited(out)
        effective="clash"
    elif binary:
        zstd=shutil.which("zstd")
        if not zstd:
            fail("检测到 Zstandard 压缩或 MRS 二进制；请改用 .list 文本订阅，或安装 zstd / 选择 MRS 格式")
        try:
            out=dest.with_name("uncompressed.txt")
            with out.open("wb") as f:
                subprocess.run([zstd,"-dc","--",str(dest)],stdout=f,stderr=subprocess.DEVNULL,
                               check=True,timeout=30,preexec_fn=limit_converter_output)
            data=read_limited(out)
        except (OSError,subprocess.SubprocessError):
            fail("Zstandard 解压失败")
    elif data.startswith(b"\x1f\x8b"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                data=f.read(MAX_DOWNLOAD+1)
        except (OSError,EOFError):
            fail("GZIP 订阅解压失败")
        if len(data)>MAX_DOWNLOAD:
            fail("解压规则超过 16 MiB 限制")
    if data.startswith((b"\xff\xfe",b"\xfe\xff")):
        encoding="utf-16"
    else:
        encoding="utf-8-sig"
    try:
        raw=data.decode(encoding)
    except UnicodeDecodeError:
        fail("订阅不是 UTF-8/UTF-16 文本；可能是 MRS、GeoSite DAT 或其他二进制格式，请使用域名文本地址")
    if "\x00" in raw or any(ord(c)<32 and c not in "\r\n\t" for c in raw):
        fail("订阅包含二进制内容；不支持 GeoIP/GeoSite DAT、IP 规则或任意二进制格式")
    if raw.lstrip().lower().startswith(("<html","<!doctype","<?xml","{")):
        fail("订阅返回网页或 JSON，而非域名规则文本")
    if effective=="mrs" or (effective=="auto" and urllib.parse.urlsplit(url).path.endswith(".list") and "meta-rules-dat" in url):
        effective="clash"
    return raw,effective


def overlap_index(targets):
    domains=set()
    exact=set()
    for row in targets:
        typ,name=row.split(":",1)
        (domains if typ=="domain" else exact).add(name)
    return domains,exact,sorted(".".join(reversed(name.split("."))) for name in domains|exact)


def rule_overlap_count(rows, index):
    """Count rules that overlap a target, not necessarily wholly superseded."""
    domains,exact,all_names=index
    if not all_names:
        return 0
    count=0
    for row in rows:
        typ,name=row.split(":",1)
        labels=name.split(".")
        hit=name in exact or any(".".join(labels[i:]) in domains for i in range(len(labels)))
        if not hit and typ=="domain":
            prefix=".".join(reversed(labels))+"."
            i=bisect_left(all_names,prefix)
            hit=i<len(all_names) and all_names[i].startswith(prefix)
        count+=bool(hit)
    return count


def canonical_source_url(url):
    url=text_equivalent(url) or url
    for prefix in ("https://gh-proxy.com/","https://ghfast.top/"):
        if url.startswith(prefix+"https://"):
            url=url[len(prefix):]
            break
    return re.sub(r"^(https://raw\.githubusercontent\.com/[^/]+/[^/]+/)refs/heads/",r"\1",url)

def parse_providers(data, default_kind):
    """Import only URL-bearing flow/block provider definitions, not full YAML.
    No aliases are evaluated and no arbitrary YAML or shell code is loaded.
    """
    if not isinstance(data,str) or len(data)>256*1024 or default_kind not in KINDS:
        fail("批量导入内容或默认分类无效")
    out=[]
    current=None
    block=[]
    def flush():
        if current and block:
            content=" ".join(block)
            found=re.search(r'\burl:\s*["\']?(https?://[^"\'\s,}]+)',content)
            if found:
                out.append((current,check_url(found[1]),content))
    for line in data.splitlines():
        line=line.strip()
        if not line or line.startswith("#") or line=="rule-providers:":
            continue
        m=re.match(r"^([A-Za-z0-9_!@.-]+):\s*(.*)$",line)
        if m and m[1] not in ("url","type","behavior","format","path","interval","proxy","header","size-limit"):
            flush()
            current=m[1]
            block=[line]
        elif current:
            block.append(line)
    flush()
    if not out or len(out)>100:
        fail("未识别有效 rule-providers URL，或超过 100 项；请粘贴带名称和 HTTPS url 的规则提供者片段")
    items=[]; skipped=[]
    for name,url,content in out:
        key=name.lower().replace("-","_")
        if any(x in key for x in ("fakeip","fake_ip","fakeipfilter","private_domain")) or key in ("private","check","private_ip") or "/geo/geoip/" in url or re.search(r"\bbehavior:\s*ipcidr\b|<<:\s*\*ip\b",content,re.I):
            skipped.append({"name":name,"reason":"仅 Nikki / 局域网 / 检测或 IP 规则，不导入 DNS"})
            continue
        if key=="game_guoneixiazai":
            skipped.append({"name":name,"reason":"个人游戏列表包含 GeoSite 引用而非域名；请使用内置中国区游戏下载 CDN"})
            continue
        if "ads" in key or key in ("banad","banprogramad"):
            kind="ads"
        elif key in ("cn_domain","china","zhilian","direct","steam_cn","geolocation_cn","apple","apple_cn","game_download_cn") or key.endswith("_cn") and not key.endswith("!cn"):
            kind="domestic"
        else:
            kind=default_kind
        ident=re.sub(r"[^a-z0-9_-]","-",name.lower()).strip("-_")[:48]
        if not ident:
            ident="source-"+hashlib.sha256(url.encode()).hexdigest()[:10]
        items.append({"id":ident,"name":name[:100],"url":url,"kind":kind,
                      "format":"mrs" if url.lower().endswith(".mrs") else "auto"})
    return items,skipped



def validate_features(data):
    if not isinstance(data,dict):
        fail("Invalid feature settings")
    if set(data)-set(FEATURE_DEFAULTS):
        fail("Unknown feature setting")
    f={**FEATURE_DEFAULTS,**data}
    if not isinstance(f["routing_enabled"],bool) or not isinstance(f["ads_enabled"],bool):
        fail("Expected boolean feature switches")
    if isinstance(f["exempt"],str):
        parts=[x.strip() for x in f["exempt"].splitlines() if x.strip()]
    elif isinstance(f["exempt"],list):
        parts=f["exempt"]
    else:
        fail("Expected device IP/CIDR list")
    if len(parts)>128:
        fail("At most 128 device IP/CIDR entries")
    nets=[]
    for part in parts:
        if not isinstance(part,str) or len(part)>64 or "%" in part:
            fail("Invalid device IP/CIDR")
        try:
            n=ipaddress.ip_network(part,strict=True)
        except ValueError:
            fail("Invalid device IP/CIDR (use a host IP or aligned network): "+part[:64])
        if (not n.prefixlen or n.overlaps(ipaddress.ip_network("127.0.0.0/8" if n.version==4 else "::1/128"))
            or n.network_address.is_multicast or n.network_address.is_unspecified
            or (n.version==6 and n.overlaps(ipaddress.ip_network("::ffff:0:0/96")))):
            fail("Device exemption must not include loopback, multicast or unspecified addresses")
        nets.append(n)
    return {"routing_enabled":f["routing_enabled"],"ads_enabled":f["ads_enabled"],
            "exempt":sorted({str(n) for n in nets})}


def device_candidates():
    # One user-initiated read, not periodic polling. Neighbor entries are
    # observations, not stable identity; DHCP reservations remain recommended.
    devices={}
    try:
        for row in Path("/tmp/dhcp.leases").read_text().splitlines():
            fields=row.split()
            if len(fields)<4:
                continue
            _,mac,addr,name=fields[:4]
            if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}",mac):
                continue
            try:
                ipaddress.IPv4Address(addr)
            except ValueError:
                continue
            devices[mac.lower()]={"mac":mac.lower(),"name":name if name!="*" else "", "addresses":[addr]}
    except OSError:
        pass
    try:
        lan=json.loads(subprocess.run(["ubus","call","network.interface.lan","status"],
            capture_output=True,text=True,timeout=3,check=True).stdout).get("l3_device","")
        if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,32}",lan):
            return list(devices.values())[:256]
        for family in ("-4","-6"):
            out=subprocess.run(["ip",family,"neigh","show","dev",lan],capture_output=True,text=True,timeout=3,check=True).stdout
            for line in out.splitlines():
                cols=line.split()
                if "lladdr" not in cols or not cols or cols[-1] in ("FAILED","INCOMPLETE"):
                    continue
                try:
                    mac=cols[cols.index("lladdr")+1].lower()
                    ip=ipaddress.ip_address(cols[0])
                except (ValueError,IndexError):
                    continue
                if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",mac) or ip.is_link_local or ip.is_multicast:
                    continue
                d=devices.setdefault(mac,{"mac":mac,"name":"","addresses":[]})
                if str(ip) not in d["addresses"]:
                    d["addresses"].append(str(ip))
    except (OSError,ValueError,subprocess.SubprocessError):
        pass
    return list(devices.values())[:256]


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


def listener_addresses(conf, transport):
    """Derive local probe targets from the actual configured listener.
    A wildcard IPv6 socket may also accept IPv4; test both, never another DNS.
    """
    targets=[]
    for p in conf.get("plugins",[]):
        if p.get("type")!=transport+"_server":
            continue
        host,sep,_=p.get("args",{}).get("listen","").rpartition(":")
        if not sep:
            fail("Invalid DNS listener")
        host=host.strip("[]")
        if host in ("", "::"):
            targets.extend(("::1","127.0.0.1"))
        elif host=="0.0.0.0":
            # Go's IPv4 wildcard can be backed by a dual-stack IPv6 socket.
            targets.extend(("127.0.0.1","::1"))
        else:
            try:
                targets.append(str(ipaddress.ip_address(host)))
            except ValueError:
                fail("Non-numeric DNS listener; use a local numeric address")
    if not targets:
        fail("Missing "+transport+" DNS listener")
    return list(dict.fromkeys(targets))


HEALTH_PROBE_IP="192.0.2.53"  # RFC 5737 TEST-NET; never a public endpoint.


def profile_probe_name(conf):
    main=next((p for p in conf.get("plugins",[]) if p.get("tag")=="main_sequence"),{})
    for r in main.get("args",[]):
        if r.get("exec")!="black_hole "+HEALTH_PROBE_IP:
            continue
        matches=r.get("matches",[])
        if not isinstance(matches,list) or "client_ip 127.0.0.0/8 ::1/128" not in matches:
            continue
        for match in matches:
            if isinstance(match,str) and re.fullmatch(r"qname full:tgeek-health-[0-9a-f]{24}\.invalid",match):
                return match.split(":",1)[1]
    return ""


def add_profile_probe(profile):
    """Only routing-only profiles get a loopback-only identity challenge.
    Hash the entire unmodified candidate (including immutable rule paths).
    Requests for this unique reserved name cannot validate a different profile.
    """
    main=next(p for p in profile["plugins"] if p["tag"]=="main_sequence")
    token=hashlib.sha256(json.dumps(profile,sort_keys=True,separators=(",",":")).encode()).hexdigest()[:24]
    matches=["client_ip 127.0.0.0/8 ::1/128","qtype 1","qname full:tgeek-health-"+token+".invalid"]
    main["args"][1:1]=[{"matches":matches,"exec":"black_hole "+HEALTH_PROBE_IP},
                        {"matches":matches,"exec":"accept"}]


def check_profile_probe(conf,port,server="127.0.0.1",tcp=False):
    name=profile_probe_name(conf)
    return bool(name and ipaddress.ip_address(server).is_loopback and
                dns_sample(port,name,real=False,tcp=tcp,server=server)==[HEALTH_PROBE_IP])


def dns_sample(port,name,real=True,tcp=False,server="127.0.0.1"):
    # -r must be first: ignore ~/.digrc. +notcp avoids a locally configured
    # TCP default, and +ignore prevents a truncated UDP answer falling back.
    cmd=["dig","-r","@"+server,"-p",str(port),name,"A","+short","+time=2","+tries=1",
         "+tcp" if tcp else "+notcp"]
    if not tcp:
        cmd.append("+ignore")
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


def read_metrics(conf):
    """Read only the configured loopback MosDNS metrics endpoint, never a proxy."""
    endpoint=conf.get("api",{}).get("http","")
    host,sep,port=endpoint.rpartition(":")
    if not sep or host not in ("127.0.0.1","[::1]") or not port.isdigit() or not 1<=int(port)<=65535:
        fail("MosDNS API is not configured on loopback")
    conn=http.client.HTTPConnection(host.strip("[]"),int(port),timeout=2)
    try:
        conn.request("GET","/metrics")
        response=conn.getresponse()
        if response.status!=200:
            fail("MosDNS metrics HTTP "+str(response.status))
        raw=response.read(2*1024*1024+1)
        if len(raw)>2*1024*1024:
            fail("MosDNS metrics exceed limit")
    finally:
        conn.close()
    return parse_metrics(raw.decode("utf-8"))


def parse_metrics(raw):
    counters={}
    for line in raw.splitlines():
        m=re.fullmatch(r'mosdns_metrics_collector_query_total\{name="(tgeek_[a-z]+)"\}\s+([0-9.eE+]+)(?:\s+\d+)?',line)
        if m and m[1] in METRIC_NAMES:
            value=float(m[2])
            if not value.is_integer() or not 0<=value<=2**53:
                fail("Invalid MosDNS counter")
            counters[m[1][6:]]=int(value)
    if set(counters)!={n[6:] for n in METRIC_NAMES}:
        fail("TGEEK counters are missing from the running MosDNS API")
    if counters["ads"]>counters["total"]:
        fail("Inconsistent MosDNS counters; refresh again")
    return counters


def native_stats():
    """Optional read from the stock LuCI MosDNS stats RPC; no query logs copied."""
    try:
        p=subprocess.run(["ubus","call","luci.mosdns","get_stats","{}"],
                         capture_output=True,text=True,timeout=3,check=True)
        d=json.loads(p.stdout)
        result={}
        for k in ("total_queries","blocked_queries","blocked_percentage"):
            v=d.get(k)
            if isinstance(v,(int,float)) and not isinstance(v,bool) and 0<=v<2**53:
                result[k]=v
        if "total_queries" in result and "blocked_queries" in result:
            return {"available":True,**result}
    except (OSError,ValueError,subprocess.SubprocessError):
        pass
    return {"available":False}



def ad_candidates(conf):
    tag=next((p for p in conf["plugins"] if p.get("tag")=="tgeek_rules_ads"),{})
    for f in tag.get("args",{}).get("files",[]):
        for line in Path(f).read_text().splitlines():
            if line.startswith(("domain:","full:")):
                name=normalize_domain(line.split(":",1)[1])
                if name:
                    yield name


def sample_ad_names(conf, limit=12):
    """Try distinct samples distributed across the actual loaded rule file."""
    names=list(dict.fromkeys(ad_candidates(conf)))
    if len(names)<=limit:
        return names
    return [names[i*(len(names)-1)//(limit-1)] for i in range(limit)]


def metric_delta(before, after):
    delta={k:after[k]-before[k] for k in before}
    if any(v<0 for v in delta.values()):
        fail("MosDNS counters reset during verification; retry")
    return delta


def await_metric_delta(conf, before, total=1, ads=0, delays=(0.1,0.25,0.5)):
    # Some packaged cores publish counters asynchronously. Do not simulate hits.
    after=read_metrics(conf)
    for delay in delays:
        delta=metric_delta(before,after)
        if delta["total"]>=total and delta["ads"]>=ads:
            break
        time.sleep(delay)
        after=read_metrics(conf)
    return after,metric_delta(before,after)


def probe_ad_samples(conf, port, names, server="127.0.0.1"):
    """Prove DNS blackhole separately from attribution to TGEEK's branch.

    Hosts, native rules or exclusion lists may answer first. A blocked answer
    alone must never be labeled a TGEEK hit. Verify against per-query deltas.
    """
    first_blocked=None
    attempts=0
    for name in names:
        before=read_metrics(conf)
        answer=dns_sample(port,name,real=False,**({"server":server} if server!="127.0.0.1" else {}))
        attempts+=1
        blocked="0.0.0.0" in answer
        counters,delta=await_metric_delta(conf,before,total=1,ads=int(blocked))
        if not blocked or delta["total"]<1:
            continue
        result={"ads_sample":name,"ad_attribution":"counter_observed" if delta["ads"]>=1 else "unconfirmed",
                "ad_sample_delta":delta,"ad_probe_attempts":attempts,"counters":counters}
        if delta["ads"]>=1:
            return result
        if first_blocked is None:
            first_blocked=result
    if first_blocked is not None:
        first_blocked.update({"ad_probe_attempts":attempts,"counters":read_metrics(conf),
            "ad_warning":"DNS blackhole verified, but TGEEK ad counter did not increase; native/hosts/other rule may have answered first."})
        return first_blocked
    fail("Ad sample DNS blackhole or total-counter verification failed ("+str(attempts)+" samples)")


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
        known={item["id"] for item in self.sources}
        if self.cfg.exists():
            self.sources.extend({**x,"enabled":False} for ident,x in self.defaults.items() if ident not in known)

    def save(self):
        writejson(self.cfg, self.sources)
        writejson(self.statepath, self.state)

    def get(self, ident):
        validate_id(ident)
        return next((s for s in self.sources if s["id"]==ident), None) or fail("Unknown source")

    def file(self, ident):
        return self.root/"subscriptions"/(validate_id(ident)+".txt")

    def download_options(self):
        d=readjson(self.root/"download.json",{})
        return validate_download_options(*(d.get(k,v) for k,v in DOWNLOAD_DEFAULTS.items()))

    def set_download(self, mode, proxy, mirror):
        d=validate_download_options(mode,proxy,mirror)
        writejson(self.root/"download.json",d)
        return self.download_status()

    def credentials(self):
        path=self.root/"download-credentials.json"
        try:
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        except FileNotFoundError:
            return {}
        with os.fdopen(fd,"r") as f:
            st=os.fstat(f.fileno())
            if st.st_uid!=os.geteuid() or st.st_mode & 0o077 or not stat.S_ISREG(st.st_mode) or st.st_size>65536:
                fail("认证文件权限错误，要求当前管理员所有、0600 普通文件")
            return json.load(f)

    def set_github_token(self, repo, token):
        if not isinstance(repo,str) or not REPO_RE.fullmatch(repo) or repo.split("/")[1] in (".",".."):
            fail("仓库格式 owner/repository")
        if token and not re.fullmatch(r"[A-Za-z0-9_]{20,300}",token):
            fail("GitHub Token 格式无效")
        d=self.credentials()
        tokens=d.setdefault("github",{})
        if token:
            tokens[repo.lower()]=token
        else:
            tokens.pop(repo.lower(),None)
        writejson(self.root/"download-credentials.json",d)
        return {"repository":repo,"configured":bool(token)}

    def set_proxy_auth(self, username, password):
        if len(username)>256 or len(password)>1024 or ":" in username or any(ord(c)<32 or ord(c)==127 for c in username+password):
            fail("代理账号或密码无效")
        if bool(username)!=bool(password):
            fail("请输入完整账号和密码，清除时两项均为空")
        d=self.credentials()
        if username:
            # Bind credentials to the selected endpoint; changing it never leaks old credentials.
            d["proxy"]={"endpoint":self.download_options()["proxy"],"username":username,"password":password}
        else:
            d.pop("proxy",None)
        writejson(self.root/"download-credentials.json",d)
        return {"configured":bool(username)}

    def download_status(self):
        d=self.download_options()
        try:
            creds=self.credentials()
            d["github_repositories"]=sorted(creds.get("github",{}))
            d["proxy_authenticated"]=creds.get("proxy",{}).get("endpoint")==d["proxy"]
        except (OSError,ValueError):
            d.update({"github_repositories":[],"proxy_authenticated":False,"credential_error":"认证文件无效或权限错误"})
        return d

    def download_file(self, dest, url, item):
        prefs=self.download_options()
        creds=self.credentials()
        inner=unwrap_github(url,prefs["mirror"])
        parts=github_raw_parts(inner)
        token=creds.get("github",{}).get(parts[0].lower()) if parts else None
        mode=prefs["mode"]
        route=mode
        headers=""
        target=inner if parts else url
        if token:
            repo,ref,path=parts
            quoted_path="/".join(urllib.parse.quote(x,safe="") for x in path.split("/"))
            target="https://api.github.com/repos/"+repo+"/contents/"+quoted_path+"?"+urllib.parse.urlencode({"ref":ref})
            headers=config_line("header","Authorization: Bearer "+token)+config_line("header","Accept: application/vnd.github.raw+json")
            route="github-api-proxy" if mode=="proxy" else "github-api-direct"
        elif mode=="mirror":
            if parts:
                target=prefs["mirror"]+inner
            else:
                # Never proxy arbitrary subscription URLs/queries through a GitHub mirror.
                route="direct"
        env={k:v for k,v in os.environ.items() if not k.lower().endswith("_proxy")}
        args=["curl","-q","-fsS","--proto","=https","--proto-redir","=https",
              "--connect-timeout","10","--max-time","70","--retry","1","--max-filesize",str(MAX_DOWNLOAD),
              "--write-out","%{http_code} %{http_connect}","-o",str(dest)]
        if not token:
            args.append("--location")
        if mode=="proxy":
            args += ["--proxy",prefs["proxy"],"--noproxy",""]
            auth=creds.get("proxy",{})
            if auth.get("endpoint")==prefs["proxy"]:
                headers+=config_line("proxy-user",auth["username"]+":"+auth["password"])
        else:
            args += ["--noproxy","*"]
        if headers:
            args += ["--config","-"]
        args += ["--",target]
        item["download"]={"route":route}
        try:
            proc=subprocess.run(args,input=headers,text=True,check=False,timeout=160,
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,preexec_fn=limit_converter_output)
        except subprocess.TimeoutExpired:
            item["download"]["curl_exit"]=28
            raise DownloadFailure("curl 28：订阅下载超时") from None
        except OSError:
            raise DownloadFailure("无法启动 curl 或创建下载文件") from None
        diag,message=curl_diagnostic(proc,route)
        item["download"]=diag
        if message:
            # Do not expose stderr/server body/URLs: redirects and URLs can contain credentials.
            # Include TLS implementation error code, if present, without arbitrary untrusted text.
            if proc.returncode in (35,51,58,60,77,80,90):
                detail=re.search(r"(?i)(?:0x[0-9a-f]{4,16}|-0x[0-9a-f]{4,16}|\(-[0-9]{3,8}\))",proc.stderr or "")
                if detail:
                    message+=" ("+detail.group(0)+")"
            raise DownloadFailure(message)
        if not dest.is_file() or dest.stat().st_size>MAX_DOWNLOAD:
            fail("下载文件不存在或超过 16 MiB")
        return diag

    def probe_download(self, ident="china-list"):
        s=self.get(ident)
        record={"source":ident,"time":stamp(),"ok":False}
        try:
            if "seed" in s:
                fail("本地内置规则不需要下载，请选择网络订阅")
            url=check_url(s["url"])
            actual=text_equivalent(url) or url
            with tempfile.TemporaryDirectory(dir=self.root) as work:
                dest=Path(work)/"probe"
                self.download_file(dest,actual,record)
                raw,fmt=decode_subscription(dest,actual,"clash" if actual!=url else s["format"])
                rows,_=parse(raw,fmt,s["kind"],s.get("protect",True))
                if len(rows)<s.get("min_rules",1):
                    fail("连接成功，但规则格式或数量不符合要求")
                record.update({"ok":True,"count":len(rows)})
        except Exception as exc:
            record["error"]=str(exc)[:240]
        writejson(self.root/"download-test.json",record)
        return record


    def update_one(self, s):
        ident=s["id"]
        path=self.file(ident)
        item=self.state.setdefault(ident,{})
        item.pop("download",None)
        try:
            if "seed" in s:
                raw="\n".join(s["seed"])
                effective=s["format"]
                actual_url=""
            else:
                url=check_url(s["url"])
                actual_url=text_equivalent(url) or url
                with tempfile.TemporaryDirectory(dir=self.root) as work:
                    dest=Path(work)/"download"
                    self.download_file(dest,actual_url,item)
                    raw,effective=decode_subscription(dest,actual_url,"clash" if actual_url!=url else s["format"])
            if raw.lstrip().lower().startswith(("<html","<!doctype")):
                fail("HTML is not a rule list")
            rows, metrics=parse(raw,effective,s["kind"],s.get("protect",True))
            old_count=len(path.read_text().splitlines()) if path.exists() else 0
            if s.get("kind")=="ads" and s.get("protect",True) and s.get("protection_changed") and path.exists():
                old_count=len(parse(path.read_text(),"auto","ads",True)[0])
            if len(rows)<s.get("min_rules",1) or (old_count>=20 and len(rows)<old_count*0.5):
                fail("Rule count too small or unexpected decrease; old rules retained")
            data="\n".join(rows)+"\n"
            changed=not path.exists() or path.read_text()!=data
            if changed:
                if path.exists():
                    atomic(path.with_suffix(".previous"),path.read_bytes())
                atomic(path,data)
            s.pop("protection_changed",None)
            item.update({"count":len(rows),"last_success":stamp(),"last_attempt":stamp(),
                         "status":"ok","changed":changed,"sha256":hashlib.sha256(data.encode()).hexdigest(),
                         "effective_url":actual_url,"effective_format":effective,
                         **metrics})
        except Exception as exc:
            item.update({"status":"error","last_attempt":stamp(),
                         "error":("规则转换程序失败；检查格式或可选转换依赖" if isinstance(exc,subprocess.CalledProcessError) else str(exc)[:240]),"count":len(path.read_text().splitlines()) if path.exists() else 0})
            self.save()
            return False
        item.pop("error",None)
        self.save()
        return True

    def update(self, ident="all"):
        f=self.features()
        selected=[s for s in self.sources if s.get("enabled") and
                  f["ads_enabled" if s["kind"]=="ads" else "routing_enabled"]] if ident=="all" else [self.get(ident)]
        results={}
        for s in selected:
            results[s["id"]]=self.update_one(s)
        result=self.generate()
        success=sum(results.values())
        failed=len(results)-success
        output={"results":results,"generation":result,
                "download_status":"partial" if failed and success else "failed" if failed else "success" if success else "empty",
                "success_count":success,"failed_count":failed}
        state=readjson(self.root/"integration.json",{})
        prefs=readjson(self.root/"preferences.json",{})
        # Only a complete set of valid enabled files can modify live configuration.
        # Failed sources with a valid previous file remain included.
        if result["missing_enabled"]:
            application={"state":"blocked","reason":"启用的订阅缺少有效规则："+", ".join(result["missing_enabled"])}
        elif not prefs.get("auto_apply"):
            application={"state":"disabled","reason":"自动应用关闭；已下载规则等待手工应用"}
        elif state.get("phase")!="active":
            application={"state":"native","reason":"尚未接管 MosDNS；自动应用不接管原生模式"}
        elif not success:
            application={"state":"blocked","reason":"本轮无成功下载；保留现有运行规则"}
        else:
            try:
                if self.current_config()!=state.get("active_path") or not self.running_config(state["active_path"]):
                    application={"state":"blocked","reason":"当前运行配置与已接管配置不一致；保留现有服务"}
                elif state.get("generation")==result["id"]:
                    verified=self.integration_status()
                    if verified.get("config_verified") and verified.get("native_snapshot_ok"):
                        application={"state":"unchanged","reason":"生效规则内容未变化，无需重启 MosDNS"}
                    else:
                        application={"state":"blocked","reason":"运行配置完整性未确认，请手工验证"}
                else:
                    output["auto_apply"]=self.apply(state["policy"],state["upstream"],follow_update=True)
                    application={"state":"applied","reason":"验证并应用成功"}
            except Exception as exc:
                output["auto_apply_error"]=str(exc)[:500]
                writejson(self.root/"auto-apply-error.json",{"error":output["auto_apply_error"],"time":stamp()})
                application={"state":"error","reason":output["auto_apply_error"]}
        output["application"]=application
        if application["state"]!="error":
            (self.root/"auto-apply-error.json").unlink(missing_ok=True)
        writejson(self.root/"last-update.json",{"time":stamp(),"source":ident,
                  "download_status":output["download_status"],"success_count":success,
                  "failed_count":failed,"application":application,"results":results})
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

    def set_protection(self, ident, enabled):
        s=self.get(ident)
        if s["kind"]!="ads" or not isinstance(enabled,bool):
            fail("Expected advertising subscription and boolean protection")
        if s.get("protect",True)!=enabled:
            s["protect"]=enabled
            s["protection_changed"]=True
            self.save()
        return self.status()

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

    def import_sources(self, data, default_kind="foreign_auto"):
        items, skipped=parse_providers(data,default_kind)
        known={s["id"] for s in self.sources}
        urls={canonical_source_url(s["url"]) for s in self.sources if s.get("url")}
        added=[]
        for item in items:
            url=canonical_source_url(item["url"])
            if url in urls:
                skipped.append({"name":item["name"],"reason":"已有相同订阅（内置或个人），保留原设置"})
                continue
            ident=item["id"]
            if ident in known:
                ident="import-"+hashlib.sha256(item["url"].encode()).hexdigest()[:12]
            if ident in known:
                skipped.append({"name":item["name"],"reason":"ID 冲突，保留原订阅"})
                continue
            known.add(ident); urls.add(url)
            self.sources.append({**item,"id":ident,"enabled":False,"min_rules":1,"category":"导入订阅"})
            added.append(ident)
        self.save()
        return {"added":added,"skipped":skipped}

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
        if kind not in MANUAL_KINDS or not isinstance(data,str) or len(data)>1024*1024:
            fail("Invalid manual list")
        rows, stats=parse(data,"auto",kind)
        if stats["unsupported"]:
            fail("Manual list contains unsupported syntax")
        atomic(self.root/("manual-"+kind+".txt"),"\n".join(rows)+("\n" if rows else ""))
        return self.generate()

    def features(self):
        return validate_features(readjson(self.root/"features.json",{}))

    def persist_features(self, data):
        if not isinstance(data,dict) or set(data)!=set(FEATURE_DEFAULTS):
            fail("Provide all three feature settings")
        settings=validate_features(data)
        writejson(self.root/"features.json",settings)
        # Acknowledgement is deliberately read from disk, including literal
        # false, not inferred from defaults or the HTTP/RPC return status.
        if self.features()!=settings or readjson(self.root/"features.json")!=settings:
            fail("Feature settings write/read-back mismatch")
        return settings

    def set_features(self, data):
        self.ensure_job_idle()
        self.persist_features(data)
        return self.generate()

    def feature_action(self, payload):
        """A single JSON-string RPC argument preserves false across ubus
        versions. Validate every field before writing or launching a job.
        """
        if not isinstance(payload,str) or len(payload)>16384:
            fail("Invalid feature request")
        try:
            request=json.loads(payload)
        except (TypeError,ValueError):
            fail("Invalid feature request JSON")
        if not isinstance(request,dict) or set(request)!={"action","settings","policy","upstream"}:
            fail("Incomplete feature request")
        action=request["action"]
        if action not in ("save","apply","preview"):
            fail("Invalid feature action")
        if request["policy"] not in ("native-fallback","domestic-default") or request["upstream"] not in ("native",*UPSTREAMS):
            fail("Invalid policy/upstream")
        settings=request["settings"]
        if not isinstance(settings,dict) or set(settings)!=set(FEATURE_DEFAULTS):
            fail("Provide all three feature settings")
        settings=validate_features(settings)
        self.ensure_job_idle()
        if action=="apply":
            job=self.queue_job("apply",request["policy"],request["upstream"],settings)
            return {"action":action,"saved_features":self.features(),"job":job}
        # Plain save is independent of generation, network and service health.
        saved=self.persist_features(settings)
        if action=="preview":
            preview=self.preview(request["policy"],request["upstream"])
            return {"action":action,"saved_features":saved,"preview":preview}
        return {"action":action,"saved_features":saved}

    def generate(self):
        features=self.features()
        buckets={k:set() for k in ROUTE_KINDS}
        missing=[]
        suppressed=[]
        source_manifest={}
        source_rows={}
        occurrences={k:Counter() for k in KINDS}
        for s in self.sources:
            if not s.get("enabled"):
                continue
            if not features["ads_enabled" if s["kind"]=="ads" else "routing_enabled"]:
                suppressed.append(s["id"])
                continue
            path=self.file(s["id"])
            if path.exists():
                rows=path.read_text().splitlines()
            elif "seed" in s:
                rows,_=parse("\n".join(s["seed"]),s["format"],s["kind"],s.get("protect",True))
            else:
                missing.append(s["id"])
                continue
            rows=set(rows)
            if len(rows)<s.get("min_rules",1):
                missing.append(s["id"])
                continue
            buckets[s["kind"]].update(rows)
            occurrences[s["kind"]].update(rows)
            source_rows[s["id"]]=rows
            source_manifest[s["id"]]={"kind":s["kind"],"count":len(rows),
                "sha256":hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()}
        for k in MANUAL_KINDS:
            if not features["ads_enabled" if k=="ads" else "routing_enabled"]:
                continue
            manual=self.root/("manual-"+k+".txt")
            if manual.exists():
                rows=set(manual.read_text().splitlines())
                buckets[k].update(rows)
                occurrences[k].update(rows)
                if k=="domestic":
                    buckets["domestic_manual"].update(rows)
        domestic=buckets["domestic"]
        priority=overlap_index(domestic|buckets["foreign"])
        for ident,manifest in source_manifest.items():
            rows=source_rows[ident]; k=manifest["kind"]
            manifest["duplicates"]=sum(occurrences[k][row]>1 for row in rows)
            manifest["conflicts"]=rule_overlap_count(rows,priority) if k=="foreign_auto" else 0
        files={k:"\n".join(sorted(buckets[k]))+("\n" if buckets[k] else "") for k in ROUTE_KINDS}
        digest=hashlib.sha256(json.dumps({"files":files,"features":features},sort_keys=True).encode()).hexdigest()[:20]
        out=self.root/"generated"/digest
        for k,data in files.items():
            atomic(out/(k+".txt"),data)
        result={"id":digest,"paths":{k:str(out/(k+".txt")) for k in ROUTE_KINDS},
                "counts":{k:len(buckets[k]) for k in KINDS},"sources":source_manifest,"missing_enabled":missing,"suppressed_enabled":suppressed,
                 "features":features,"created":stamp(),
                "duplicates":{k:sum(v-1 for v in occurrences[k].values()) for k in KINDS},
                "auto_foreign_conflicts":rule_overlap_count(buckets["foreign_auto"],priority)}
        if not missing:
            for k in KINDS:
                # Preserve existing exports and subscription files while a module is
                # paused; an external consumer/native restore may still use them.
                if features["ads_enabled" if k=="ads" else "routing_enabled"]:
                    atomic(self.root/"export"/(k+".txt"),files[k])
        result["export_updated"]=not missing
        result["native_ads_url"]="file://"+str(self.root/"export"/"ads.txt")
        writejson(self.root/"generation.json",result)
        return result

    def domain_coverage(self, text):
        if not isinstance(text,str) or len(text)>8192:
            fail("Invalid domain query")
        names=list(dict.fromkeys(x.strip().lower().rstrip(".") for x in text.splitlines() if x.strip()))
        if not names or len(names)>40 or any(normalize_domain(x)!=x for x in names):
            fail("Enter 1–40 valid domain names, one per line")
        def matches(path):
            if not path.is_file():
                return None
            # Normalized TGEEK files contain only domain: or full: rows.
            # Check each suffix once, not every rule against every domain.
            candidates={}
            for name in names:
                labels=name.split(".")
                candidates[name]={"full:"+name}|{"domain:"+".".join(labels[i:]) for i in range(len(labels))}
            wanted=set().union(*candidates.values())
            hits=set()
            with path.open() as inp:
                for row in inp:
                    row=row.strip()
                    if row in wanted:
                        hits.add(row)
            return {name:sorted(candidates[name]&hits) for name in names}
        integration=self.integration_status()
        active=all(integration.get(k) for k in ("active","config_verified","native_snapshot_ok","runtime_verified"))
        gen=integration.get("generation","")
        if not isinstance(gen,str) or not re.fullmatch(r"[0-9a-f]{20}",gen):
            active=False
        active_ads=active and integration.get("features",FEATURE_DEFAULTS).get("ads_enabled",True)
        loaded=matches(self.root/"generated"/gen/"ads.txt") if active_ads else ({} if active else None)
        generated=matches(self.root/"export"/"ads.txt")
        rows={name:{"domain":name,"active":(bool(loaded.get(name)) if loaded is not None else None),
                   "active_matches":loaded.get(name,[]) if loaded is not None else [],
                   "export_matches":generated.get(name,[]) if generated is not None else [],
                   "sources":[]} for name in names}
        for source in self.sources:
            if source.get("kind")!="ads":
                continue
            found=matches(self.file(source["id"]))
            if found:
                for name in names:
                    if found[name]:
                        rows[name]["sources"].append({"id":source["id"],"enabled":bool(source.get("enabled")),
                                                       "protect":source.get("protect",True),"matches":found[name]})
        return {"domains":list(rows.values()),"active_verified":bool(active),
                "notice":"TGEEK domain-set coverage only; client exemptions, native rules and actual DNS answers are separate."}

    def status(self):
        entries=[]
        for s in self.sources:
            e={k:v for k,v in s.items() if k!="seed"}
            e["builtin"]=s["id"] in self.defaults
            e["legacy"]=s["id"] in LEGACY_SOURCE_IDS and not e["builtin"]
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
        integration=self.integration_status()
        features=self.features()
        intent=readjson(self.root/"follow.json",{})
        follow_status=readjson(self.root/"follow-status.json",{})
        if follow_status.get("state")=="syncing":
            # A crashed/rebooted watcher cannot leave a perpetual in-progress UI.
            pid=follow_status.get("pid")
            try:
                if not isinstance(pid,int) or b"rules.py" not in (Path("/proc")/str(pid)/"cmdline").read_bytes():
                    follow_status={**follow_status,"state":"interrupted","error":"Configuration follow was interrupted; verify or apply manually."}
            except OSError:
                follow_status={**follow_status,"state":"interrupted","error":"Configuration follow was interrupted; verify or apply manually."}
        generation=readjson(self.root/"generation.json",{})
        verified_live=bool(integration.get("active") and integration.get("config_verified") and integration.get("native_snapshot_ok"))
        live_sources=integration.get("sources",{}) if verified_live else {}
        identical=bool(verified_live and generation.get("id") and generation["id"]==integration.get("generation"))
        for entry in entries:
            ident=entry["id"]
            live=live_sources.get(ident)
            generated=generation.get("sources",{}).get(ident)
            entry["generated"]=generated or {}
            entry["loaded_count"]=live.get("count") if live else None
            if identical and entry.get("enabled") and not features["ads_enabled" if entry["kind"]=="ads" else "routing_enabled"]:
                entry["live_state"]="suppressed"
                entry["loaded_count"]=None
            elif identical and generated and entry.get("enabled"):
                entry["live_state"]="loaded"
                entry["loaded_count"]=generated["count"]
            elif identical and not entry.get("enabled"):
                entry["live_state"]="disabled"
                entry["loaded_count"]=None
            elif integration.get("active") and (not verified_live or "sources" not in integration):
                entry["live_state"]="unknown"
            else:
                entry["live_state"]=("loaded" if live and generated and all(live.get(k)==generated.get(k) for k in ("kind","count","sha256")) and entry.get("enabled")
                    else "previous" if live else "pending" if entry.get("enabled") else "disabled")
        watch_running=False
        for proc in Path("/proc").glob("[0-9]*"):
            try:
                args=(proc/"cmdline").read_bytes().split(b"\0")
                if len(args)>=3 and args[1].endswith(b"/tgeek-mosdns-rules/rules.py") and args[2]==b"watch":
                    watch_running=True
                    break
            except OSError:
                pass
        verification=readjson(self.root/"verification.json",{})
        verification["current"]=bool(verification.get("path")==integration.get("configured_path")
            and verification.get("pids")==integration.get("running_pids") and integration.get("active"))
        return {"version":VERSION,"package_version":PACKAGE_VERSION,"mode":"managed-capable","scheduled":scheduled,"sources":entries,
                "integration":integration,"features":features,"follow":intent,"watch_running":watch_running,"verification":verification,
                "follow_status":follow_status,
                "native_ui":native_ui_status(),
                "application_progress":self.application_progress(),
                "activation_diagnostic":readjson(self.root/"last-activation-diagnostic.json",{}),
                "statistics":self.live_statistics(integration),
                "auto_apply":bool(readjson(self.root/"preferences.json",{}).get("auto_apply")),
                "auto_apply_error":readjson(self.root/"auto-apply-error.json",{}),
                "download":self.download_status(),"download_test":readjson(self.root/"download-test.json",{}),
                "last_update":readjson(self.root/"last-update.json",{}),
                "job":job,
                "generation":readjson(self.root/"generation.json",{}),
                "profile":readjson(self.root/"preview.json",{}),
                "test":readjson(self.root/"test-result.json",{}),
                "manual":{k:(self.root/("manual-"+k+".txt")).read_text()
                          if (self.root/("manual-"+k+".txt")).exists() else "" for k in MANUAL_KINDS}}

    def live_statistics(self, integration):
        result={"available":False,"scope":"current MosDNS process",
                "native":native_stats()}
        try:
            result["native_adblock_enabled"]=subprocess.run(["uci","-q","get","mosdns.config.adblock"],
                capture_output=True,text=True,timeout=3).stdout.strip()=="1"
        except (OSError,subprocess.SubprocessError):
            pass
        if not integration.get("active") or not integration.get("config_verified"):
            result["error"]="TGEEK profile is not verified active"
            return result
        try:
            counters=read_metrics(readjson(Path(integration["configured_path"])))
            if self.running_config(integration["configured_path"])!=integration["running_pids"]:
                fail("MosDNS restarted while reading statistics")
            result.update({"available":True,"counters":counters,"sampled":stamp(),
                           "blocked_percentage":round(counters["ads"]*100/counters["total"],2) if counters["total"] else 0})
        except Exception as exc:
            result["error"]=str(exc)[:200]
        return result

    def native_input_signature(self, manifest=()):
        # Metadata-only monitoring; full SHA256 verification occurs at snapshot time.
        # Temporary /var rules are regenerated by stock MosDNS. Never watch TGEEK
        # export files, otherwise subscription updates would bypass auto_apply.
        files=set(Path("/etc/mosdns/rule").glob("*.txt"))
        files.update(Path("/etc/mosdns/rule/adlist").glob("*"))
        files.update(Path("/usr/share/v2ray")/name for name in ("geoip.dat","geosite.dat"))
        for row in manifest or []:
            src=Path(row["source"])
            if not str(src).startswith(("/var/","/tmp/",str(self.root)+"/")):
                files.add(src)
        result=[]
        for path in sorted(files):
            try:
                if path.is_file():
                    st=path.stat()
                    result.append((str(path),st.st_size,st.st_mtime_ns,st.st_ino))
            except OSError:
                pass
        return hashlib.sha256(json.dumps(result).encode()).hexdigest()

    def enabled(self):
        return subprocess.run(["uci","-q","get","mosdns.config.enabled"],
            capture_output=True,text=True,timeout=5).stdout.strip()=="1"

    def set_follow(self, enabled, reason='manual'):
        if not isinstance(enabled,bool):
            fail("Expected boolean enabled")
        state=readjson(self.root/"integration.json",{})
        if enabled and (state.get("policy") not in ("native-fallback","domestic-default")
                        or state.get("upstream") not in ("native",*UPSTREAMS)
                        or not state.get("active_path")):
            fail("Apply TGEEK rules before enabling configuration follow")
        intent={"enabled":enabled,"policy":state.get("policy"),"upstream":state.get("upstream"),"reason":reason}
        writejson(self.root/"follow.json",intent)
        writejson(self.root/"follow-status.json",{"state":"enabled" if enabled else "disabled","time":stamp()})
        return intent

    def reconcile_candidate(self):
        intent=readjson(self.root/"follow.json",{})
        if not intent.get("enabled"):
            return None
        if not self.enabled():
            return None
        self.clean_uci()
        state=readjson(self.root/"integration.json",{})
        if state.get("phase") in ("activating","restoring","rollback_failed"):
            return None
        configured=self.current_config()
        if configured not in (str(self.native),state.get("active_path")):
            # Arbitrary custom configs are deliberate; never replace them.
            return None
        if not self.running_config(configured):
            return None
        uc=self.uci_fingerprint()
        inputs=self.native_input_signature(state.get("native_snapshot",[]))
        reasons=[]
        if configured==str(self.native):
            reasons.append("native configuration selected")
        else:
            if uc!=state.get("native_uci_sha256"):
                reasons.append("native settings changed")
            if state.get("native_inputs_signature") and inputs!=state["native_inputs_signature"]:
                reasons.append("native rule files changed")
        if not reasons:
            return None
        key=hashlib.sha256(json.dumps([configured,uc,inputs,intent]).encode()).hexdigest()
        return {"key":key,"reason":"; ".join(reasons),"configured":configured,
                "uci":uc,"inputs":inputs,"intent":intent}

    def reconcile(self, expected):
        candidate=self.reconcile_candidate()
        if not candidate or candidate["key"]!=expected["key"]:
            return False
        previous=readjson(self.root/"follow-status.json",{})
        if previous.get("state")=="error" and previous.get("key")==candidate["key"]:
            return False
        writejson(self.root/"follow-status.json",{"state":"syncing","reason":candidate["reason"],"time":stamp(),"key":candidate["key"],"pid":os.getpid()})
        try:
            if candidate["configured"]!=str(self.native):
                # Regenerate the native settings and rule files through the unmodified
                # startup script, retaining the user's just-committed UCI settings.
                self.restore_native(disarm=False)
            if not self.enabled() or self.current_config()!=str(self.native) or self.uci_fingerprint()!=candidate["uci"]:
                fail("MosDNS changed during configuration follow; no further switch")
            self.apply(candidate["intent"]["policy"],candidate["intent"]["upstream"],follow_update=True)
            writejson(self.root/"follow-status.json",{"state":"synced","reason":candidate["reason"],"time":stamp(),"key":candidate["key"]})
            return True
        except Exception as exc:
            # Stop retrying this configuration after a failure, including after
            # restart/reboot. Re-enable follow manually or explicitly apply.
            intent=readjson(self.root/"follow.json",{})
            intent["enabled"]=False
            intent["reason"]="error"
            writejson(self.root/"follow.json",intent)
            writejson(self.root/"follow-status.json",{"state":"error","reason":candidate["reason"],"time":stamp(),"key":candidate["key"],"error":str(exc)[:500]})
            return False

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

    def ensure_job_idle(self):
        job=readjson(self.root/"job.json",{})
        pid=job.get("pid")
        if isinstance(pid,int) and pid>0:
            try:
                cmdline=Path("/proc")/str(pid)/"cmdline"
                if b"rules.py" in cmdline.read_bytes() and b"worker" in cmdline.read_bytes():
                    fail("An update is already running")
            except FileNotFoundError:
                pass

    def queue_job(self, operation, ident="all", upstream="native", feature_settings=None):
        if operation not in ("update","apply","restore","verify","probe"):
            fail("Invalid background job")
        if operation=="probe" or (operation=="update" and ident!="all"):
            self.get(ident)
        if operation=="apply" and (ident not in ("native-fallback","domestic-default")
                                   or upstream not in ("native",*UPSTREAMS)):
            fail("Invalid policy/upstream")
        self.ensure_job_idle()
        if feature_settings is not None:
            if operation!="apply" or not isinstance(feature_settings,dict) or set(feature_settings)!=set(FEATURE_DEFAULTS):
                fail("Provide all three feature settings")
            settings=validate_features(feature_settings)
            # Save under the same job lock. Worker creates the generation
            # from these settings; do not generate twice or restart here.
            settings=self.persist_features(settings)
        with (self.root/"worker.log").open("ab") as log:
            proc=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),"worker",operation,ident,upstream],
                                  stdin=subprocess.DEVNULL,stdout=log,stderr=log,
                                  start_new_session=True,close_fds=True)
        job={"pid":proc.pid,"state":"running","started":stamp(),"started_epoch":time.time(),"source":ident,"operation":operation}
        if feature_settings is not None:
            job["requested_features"]=settings
        writejson(self.root/"job.json",job)
        return job

    def queued_apply(self, policy, upstream):
        job=readjson(self.root/"job.json",{})
        if job.get("pid")!=os.getpid() or job.get("operation")!="apply":
            fail("Queued application identity changed; retry")
        expected=job.get("requested_features")
        if expected is not None and self.features()!=validate_features(expected):
            fail("Saved feature settings changed after request; no configuration switched")
        return self.apply(policy,upstream)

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
                    identity=bool(profile_probe_name(conf))
                    if identity and (not check_profile_probe(conf,port) or not check_profile_probe(conf,port,tcp=True)):
                        fail("Isolated routing-only profile identity probe failed")
                    counters=None
                    stats_error=""
                    try:
                        counters,_=await_metric_delta(conf,{k:0 for k in ("total","ads","domestic","foreign")},total=2)
                        if counters["total"]<2:
                            fail("Isolated DNS total counter did not record UDP/TCP samples: "+json.dumps(counters))
                    except (OSError,ValueError,http.client.HTTPException) as exc:
                        if not identity or info.get("counts",{}).get("ads",0):
                            raise
                        stats_error=str(exc)[:200]
                    ad_proof={"ads_sample":"","ad_attribution":"not_required","counters":counters,
                              "statistics_verified":not stats_error,"profile_identity_verified":identity}
                    if stats_error:
                        ad_proof["statistics_warning"]=stats_error
                    if info.get("counts",{}).get("ads",0):
                        ad_proof.update(probe_ad_samples(conf,port,sample_ad_names(conf)))
                    result={"ok":True,"tested":stamp(),"profile_sha256":hashlib.sha256(raw).hexdigest(),
                            "domestic_sample":"www.baidu.com","answer":answer,**ad_proof,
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

    def preview_with_features(self, policy, upstream, settings):
        if policy not in ("domestic-default","native-fallback") or upstream not in ("native",*UPSTREAMS):
            fail("Invalid policy/upstream")
        if not isinstance(settings,dict) or set(settings)!=set(FEATURE_DEFAULTS):
            fail("Provide all three feature settings")
        self.ensure_job_idle()
        self.persist_features(settings)
        return self.preview(policy,upstream)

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
        paths=dict(gen["paths"])
        if not gen["features"]["ads_enabled"] or not gen["counts"]["ads"]:
            paths.pop("ads",None)
        profile=build_profile(stable,paths,policy,upstream,gen["features"])
        native_hash=hashlib.sha256(raw).hexdigest()
        target=self.root/"preview-profile.json"
        writejson(target,profile)
        upstreams=[x.get("addr","") for p in native["plugins"] if p.get("tag")=="forward_remote"
                   for x in p.get("args",{}).get("upstreams",[])]
        warnings=[]
        if any("127.0.0.1:1053" in x or "[::1]:1053" in x for x in upstreams):
            warnings.append("Foreign upstream depends on Nikki 1053; disabling Nikki may break selected foreign queries and bypass devices may receive Fake-IP.")
        if gen["features"]["routing_enabled"] and policy=="domestic-default" and not (gen["counts"]["foreign"] or gen["counts"].get("foreign_auto",0)):
            warnings.append("Explicit foreign rule list is empty; unclassified domains will use domestic DNS.")
        info={"mode":"preview","policy":policy,"upstream":upstream,"created":stamp(),
              "base_sha256":native_hash,"generation":gen["id"],"path":str(target),
              "profile_sha256":hashlib.sha256(target.read_bytes()).hexdigest(),
              "native_snapshot":manifest,"native_snapshot_files":len(manifest),
              "native_snapshot_bytes":sum(x["size"] for x in manifest),
              "counts":gen["counts"],"sources":gen.get("sources",{}),"features":gen["features"],
              "native_inputs_signature":self.native_input_signature(manifest),
              "warnings":warnings,"activated":False}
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
        result.pop("previous_state",None)
        result.update({"active":False,"runtime_verified":False,"config_verified":False,
                       "native_snapshot_ok":False,"pending_rules":False})
        try:
            configured=self.current_config()
            result["configured_path"]=configured
            result["running_pids"]=self.running_config(configured)
            active=bool(state.get("phase")=="active" and state.get("active_path") and configured==state["active_path"]
                        and result["running_pids"])
            result["active"]=active
            result["runtime_verified"]=False
            if active:
                health=state.get("health",{})
                verification=readjson(self.root/"verification.json",{})
                result["runtime_verified"]=bool(
                    (health.get("udp") and health.get("tcp") and health.get("pids")==result["running_pids"]) or
                    (verification.get("ok") and verification.get("path")==configured and
                     verification.get("pids")==result["running_pids"]))
                if (verification.get("ok") is False and verification.get("path")==configured and
                    verification.get("pids")==result["running_pids"] and
                    verification.get("tested","")>=max(state.get("activated",""),state.get("verified",""))):
                    result["runtime_verified"]=False
            result["pending_rules"]=bool(active and
                (state.get("generation")!=readjson(self.root/"generation.json",{}).get("id")
                 or validate_features(state.get("features",{}))!=self.features()))
            if active:
                p=Path(configured)
                result["config_verified"]=p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()==state.get("profile_sha256")
                result["native_settings_changed"]=self.uci_fingerprint()!=state.get("native_uci_sha256")
                result["native_rules_changed"]=bool(state.get("native_inputs_signature") and
                    self.native_input_signature(state.get("native_snapshot",[]))!=state["native_inputs_signature"])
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
        if state.get("native_inputs_signature") and self.native_input_signature(state.get("native_snapshot",[]))!=state["native_inputs_signature"]:
            fail("Native MosDNS rule files changed; synchronize or restore native mode first.")
        base=(self.root/"base-native.json").read_bytes()
        if hashlib.sha256(base).hexdigest()!=state.get("native_sha256"):
            fail("Saved native base configuration failed integrity check")
        return base,state["native_uci_sha256"]

    def check_activation_support(self):
        if not shutil.which("dig"):
            fail("缺少 bind-dig（DNS 健康检查工具 dig）；请重新执行 TGEEK 在线安装脚本以自动补齐依赖，再应用规则。")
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
        # A successful lookup without a counter increment may have reached
        # another resolver through a local redirect. Require per-transport
        # metrics or the routing-only configuration's unique DNS identity
        # challenge; never accept an uncorrelated ordinary response.
        for _ in range(5):
            time.sleep(0.8)
            pids=self.running_config(path)
            if not pids:
                last="MosDNS not running with target config"
                continue
            try:
                candidate=readjson(Path(path))
                if profile_port(candidate)!=port:
                    fail("Configured DNS listener port changed")
                main=next((p for p in candidate.get("plugins",[]) if p.get("tag")=="main_sequence"),{})
                managed=str(path).startswith(str(self.root/"managed")+"/")
                conf=candidate if managed and any(r.get("exec")=="metrics_collector tgeek_total" for r in main.get("args",[])) else None
                # Keep native restoration compatible with the native resolver:
                # only managed candidates require TGEEK counters.
                if managed and conf is None:
                    fail("TGEEK total counter missing from managed configuration")
                results={}
                diagnostics=[]
                for transport in ("udp","tcp"):
                    for address in listener_addresses(candidate,transport):
                        try:
                            before=None
                            stats_error=""
                            if conf is not None:
                                try:
                                    before=read_metrics(conf)
                                except (OSError,ValueError,http.client.HTTPException) as exc:
                                    stats_error=str(exc)[:180]
                            answer=dns_sample(port,"www.baidu.com",real=real,tcp=(transport=="tcp"),server=address)
                            if not answer:
                                diagnostics.append(transport+" "+address+": DNS sample did not resolve")
                                continue
                            delta=None
                            identity=False
                            proof="native_dns"
                            if conf is not None:
                                if profile_probe_name(conf) and ipaddress.ip_address(address).is_loopback:
                                    identity=check_profile_probe(conf,port,address,tcp=(transport=="tcp"))
                                    if not identity:
                                        diagnostics.append(transport+" "+address+": routing-only profile identity mismatch")
                                        continue
                                if before is not None:
                                    try:
                                        counters,delta=await_metric_delta(conf,before,total=1,delays=(0.1,0.25,0.5,0.8,1.0))
                                        if delta["total"]<1:
                                            stats_error="DNS answered but TGEEK counter delta="+str(delta["total"])
                                    except (OSError,ValueError,http.client.HTTPException) as exc:
                                        stats_error=str(exc)[:180]
                                if stats_error:
                                    # No advertising verification may be skipped.
                                    # For explicitly ads-off profiles only, require an
                                    # independent exact-profile DNS challenge on the
                                    # *same* listener and transport in addition to
                                    # the ordinary resolution above.
                                    if ads_sample or not identity:
                                        diagnostics.append(transport+" "+address+": "+stats_error+"; profile identity not verified")
                                        continue
                                    proof="profile_identity"
                                else:
                                    proof="counter"
                            results[transport]={"address":address,"answer":answer,"proof":proof,"profile_identity_verified":identity}
                            if delta is not None:
                                results[transport]["delta"]=delta
                            if stats_error:
                                results[transport]["statistics_warning"]=stats_error
                            break
                        except (OSError,ValueError,http.client.HTTPException,subprocess.SubprocessError) as exc:
                            diagnostics.append(transport+" "+address+": "+str(exc)[:120])
                    if transport not in results:
                        break
                if len(results)!=2:
                    last="; ".join(diagnostics)[-420:]
                    continue
                health={"pids":pids,"domestic_sample":"www.baidu.com","answer":results["udp"]["answer"],
                        "ads_sample":ads_sample or "", "udp":True,"tcp":True,"probes":results}
                if conf is not None:
                    stats_ok=all(r["proof"]=="counter" for r in results.values())
                    health.update({"statistics_verified":stats_ok,"ad_attribution":"not_required",
                                   "profile_identity_verified":all(r["profile_identity_verified"] for r in results.values())})
                    if stats_ok:
                        health["counters"]=read_metrics(conf)
                    else:
                        health["statistics_warning"]="Routing-only identity and ordinary DNS verified; live TGEEK counters unconfirmed."
                    if ads_sample:
                        health.update(probe_ad_samples(conf,port,[ads_sample],server=results["udp"]["address"]))
                elif ads_sample and "0.0.0.0" not in dns_sample(port,ads_sample,real=False,server=results["udp"]["address"]):
                    last="Managed advertisement query did not return a blocked address"
                    continue
                if self.running_config(path)!=pids:
                    last="MosDNS restarted during DNS verification"
                    continue
                return health
            except (OSError,ValueError,http.client.HTTPException,subprocess.SubprocessError) as exc:
                last=str(exc)
        redirects=self.dns_redirect_hints(port)
        if redirects:
            destinations=",".join(str(x) for x in sorted({r["to"] for r in redirects}))
            last=("Possible DNS interception: nft redirect "+str(port)+" -> "+destinations+
                  "; verify DNS reaches MosDNS (disable competing DNS hijack if appropriate). "+last)
        fail("Runtime DNS health check failed: "+last)

    def verify_active(self):
        """On-demand verification of the live listener; no configuration change."""
        state=self.integration_status()
        if not state.get("active") or not state.get("config_verified") or not state.get("native_snapshot_ok"):
            fail("TGEEK profile is not verified active; apply rules first")
        path=state["configured_path"]
        conf=readjson(Path(path))
        record={"ok":False,"path":path,"pids":state["running_pids"],"tested":stamp()}
        try:
            before=None
            try:
                before=read_metrics(conf)
            except (OSError,ValueError,http.client.HTTPException):
                if not profile_probe_name(conf):
                    raise
            health=self.live_health(path,state["port"],state.get("health",{}).get("ads_sample"))
            if health["pids"]!=record["pids"] or self.running_config(path)!=record["pids"] or self.current_config()!=path:
                fail("MosDNS restarted during verification; retry")
            delta=None
            if health.get("statistics_verified",True):
                if before is None:
                    if not health.get("profile_identity_verified"):
                        fail("Statistics baseline missing during verification; retry")
                    health["statistics_verified"]=False
                    health["statistics_warning"]="Profile identity verified; initial statistics baseline unavailable."
                else:
                    after=read_metrics(conf)
                    delta=metric_delta(before,after)
                    if delta["total"]<2:
                        fail("Live metric delta did not record DNS samples: "+json.dumps(delta))
            record.update({"ok":True,"health":health,"delta":delta,"tested":stamp()})
            writejson(self.root/"verification.json",record)
            return record
        except Exception as exc:
            record["error"]=str(exc)[:500]
            writejson(self.root/"verification.json",record)
            raise

    def dns_redirect_hints(self, port):
        """Advisory exact-port nft redirect detection. Rule presence/counters
        are not proof of an individual packet's routing. No firewall writes.
        """
        hints=[]
        try:
            proc=subprocess.run(["nft","-a","list","ruleset"],capture_output=True,text=True,timeout=5,check=True)
            table=chain=""
            for line in proc.stdout.splitlines():
                t=re.match(r"^\s*table\s+(\S+\s+\S+)\s*\{",line)
                c=re.match(r"^\s*chain\s+(\S+)\s*\{",line)
                if t:
                    table=t[1]
                    chain=""
                if c:
                    chain=c[1]
                source=re.search(r"\bdport\s+"+str(int(port))+r"\b",line)
                dest=re.search(r"\bredirect\s+to\s+:(\d+)\b",line)
                if not source or not dest or int(dest[1])==port:
                    continue
                packets=re.search(r"counter packets (\d+)",line)
                hints.append({"table":table,"chain":chain,"from":port,"to":int(dest[1]),
                              "packets":int(packets[1]) if packets else None})
                if len(hints)>=12:
                    break
        except (OSError,subprocess.SubprocessError,ValueError):
            pass
        return hints

    def listener_diagnostics(self, path=None):
        """Read-only socket/target report, safe to capture before rollback.
        Do not infer a DNS owner solely from the configured port or counters.
        """
        path=str(path or self.current_config())
        conf=readjson(Path(path))
        listeners=[{"transport":p["type"].removesuffix("_server"),
                    "listen":p.get("args",{}).get("listen",""),
                    "entry":p.get("args",{}).get("entry","")}
                   for p in conf.get("plugins",[]) if p.get("type") in ("udp_server","tcp_server")]
        ports={53,5335,1053,profile_port(conf)}
        endpoint=conf.get("api",{}).get("http","")
        if isinstance(endpoint,str) and endpoint.rpartition(":")[2].isdigit():
            ports.add(int(endpoint.rpartition(":")[2]))
        pids=self.running_config(path)
        report={"time":stamp(),"config":path,"expected_pids":pids,"listeners":listeners,"api":endpoint,"sockets":[],"redirect_hints":self.dns_redirect_hints(profile_port(conf))}
        try:
            proc=subprocess.run(["netstat","-lnptu"],capture_output=True,text=True,timeout=5,check=True)
            for line in proc.stdout.splitlines():
                cols=line.split()
                if len(cols)<5 or not cols[0].startswith(("tcp","udp")):
                    continue
                local=cols[3]
                tail=local.rpartition(":")[2]
                if not tail.isdigit() or int(tail) not in ports:
                    continue
                owner=cols[-1]
                match=re.match(r"^(\d+)/",owner)
                report["sockets"].append({"protocol":cols[0],"address":local,"owner":owner,
                    "expected_process":int(match[1]) in pids if match else None})
                if len(report["sockets"])>=40:
                    break
        except (OSError,subprocess.SubprocessError) as exc:
            report["socket_error"]=str(exc)[:160]
        try:
            report["counters"]=read_metrics(conf)
        except (OSError,ValueError,http.client.HTTPException) as exc:
            report["counter_error"]=str(exc)[:160]
        return report

    def capture_activation_logs(self, target):
        try:
            writejson(self.root/"last-activation-diagnostic.json",self.listener_diagnostics(target))
        except Exception:
            pass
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

    def application_progress(self):
        record=readjson(self.root/"application-progress.json",{})
        if record.get("state")=="running":
            try:
                pid=record["pid"]
                args=(Path("/proc")/str(pid)/"cmdline").read_bytes()
                if b"rules.py" not in args:
                    raise ValueError("process exited")
            except (KeyError,OSError,ValueError):
                record["state"]="interrupted"
            record["elapsed_seconds"]=max(0,int(time.time()-record.get("started_epoch",time.time())))
        return record

    def application_stage(self, stage, state="running", **extra):
        p=self.root/"application-progress.json"
        record=readjson(p,{})
        record.update({"stage":stage,"state":state,"updated":stamp(),**extra})
        record["elapsed_seconds"]=max(0,int(time.time()-record.get("started_epoch",time.time())))
        writejson(p,record)

    def apply(self, policy="native-fallback", upstream="native", follow_update=False):
        writejson(self.root/"application-progress.json",{"operation":"apply","pid":os.getpid(),
                  "started":stamp(),"started_epoch":time.time(),"stage":"precheck","state":"running"})
        try:
            result=self._apply(policy,upstream,follow_update)
            if not all(result.get(k) for k in ("active","config_verified","native_snapshot_ok","runtime_verified")):
                fail("Configuration changed after verification; check current state and verify again")
            self.application_stage("unchanged" if result.get("unchanged") else "complete","done",
                                   path=result.get("configured_path",""),pids=result.get("running_pids",[]))
            return result
        except Exception as exc:
            failed_stage=readjson(self.root/"application-progress.json",{}).get("stage")
            self.application_stage("failed","error",failed_stage=failed_stage,error=str(exc)[:500])
            raise

    def _apply(self, policy, upstream, follow_update):
        self.check_activation_support()
        self.clean_uci()
        previous=self.current_config()
        if not self.running_config(previous):
            fail("Configured MosDNS is not currently running; no changes made")
        old=readjson(self.root/"integration.json",{})
        if old.get("phase") in ("activating","rollback_failed","restoring"):
            fail("An incomplete activation exists; restore native mode first")
        self.application_stage("prepare")
        base,ucihash=self.native_base()
        info=self.preview(policy,upstream)
        raw=(self.root/"preview-profile.json").read_bytes()
        sha=hashlib.sha256(raw).hexdigest()
        # Identical, already verified profiles do not need a second service
        # restart. Recheck the live listener and full snapshot before reporting
        # success; preserve the existing active configuration on failure.
        if (old.get("phase")=="active" and previous==old.get("active_path") and
                previous==str(self.root/"managed"/(sha+".json")) and
                old.get("profile_sha256")==sha and Path(previous).read_bytes()==raw and
                old.get("health",{}).get("udp") and old.get("health",{}).get("tcp") and
                (not info["counts"].get("ads") or old["health"].get("ads_sample"))):
            self.application_stage("live")
            verify_native_snapshot(self.root,info["native_snapshot"])
            self.clean_uci()
            if self.current_config()!=previous or self.uci_fingerprint()!=ucihash:
                fail("MosDNS configuration changed during validation")
            checked_pids=self.running_config(previous)
            try:
                health=self.live_health(previous,profile_port(json.loads(raw)),old["health"].get("ads_sample"))
            except Exception as exc:
                writejson(self.root/"verification.json",{"ok":False,"path":previous,"pids":checked_pids,
                    "tested":stamp(),"error":str(exc)[:500]})
                raise
            if self.current_config()!=previous or self.uci_fingerprint()!=ucihash or self.running_config(previous)!=health["pids"]:
                fail("MosDNS changed during live verification; retry")
            if info["native_inputs_signature"]!=self.native_input_signature(info["native_snapshot"]):
                fail("Native rule inputs changed during validation; retry")
            self.clean_uci()
            old.update({"health":health,"sources":info.get("sources",{}),"generation":info["generation"],
                        "counts":info["counts"],"features":info.get("features",FEATURE_DEFAULTS),"policy":policy,"upstream":upstream,"verified":stamp()})
            old.pop("last_error",None)
            writejson(self.root/"integration.json",old)
            (self.root/"verification.json").unlink(missing_ok=True)
            self.finish_apply_follow(follow_update)
            return {**self.integration_status(),"unchanged":True}
        self.application_stage("isolated")
        proof=self.test_profile()
        if not proof.get("ok") or proof.get("profile_sha256")!=sha:
            fail("Isolated test did not validate this exact configuration")
        if (self.root/"preview-profile.json").read_bytes()!=raw:
            fail("Preview changed during isolated validation")
        if self.current_config()!=previous or self.uci_fingerprint()!=ucihash:
            fail("MosDNS configuration changed during validation")
        if previous==str(self.native) and self.native.read_bytes()!=base:
            fail("Native configuration regenerated during validation; retry")
        verify_native_snapshot(self.root,info.get("native_snapshot"))
        if info["native_inputs_signature"]!=self.native_input_signature(info["native_snapshot"]):
            fail("Native rule inputs changed during validation; retry")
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
                 "generation":info["generation"],"counts":info["counts"],"sources":info.get("sources",{}),
                 "features":info.get("features",FEATURE_DEFAULTS),
                 "native_inputs_signature":info["native_inputs_signature"],
                 "native_snapshot":info["native_snapshot"],
                 "native_snapshot_files":info["native_snapshot_files"],
                 "native_snapshot_bytes":info["native_snapshot_bytes"],
                 "policy":policy,"upstream":upstream,"port":port,
                 "updated":stamp(),"previous_state":before}
        writejson(self.root/"integration.json",journal)
        try:
            self.application_stage("switch")
            self.set_config(target)
            self.application_stage("restart")
            self.restart_service()
            self.application_stage("live")
            health=self.live_health(target,port,proof.get("ads_sample"))
            if self.current_config()!=str(target) or self.uci_fingerprint()!=ucihash:
                fail("MosDNS configuration changed during runtime validation")
            journal.update({"phase":"active","health":health,"activated":stamp()})
            journal.pop("previous_state",None)
            writejson(self.root/"integration.json",journal)
            (self.root/"verification.json").unlink(missing_ok=True)
            self.finish_apply_follow(follow_update)
            return self.integration_status()
        except Exception as exc:
            self.application_stage("rollback")
            diagnostic=self.capture_activation_logs(target)
            try:
                if self.current_config() not in (str(target),previous) or self.uci_fingerprint()!=ucihash:
                    fail("External MosDNS configuration changed; refusing to overwrite it")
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

    def finish_apply_follow(self, follow_update):
        (self.root/"auto-apply-error.json").unlink(missing_ok=True)
        if not follow_update:
            # An explicit apply enables following by default on first use.
            # Respect a previously disabled preference on subsequent applies.
            intent=readjson(self.root/"follow.json",{})
            if intent.get("enabled",True) or intent.get("reason")!="manual":
                self.set_follow(True,reason="apply")
            else:
                self.set_follow(False)

    def restore_native(self, disarm=True):
        if disarm:
            self.set_follow(False,reason="restore")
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



def build_profile(native, paths, policy, upstream="native", features=None):
    f=validate_features(features or {})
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
    if f["routing_enabled"]:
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
    # Native stats collector remains intact; these process-lifetime counters
    # count actual requests, not downloaded rule lines. No DNS log duplication.
    seq.insert(0,{"exec":"metrics_collector tgeek_total"})
    # Insert new domain sets before main sequence; keep all original plugin definitions.
    insert=plugins.index(tags["main_sequence"])
    for kind in ROUTE_KINDS:
        if kind not in paths or not f["ads_enabled" if kind=="ads" else "routing_enabled"]:
            continue
        plugins.insert(insert,{"tag":"tgeek_rules_"+kind,"type":"domain_set",
                               "args":{"files":[paths[kind]]}})
        insert+=1
    def rule(match, execute):
        return {"matches":match,"exec":execute}
    # Use the original DNS client's address directly, not a DIRECT routing
    # exception; only the two advertising decisions are guarded.
    bypass=bool(f["exempt"])
    guard="!client_ip "+" ".join(f["exempt"]) if bypass else ""
    def matches_list(row):
        v=row.get("matches",[])
        return [v] if isinstance(v,str) else list(v)
    if not f["ads_enabled"] or bypass:
        for plug in plugins:
            if plug.get("type")!="sequence":
                continue
            rows=plug["args"]
            # Only the known native advertising decisions may be changed.
            for row in list(rows):
                if "qname $adlist" not in matches_list(row):
                    continue
                if plug.get("tag")!="query_is_reject_domain" or not row.get("exec","").startswith(("black_hole ","reject ")):
                    fail("Unsupported native adlist decision layout; no changes made")
                if not f["ads_enabled"]:
                    rows.remove(row)
                else:
                    row["matches"]=matches_list(row)+[guard]
    if not f["ads_enabled"]:
        # Once the ad decisions are disabled, native ad-only cache exclusions
        # must not keep the disabled adlist in the query path.
        cache_tags={p["tag"] for p in plugins if p.get("type")=="cache"}|{"lazy_cache"}
        for row in seq:
            if row.get("exec","").lstrip("$") in cache_tags and "!qname $adlist" in matches_list(row):
                rest=[m for m in matches_list(row) if m!="!qname $adlist"]
                if rest:
                    row["matches"]=rest
                else:
                    row.pop("matches",None)
    # Managed advertisements checked before cache and Apple optimisation; preserve hosts
    # and original manual whitelist/DDNS exceptions without making domestic routes exemptions.
    ad_match=["qname $tgeek_rules_ads","!qname $whitelist","!qname $ddnslist","!qname $local_ptr"]
    if bypass:
        ad_match.append(guard)
    anchor=next((i for i,x in enumerate(seq) if x.get("exec")=="$lazy_cache"), None)
    if anchor is None:
        anchor=next((i for i,x in enumerate(seq) if x.get("exec") in
                     ("$redirect","$query_is_apple_domain","$query_is_ddns_domain",
                      "$query_is_whitelist_domain","$query_is_reject_domain")),None)
    if anchor is None and f["ads_enabled"] and "ads" in paths:
        fail("Unable to place pre-cache managed advertisements")
    plugins.insert(plugins.index(tags["main_sequence"]),{
        "tag":"query_is_tgeek_ads_domain","type":"sequence",
        "args":[{"exec":"metrics_collector tgeek_ads"},
                rule("qtype 1 28","black_hole 0.0.0.0 ::"),
                rule("has_resp","return"),{"exec":"reject 3"}]})
    if f["ads_enabled"] and "ads" in paths:
        seq[anchor:anchor]=[rule(ad_match,"$query_is_tgeek_ads_domain"),rule(ad_match,"accept")]
    if f["ads_enabled"] and (bypass or "ads" in paths):
        # Neither exempt nor ordinary clients may seed a shared cache with an
        # ad-domain answer. Native cache already excludes adlist on stock LuCI.
        cache_tags={p["tag"] for p in plugins if p.get("type")=="cache"}|{"lazy_cache"}
        for row in seq:
            if row.get("exec","").lstrip("$") in cache_tags:
                exclusions=["!qname $tgeek_rules_ads"] if "ads" in paths else []
                if "adlist" in tags:
                    exclusions.append("!qname $adlist")
                row["matches"]=list(dict.fromkeys(matches_list(row)+exclusions))
    # Register counters even for disabled routing: statistics schema is stable.
    if not f["routing_enabled"]:
        for metric in ("domestic","foreign"):
            plugins.insert(plugins.index(tags["main_sequence"]),{"tag":"tgeek_rules_count_"+metric,
                           "type":"sequence","args":[{"exec":"metrics_collector tgeek_"+metric}]})
        if not f["ads_enabled"]:
            add_profile_probe(profile)
        return profile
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
    # MosDNS v5 registers each metrics_collector name exactly once. Multiple
    # routing branches call the same small sequence rather than registering it
    # independently, so their hits sum into the existing metric names.
    for metric in ("domestic","foreign"):
        plugins.insert(plugins.index(tags["main_sequence"]),{
            "tag":"tgeek_rules_count_"+metric,"type":"sequence",
            "args":[{"exec":"metrics_collector tgeek_"+metric}]})
    def route_branch(kind, upstream_tag, metric):
        match="qname $tgeek_rules_"+kind
        return [rule(match,"$tgeek_rules_count_"+metric),
                rule(match,upstream_tag),{"exec":"jump has_resp_sequence"},rule(match,"accept")]
    if "domestic_manual" in paths:
        seq[anchor:anchor]=route_branch("domestic_manual","$forward_local","domestic")
        anchor+=4
    seq[anchor:anchor]=[
        rule("qname $tgeek_rules_foreign","$tgeek_rules_count_foreign"),
        rule("qname $tgeek_rules_foreign","$forward_remote_upstream"),
        {"exec":"jump has_resp_sequence"},
        rule("qname $tgeek_rules_foreign","accept"),
        rule("qname $tgeek_rules_domestic","$tgeek_rules_count_domestic"),
        rule("qname $tgeek_rules_domestic","$forward_local"),
        {"exec":"jump has_resp_sequence"},
        rule("qname $tgeek_rules_domestic","accept")]
    if "geosite_cn" in tags:
        i=positions("$query_is_local_domain")[0]+1
        if i<len(seq) and seq[i].get("exec")=="jump has_resp_sequence":
            i+=1
        seq.insert(i,rule("qname $geosite_cn","accept"))
    if "foreign_auto" in paths:
        # Automatic overseas lists must never override native CN or CDN sets.
        # A dedicated domestic match precedes the auto branch even if the
        # native sequence order changes; earlier native/explicit rules remain.
        i=positions("$query_is_local_domain")[0]+1
        if i<len(seq) and seq[i].get("exec")=="jump has_resp_sequence":
            i+=1
        if "geosite_cn" in tags and i<len(seq) and seq[i].get("matches")=="qname $geosite_cn":
            i+=1
        seq[i:i]=route_branch("foreign_auto","$forward_remote_upstream","foreign")
    if policy=="domestic-default":
        # Explicit overseas list only; no geosite foreign, media-specific or
        # Apple alternative resolver, no parallel local/remote fallback.
        skip={"$query_is_no_local_domain","$query_is_stream_media_domain","$query_is_apple_domain"}
        seq[:]=[x for x in seq if x.get("exec") not in skip]
        seq[positions("$fallback")[0]]={"exec":"$forward_local"}
    # Original servers/API/upstreams stay unchanged; preview is never started by this tool.
    if not f["ads_enabled"]:
        add_profile_probe(profile)
    return profile


def native_form_state():
    """Read root-visible UCI independently of rpcd's browser-session save directory.
    No Store creation, rule generation, UCI writes or service actions.
    """
    busy = False
    try:
        with (ROOT/".lock").open("r") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                busy = True
            changes = subprocess.run(["uci", "changes", "mosdns"],
                                     capture_output=True, text=True, timeout=5, check=True).stdout
            path = subprocess.run(["uci", "-q", "get", "mosdns.config.configfile"],
                                  capture_output=True, text=True, timeout=5, check=True).stdout.strip()
    except FileNotFoundError:
        # Fresh installation may not have created its transaction lock.
        changes = subprocess.run(["uci", "changes", "mosdns"],
                                 capture_output=True, text=True, timeout=5, check=True).stdout
        path = subprocess.run(["uci", "-q", "get", "mosdns.config.configfile"],
                              capture_output=True, text=True, timeout=5, check=True).stdout.strip()
    if not path:
        fail("MosDNS configuration path unavailable")
    return {"configured_path": path, "root_dirty": bool(changes.strip()), "busy": busy}


def rpc(method,args):
    if method=="native_form_state":
        return native_form_state()
    handlers={"status":lambda s:s.status(),
               "features":lambda s:s.set_features(args),
               "feature_action":lambda s:s.feature_action(args["payload"]),
               "devices":lambda s:device_candidates(),
               "domain_coverage":lambda s:s.domain_coverage(args["domains"]),
               "listener_diagnostics":lambda s:{"current":s.listener_diagnostics(),"last_failure":readjson(s.root/"last-activation-diagnostic.json",{})},
              "update":lambda s:s.update(args.get("id","all")),
              "download_settings":lambda s:s.set_download(args["mode"],args["proxy"],args["mirror"]),
              "queue_probe":lambda s:s.queue_job("probe",args.get("id","china-list")),
              "probe":lambda s:s.probe_download(args.get("id","china-list")),
              "github_token":lambda s:s.set_github_token(args["repo"],args["token"]),
              "proxy_auth":lambda s:s.set_proxy_auth(args["username"],args["password"]),
              "toggle":lambda s:s.configure(args["id"],args["enabled"]),
              "add":lambda s:s.add(args),
              "protection":lambda s:s.set_protection(args["id"],args["enabled"]),
              "import_sources":lambda s:s.import_sources(args["data"],args.get("kind","foreign_auto")),
              "delete":lambda s:s.delete(args["id"]),
              "rollback":lambda s:s.rollback(args["id"]),
              "manual":lambda s:s.set_manual(args["kind"],args["data"]),
              "preview":lambda s:s.preview(args.get("policy","native-fallback"),args.get("upstream","native")),
              "apply":lambda s:s.apply(args.get("policy","native-fallback"),args.get("upstream","native")),
              "queued_apply":lambda s:s.queued_apply(args.get("policy","native-fallback"),args.get("upstream","native")),
              "restore":lambda s:s.restore_native(),
              "auto_apply":lambda s:s.set_auto_apply(args["enabled"]),
              "follow":lambda s:s.set_follow(args["enabled"]),
              "queue_apply":lambda s:s.queue_job("apply",args.get("policy","native-fallback"),args.get("upstream","native")),
              "queue_apply_features":lambda s:s.queue_job("apply",args["policy"],args["upstream"],{k:args[k] for k in FEATURE_DEFAULTS}),
              "preview_features":lambda s:s.preview_with_features(args["policy"],args["upstream"],{k:args[k] for k in FEATURE_DEFAULTS}),
              "queue_restore":lambda s:s.queue_job("restore"),
              "queue_verify":lambda s:s.queue_job("verify"),
              "verify":lambda s:s.verify_active(),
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


def watch():
    ROOT.mkdir(exist_ok=True,parents=True,mode=0o700)
    seen=None
    while True:
        native_ui_status("sync")
        time.sleep(15)
        try:
            with (ROOT/".lock").open("a") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                store=Store()
                candidate=store.reconcile_candidate()
                if candidate and seen==candidate["key"]:
                    store.reconcile(candidate)
                    seen=None
                else:
                    seen=candidate["key"] if candidate else None
        except (BlockingIOError,ValueError,subprocess.SubprocessError,OSError):
            seen=None


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("cmd",choices=["status","update","toggle","add","delete","rollback",
                                        "manual","import_sources","download_settings","probe","github_token","proxy_auth","preview","test","verify","apply","restore","auto_apply","follow","watch","worker","schedule","rpc","native-ui"])
    parser.add_argument("arg",nargs="?",default="")
    parser.add_argument("value",nargs="?",default="")
    parser.add_argument("extra",nargs="?",default="")
    ns=parser.parse_args()
    try:
        if ns.cmd=="watch":
            watch()
            return 0
        elif ns.cmd=="worker":
            # Parent writes job record before releasing the lock.
            time.sleep(0.35)
            try:
                operation=ns.arg
                if operation=="update":
                    result=rpc("update",{"id":ns.value or "all"})
                elif operation=="probe":
                    result=rpc("probe",{"id":ns.value or "china-list"})
                elif operation=="apply":
                    result=rpc("queued_apply",{"policy":ns.value or "native-fallback","upstream":ns.extra or "native"})
                elif operation=="restore":
                    result=rpc("restore",{})
                elif operation=="verify":
                    result=rpc("verify",{})
                else:
                    # Prior preview workers passed only a subscription ID.
                    operation="update"
                    result=rpc("update",{"id":ns.arg or "all"})
                writejson(ROOT/"job.json",{**readjson(ROOT/"job.json",{}),"state":"done","operation":operation,"finished":stamp(),
                                          "unchanged":bool(result.get("unchanged")),
                                          "source":ns.value,
                                          "results":result.get("results",{}),
                                          "download_status":result.get("download_status",""),
                                          "success_count":result.get("success_count"),"failed_count":result.get("failed_count"),
                                          "application":result.get("application",{}),
                                          "outcome":"success" if operation!="probe" or result.get("ok") else "failed",
                                          "auto_apply_error":result.get("auto_apply_error","")})
            except Exception as exc:
                writejson(ROOT/"job.json",{**readjson(ROOT/"job.json",{}),"state":"error","finished":stamp(),"error":str(exc)[:240]})
                raise
        elif ns.cmd=="native-ui":
            if ns.arg not in ("status","enable","disable","sync"):
                fail("Use native-ui status|enable|disable|sync")
            result=native_ui_status(ns.arg)
            if result.get("state")=="error":
                fail(result.get("error","Native LuCI compatibility error"))
        elif ns.cmd=="rpc":
            result=rpc(ns.arg,json.loads(sys.stdin.read() or "{}"))
        elif ns.cmd=="update":
            result=rpc("update",{"id":ns.arg or "all"})
        elif ns.cmd=="probe":
            result=rpc("probe",{"id":ns.arg or "china-list"})
        elif ns.cmd=="github_token":
            import getpass
            token=getpass.getpass("GitHub Token (空值清除): ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
            result=rpc("github_token",{"repo":ns.arg,"token":token})
        elif ns.cmd=="proxy_auth":
            import getpass
            username=input("Nikki 代理账号 (空值清除): ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
            password=(getpass.getpass("Nikki 代理密码: ") if username else "") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
            result=rpc("proxy_auth",{"username":username,"password":password})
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
        elif ns.cmd in ("schedule","auto_apply","follow"):
            if ns.arg not in ("on","off"):
                fail("Use "+ns.cmd+" on|off")
            result=rpc(ns.cmd,{"enabled":ns.arg=="on"})
        elif ns.cmd in ("status","test","verify"):
            result=rpc(ns.cmd,{})
        else:
            result=rpc(ns.cmd,json.load(sys.stdin))
        print(json.dumps({"ok":True,"result":result},ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({"ok":False,"error":str(exc)[:500]},ensure_ascii=False))
        return 1
    if ns.cmd=="update" and (result.get("failed_count") or result.get("application",{}).get("state")=="error"):
        return 1
    if ns.cmd=="probe" and not result.get("ok"):
        return 1
    return 0


if __name__=="__main__":
    sys.exit(main())
