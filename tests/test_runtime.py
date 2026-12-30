"""Real upstream MosDNS binary smoke test; no WAN, root, or router needed."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("rules",ROOT/"root/usr/libexec/tgeek-mosdns-rules/rules.py")
rules=importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)

def dns_query(port,domain,qtype=1,source=None,tcp=False):
    q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    q+=b"".join(bytes([len(part)])+part.encode() for part in domain.split("."))+b"\x00"+qtype.to_bytes(2,"big")+b"\x00\x01"
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        if source:
            sock.bind((source,0))
        if tcp:
            sock.connect(("127.0.0.1",port))
            sock.sendall(len(q).to_bytes(2,"big")+q)
            with sock.makefile("rb") as f:
                return f.read(int.from_bytes(f.read(2),"big"))
        sock.sendto(q,("127.0.0.1",port))
        return sock.recv(4096)

def udp_query(port,domain,qtype=1,source=None):
    return dns_query(port,domain,qtype,source)


def free_port():
    with socket.socket() as sk:
        sk.bind(("127.0.0.1",0))
        return sk.getsockname()[1]

@unittest.skipUnless(os.environ.get("MOSDNS_TEST_BINARY"),"requires real MosDNS binary in CI")
class Runtime(unittest.TestCase):
    def test_managed_metrics_and_blackhole(self):
        with tempfile.TemporaryDirectory() as td:
            tmp=Path(td)
            paths={}
            for kind, lines in {"ads":"domain:ads.example.com\ndomain:shadowed.example.com\n", "domestic":"domain:domestic.example.com\n",
                                "foreign":"domain:foreign.example.com\n",
                                "foreign_auto":"domain:example.com\n","domestic_manual":"full:manual.foreign.example.com\n"}.items():
                f=tmp/(kind+".txt");f.write_text(lines);paths[kind]=str(f)
            empty=tmp/"empty.txt";empty.write_text("")
            def seq(tag,args=None):
                return {"tag":tag,"type":"sequence","args":args or [{"exec":"return"}]}
            # The native fixture has fake local-only response sequences. No network upstream.
            plugs=[{"tag":tag,"type":"domain_set","args":{"files":[str(empty)]}}
                   for tag in ("whitelist","ddnslist","local_ptr","greylist","geosite_cn","adlist")]
            cn=tmp/"native-cn.txt";cn.write_text("domain:native.example.com\n")
            next(p for p in plugs if p["tag"]=="geosite_cn")["args"]["files"]=[str(cn)]
            shadow=tmp/"native-shadow.txt";shadow.write_text("domain:shadowed.example.com\n")
            plugs.append({"tag":"native_shadow","type":"domain_set","args":{"files":[str(shadow)]}})
            plugs.append(seq("hosts",[{"matches":"qname $native_shadow","exec":"black_hole 0.0.0.0 ::"}]))
            plugs.extend([seq(tag) for tag in ("redirect","lazy_cache","query_is_reject_domain",
                "query_is_greylist_domain","query_is_no_local_domain")])
            plugs.extend([seq("forward_local",[{"exec":"black_hole 192.0.2.1"}]),
                seq("forward_remote_upstream",[{"exec":"black_hole 192.0.2.2"}]),
                seq("fallback",[{"exec":"$forward_local"}]),
                seq("has_resp_sequence",[{"matches":"has_resp","exec":"accept"}])])
            plugs.append(seq("query_is_local_domain",[{"matches":"qname $geosite_cn","exec":"$forward_local"}]))
            main=[{"exec":"$hosts"},{"exec":"jump has_resp_sequence"},{"exec":"$lazy_cache"},
                {"exec":"jump has_resp_sequence"},{"exec":"$redirect"}]
            for t in ("query_is_reject_domain","query_is_greylist_domain","query_is_local_domain",
                      "query_is_no_local_domain","fallback"):
                main.extend([{"exec":"$"+t},{"exec":"jump has_resp_sequence"}])
            plugs.append(seq("main_sequence",main))
            port=free_port();api=free_port()
            while api==port: api=free_port()
            for transport in ("udp","tcp"):
                plugs.append({"tag":transport+"_server","type":transport+"_server",
                    "args":{"entry":"main_sequence","listen":"127.0.0.1:"+str(port)}})
            conf=rules.build_profile({"api":{"http":"127.0.0.1:"+str(api)},"plugins":plugs},
                        paths,"native-fallback","native")
            config=tmp/"config.json";config.write_text(json.dumps(conf))
            log=tmp/"log"
            with log.open("wb") as out:
                proc=subprocess.Popen([os.environ["MOSDNS_TEST_BINARY"],"start","-c",str(config),"-d",str(tmp)],
                                      stdout=out,stderr=out)
                try:
                    for _ in range(30):
                        if proc.poll() is not None: self.fail(log.read_text())
                        try:
                            before=rules.read_metrics(conf)
                            break
                        except (OSError,ValueError):
                            time.sleep(.2)
                    else: self.fail(log.read_text())
                    self.assertEqual(before,{"total":0,"ads":0,"domestic":0,"foreign":0})
                    self.assertEqual(udp_query(port,"ads.example.com")[-4:],b"\x00"*4)
                    self.assertEqual(udp_query(port,"domestic.example.com")[-4:],b"\xc0\x00\x02\x01")
                    self.assertEqual(udp_query(port,"foreign.example.com")[-4:],b"\xc0\x00\x02\x02")
                    self.assertEqual(udp_query(port,"ads.example.com",28)[-16:],b"\x00"*16)
                    self.assertEqual(udp_query(port,"ads.example.com",65)[3]&15,3)
                    self.assertEqual(udp_query(port,"manual.foreign.example.com")[-4:],b"\xc0\x00\x02\x01")
                    self.assertEqual(udp_query(port,"native.example.com")[-4:],b"\xc0\x00\x02\x01")
                    self.assertEqual(udp_query(port,"auto.example.com")[-4:],b"\xc0\x00\x02\x02")
                    self.assertEqual(rules.read_metrics(conf),{"total":8,"ads":3,"domestic":2,"foreign":2})
                    def sample(p,domain,real=False):
                        return ["0.0.0.0"] if udp_query(p,domain)[-4:]==b"\x00"*4 else []
                    with patch.object(rules,"dns_sample",side_effect=sample):
                        shadowed=rules.probe_ad_samples(conf,port,["shadowed.example.com"])
                        self.assertEqual(shadowed["ad_attribution"],"unconfirmed")
                        self.assertEqual(shadowed["ad_sample_delta"]["ads"],0)
                        selected=rules.probe_ad_samples(conf,port,["shadowed.example.com","ads.example.com"])
                        self.assertEqual(selected["ads_sample"],"ads.example.com")
                        self.assertEqual(selected["ad_attribution"],"counter_observed")
                        self.assertEqual(selected["ad_sample_delta"]["ads"],1)
                    self.assertEqual(rules.read_metrics(conf),{"total":11,"ads":4,"domestic":2,"foreign":2})
                finally:
                    proc.terminate()
                    proc.wait(timeout=5)


    def test_ad_modes_and_exempt_source_real_dns(self):
        with tempfile.TemporaryDirectory() as td:
            tmp=Path(td)
            paths={}
            def file(name, content):
                f=tmp/(name+".txt"); f.write_text(content); return str(f)
            for kind,content in {"ads":"domain:ads.example.com\n", "domestic":"domain:domestic.example.com\n",
                                 "foreign":"domain:foreign.example.com\n","domestic_manual":"","foreign_auto":""}.items():
                paths[kind]=file(kind,content)
            empty=file("empty","")
            def seq(tag, args=None):
                return {"tag":tag,"type":"sequence","args":args or [{"exec":"return"}]}
            sets={"whitelist":empty,"ddnslist":empty,"local_ptr":empty,"greylist":empty,
                  "geosite_cn":empty,"adlist":file("native-ads","domain:nativeads.example.com\n"),
                  "blocklist":file("blocklist","domain:blocked.example.com\n")}
            plugs=[{"tag":tag,"type":"domain_set","args":{"files":[f]}} for tag,f in sets.items()]
            plugs += [seq("hosts"),seq("redirect"),
                {"tag":"lazy_cache","type":"cache","args":{"size":128}},
                seq("query_is_reject_domain",[
                    {"matches":"qname $blocklist","exec":"black_hole 0.0.0.0 ::"},
                    {"matches":"qname $adlist","exec":"black_hole 0.0.0.0 ::"},
                    {"matches":"has_resp","exec":"accept"},
                    {"matches":"qname $blocklist","exec":"reject 3"},
                    {"matches":"qname $adlist","exec":"reject 3"},
                    {"matches":"qtype 65","exec":"reject 3"}]),
                seq("query_is_greylist_domain"),seq("query_is_no_local_domain"),seq("query_is_local_domain"),
                seq("forward_local",[{"exec":"black_hole 192.0.2.1 2001:db8::1"}]),
                seq("forward_remote_upstream",[{"exec":"black_hole 192.0.2.2 2001:db8::2"}]),
                seq("fallback",[{"exec":"$forward_local"}]),
                seq("has_resp_sequence",[{"matches":"has_resp","exec":"accept"}])]
            main=[{"exec":"$hosts"},{"exec":"jump has_resp_sequence"},
                  {"matches":["!qname $adlist","!qname $blocklist"],"exec":"$lazy_cache"},
                  {"exec":"jump has_resp_sequence"},{"exec":"$redirect"}]
            for t in ("query_is_reject_domain","query_is_greylist_domain","query_is_local_domain",
                      "query_is_no_local_domain","fallback"):
                main.extend([{"exec":"$"+t},{"exec":"jump has_resp_sequence"}])
            plugs.append(seq("main_sequence",main))
            for ads_enabled,native_ads in ((True,True),(False,True),(False,False)):
                with self.subTest(ads_enabled=ads_enabled,native_ads=native_ads):
                    port=free_port(); api=free_port()
                    while api==port: api=free_port()
                    native={"api":{"http":"127.0.0.1:"+str(api)},"plugins":plugs+[
                        {"tag":proto+"_server","type":proto+"_server",
                         "args":{"entry":"main_sequence","listen":"127.0.0.1:"+str(port)}} for proto in ("udp","tcp")]}
                    native=json.loads(json.dumps(native))
                    if not native_ads:
                        native["plugins"]=[p for p in native["plugins"] if p["tag"]!="adlist"]
                        for p in native["plugins"]:
                            if p["type"]=="sequence":
                                p["args"]=[r for r in p["args"] if r.get("matches")!="qname $adlist"]
                                for r in p["args"]:
                                    if isinstance(r.get("matches"),list) and "!qname $adlist" in r["matches"]:
                                        r["matches"].remove("!qname $adlist")
                    conf=rules.build_profile(native,paths,"native-fallback","native",
                                            {"ads_enabled":ads_enabled,"exempt":["192.168.2.20","2001:db8::20"]})
                    # Production validation deliberately rejects loopback exemptions.
                    # Replace only the test fixture's private source match with a
                    # distinct loopback address to exercise the real client matcher.
                    conf=json.loads(json.dumps(conf).replace("192.168.2.20/32 2001:db8::20/128","127.0.0.2/32"))
                    config=tmp/"modes.json";config.write_text(json.dumps(conf))
                    log=tmp/"modes.log"
                    with log.open("wb") as out:
                        proc=subprocess.Popen([os.environ["MOSDNS_TEST_BINARY"],"start","-c",str(config),"-d",str(tmp)],
                                              stdout=out,stderr=out)
                        try:
                            for _ in range(40):
                                if proc.poll() is not None: self.fail(log.read_text())
                                try:
                                    rules.read_metrics(conf); break
                                except (OSError,ValueError): time.sleep(.1)
                            else: self.fail(log.read_text())
                            for domain in ("ads.example.com","nativeads.example.com"):
                                # Exempt -> ordinary -> exempt again: no shared cache leak.
                                self.assertEqual(udp_query(port,domain,source="127.0.0.2")[-4:],b"\xc0\x00\x02\x01")
                                self.assertEqual(udp_query(port,domain)[-4:],b"\x00"*4 if ads_enabled else b"\xc0\x00\x02\x01")
                                self.assertEqual(udp_query(port,domain,source="127.0.0.2")[-4:],b"\xc0\x00\x02\x01")
                                self.assertEqual(udp_query(port,domain,28)[-16:],b"\x00"*16 if ads_enabled else bytes.fromhex("20010db8000000000000000000000001"))
                            self.assertEqual(udp_query(port,"blocked.example.com",source="127.0.0.2")[-4:],b"\x00"*4)
                            self.assertEqual(udp_query(port,"foreign.example.com",source="127.0.0.2")[-4:],b"\xc0\x00\x02\x02")
                            self.assertEqual(udp_query(port,"domestic.example.com")[-4:],b"\xc0\x00\x02\x01")
                            self.assertEqual(udp_query(port,"unclassified.example.com",65,source="127.0.0.2")[3]&15,3)
                            self.assertEqual(rules.read_metrics(conf)["ads"],2 if ads_enabled else 0)
                            marker=rules.profile_probe_name(conf)
                            if not ads_enabled:
                                self.assertTrue(marker)
                                for tcp in (False,True):
                                    self.assertEqual(dns_query(port,marker,tcp=tcp)[-4:],bytes([192,0,2,53]))
                                self.assertEqual(udp_query(port,"unrelated.invalid")[-4:],bytes([192,0,2,1]))
                            else:
                                self.assertEqual(marker,"")
                        finally:
                            proc.terminate()
                            proc.wait(timeout=5)
