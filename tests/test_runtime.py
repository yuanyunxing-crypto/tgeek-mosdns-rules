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

def udp_query(port,domain,qtype=1):
    q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    q+=b"".join(bytes([len(part)])+part.encode() for part in domain.split("."))+b"\x00"+qtype.to_bytes(2,"big")+b"\x00\x01"
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.sendto(q,("127.0.0.1",port))
        return sock.recv(4096)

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
