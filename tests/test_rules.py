import importlib.util
import json
import tempfile
import unittest
import hashlib
from unittest.mock import patch, Mock
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("rules",ROOT/"root/usr/libexec/tgeek-mosdns-rules/rules.py")
rules=importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)

def plugin(tag,args=None,typ="sequence"):
    return {"tag":tag,"type":typ,"args":args if args is not None else []}

def fixture():
    tags=["query_is_reject_domain","query_is_greylist_domain","query_is_local_domain",
          "query_is_no_local_domain","fallback","forward_local","forward_remote_upstream",
          "whitelist","ddnslist","local_ptr","greylist","has_resp_sequence"]
    seq=[{"exec":"$hosts"},{"exec":"jump has_resp_sequence"},
         {"matches":["!qname $adlist"],"exec":"$lazy_cache"},{"exec":"jump has_resp_sequence"},
         {"exec":"$redirect"},{"exec":"$query_is_apple_domain"},{"exec":"$query_is_whitelist_domain"}]
    for t in tags[:5]:
        seq.extend([{"exec":"$"+t},{"exec":"jump has_resp_sequence"}])
    return {"api":{"http":"127.0.0.1:9091"},"plugins":[plugin(t) for t in tags]+[
        plugin("main_sequence",seq),plugin("udp_server",{"listen":"0.0.0.0:5335"},"udp_server"),
        plugin("tcp_server",{"listen":"0.0.0.0:5335"},"tcp_server")]}

class Tests(unittest.TestCase):
    def test_formats(self):
        raw="domain:a.example.com\nfull:b.example.com\n+.c.example.com\n||d.example.com^\n0.0.0.0 e.example.com\nDOMAIN-SUFFIX,f.example.com\nDOMAIN,g.example.com\n"
        r,stats=rules.parse(raw,"auto","domestic")
        self.assertEqual(len(r),7)
        self.assertIn("full:e.example.com",r)
        self.assertIn("domain:c.example.com",r)
        self.assertEqual(stats["unsupported"],0)
    def test_exact_clash(self):
        r,_=rules.parse("a.example.com\n+.b.example.com","clash","domestic")
        self.assertEqual(r,["domain:b.example.com","full:a.example.com"])
    def test_exceptions_protection(self):
        r,s=rules.parse("||tracker.example.com^\n||example.org^\n@@||safe.example.org^\n||youtube.com^\nfull:manifest.googlevideo.com\n", "adguard","ads")
        self.assertEqual(r,["domain:tracker.example.com"])
        self.assertEqual(s["excluded"],3)
    def test_bad_input(self):
        for name in ["com","192.168.1.1","*.example.com","foo_bar.com","http://example.com"]:
            self.assertIsNone(rules.normalize_domain(name))
        for url in ["file:///etc/shadow","http://example.com","https://user:secret@example.com"]:
            with self.assertRaises(ValueError):
                rules.check_url(url)
    def test_profile_preserves_native_and_strict(self):
        n=fixture()
        p=rules.build_profile(n, {k:"/tmp/"+k for k in rules.KINDS},"domestic-default")
        seq=next(x["args"] for x in p["plugins"] if x["tag"]=="main_sequence")
        commands=[x["exec"] for x in seq]
        self.assertNotIn("$fallback",commands)
        self.assertNotIn("$query_is_no_local_domain",commands)
        self.assertNotIn("$query_is_apple_domain",commands)
        self.assertIn("$forward_local",commands)
        self.assertLess(commands.index("black_hole 0.0.0.0 ::"),commands.index("$lazy_cache"))
        self.assertIn("$fallback",[x["exec"] for x in next(x["args"] for x in n["plugins"] if x["tag"]=="main_sequence")])
        self.assertEqual(p["api"],n["api"])
        self.assertEqual(next(x["args"]["listen"] for x in p["plugins"] if x["tag"]=="udp_server"),"0.0.0.0:5335")
    def test_selected_provider_removes_apple_114_even_native_fallback(self):
        n=fixture()
        n["plugins"].extend([
            plugin("forward_xinfeng_udp",{"upstreams":[{"addr":"114.114.114.114"}]},"forward"),
            plugin("geosite_cn",{"files":["/var/mosdns/geosite_cn.txt"]},"domain_set"),
            plugin("lazy_cache",{"size":8000,"dump_file":"/etc/mosdns/cache.dump","dump_interval":60},"cache")])
        p=rules.build_profile(n,{k:"/tmp/"+k for k in rules.KINDS},"native-fallback","ali")
        tags={x["tag"]:x for x in p["plugins"]}
        commands=[x["exec"] for x in tags["main_sequence"]["args"]]
        self.assertNotIn("$query_is_apple_domain",commands)
        self.assertIn("$query_is_no_local_domain",commands)
        self.assertIn("$fallback",commands)
        self.assertNotIn("114.114.114.114",json.dumps(p))
        self.assertEqual(tags["forward_local"]["args"]["upstreams"],rules.UPSTREAMS["ali"])
        self.assertEqual(tags["forward_xinfeng_udp"]["args"],tags["forward_local"]["args"])
        self.assertNotIn("dump_file",tags["lazy_cache"]["args"])
        self.assertIn({"matches":"qname $geosite_cn","exec":"accept"},tags["main_sequence"]["args"])
        self.assertEqual(rules.profile_port(p),5335)
        for x in p["plugins"]:
            if x["type"] in ("udp_server","tcp_server"):
                x["args"]["listen"]="[::]:53"
        self.assertEqual(rules.profile_port(p),53)
        self.assertIn("114.114.114.114",json.dumps(n))

    def test_activation_transaction_and_previous_config_rollback(self):
        for should_fail in (False,True):
            with self.subTest(should_fail=should_fail), tempfile.TemporaryDirectory() as td:
                root=Path(td)
                catalog=root/"catalog.json"
                catalog.write_text("[]")
                native=root/"native.json"
                native.write_text(json.dumps(fixture()))
                st=rules.Store(root/"state",catalog,native)
                st.check_activation_support=Mock()
                st.clean_uci=Mock()
                st.uci_fingerprint=Mock(return_value="uci-fingerprint")
                current=[str(native)]
                st.current_config=lambda:current[0]
                st.running_config=lambda path:[42] if str(path)==current[0] else []
                st.set_config=lambda path:current.__setitem__(0,str(path))
                st.restart_service=Mock()
                def fake_test():
                    raw=(st.root/"preview-profile.json").read_bytes()
                    return {"ok":True,"profile_sha256":hashlib.sha256(raw).hexdigest()}
                st.test_profile=fake_test
                health={"pids":[42],"tcp":True,"udp":True}
                st.live_health=Mock(side_effect=[ValueError("bad test"),health] if should_fail else [health])
                if should_fail:
                    with self.assertRaisesRegex(ValueError,"previous configuration restored"):
                        st.apply("native-fallback","ali")
                    self.assertEqual(current[0],str(native))
                    self.assertEqual(st.restart_service.call_count,2)
                    self.assertFalse(st.integration_status()["active"])
                else:
                    result=st.apply("native-fallback","ali")
                    self.assertTrue(result["active"])
                    self.assertTrue(result["config_verified"])
                    self.assertNotEqual(current[0],str(native))
                    self.assertEqual(st.restart_service.call_count,1)
                    self.assertEqual(st.native_base()[0],native.read_bytes())
                    st.uci_fingerprint=Mock(return_value="changed")
                    with self.assertRaisesRegex(ValueError,"Native MosDNS settings changed"):
                        st.native_base()
                    st.uci_fingerprint=Mock(return_value="uci-fingerprint")
                    st.live_health=Mock(return_value=health)
                    with patch.object(rules.subprocess,"run",return_value=Mock(stdout="5335")):
                        restored=st.restore_native()
                    self.assertFalse(restored["active"])
                    self.assertEqual(current[0],str(native))

    def test_apply_refuses_untested_profile(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            native=root/"native.json"; native.write_text(json.dumps(fixture()))
            catalog=root/"catalog.json"; catalog.write_text("[]")
            st=rules.Store(root/"state",catalog,native)
            st.check_activation_support=Mock()
            st.clean_uci=Mock()
            st.current_config=Mock(return_value=str(native))
            st.uci_fingerprint=Mock(return_value="abc")
            st.running_config=Mock(return_value=[42])
            st.test_profile=Mock(return_value={"ok":True,"profile_sha256":"wrong"})
            st.restart_service=Mock()
            st.set_config=Mock()
            with self.assertRaisesRegex(ValueError,"did not validate this exact"):
                st.apply("native-fallback","ali")
            st.set_config.assert_not_called()
            st.restart_service.assert_not_called()

    def test_profile_refuses_unknown(self):
        n=fixture()
        n["plugins"]=[x for x in n["plugins"] if x["tag"]!="fallback"]
        with self.assertRaises(ValueError):
            rules.build_profile(n,{k:"/tmp/"+k for k in rules.KINDS},"domestic-default")
    def test_seed_update_rollback_and_atomic_generation(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            catalog=root/"catalog.json"
            catalog.write_text(json.dumps([{"id":"seed","name":"seed","kind":"domestic","format":"mosdns",
                                            "enabled":True,"min_rules":1,"seed":["domain:a.example.com"]}]))
            st=rules.Store(root/"state",catalog)
            self.assertTrue(st.update_one(st.get("seed")))
            original=st.file("seed").read_bytes()
            st.get("seed")["seed"]=["invalid"]
            self.assertFalse(st.update_one(st.get("seed")))
            self.assertEqual(st.file("seed").read_bytes(),original)
            st.get("seed")["seed"]=["domain:b.example.com"]
            self.assertTrue(st.update_one(st.get("seed")))
            st.rollback("seed")
            self.assertEqual(st.file("seed").read_bytes(),original)
            gen=st.generate()
            self.assertEqual(gen["counts"]["domestic"],1)
            self.assertEqual(Path(gen["paths"]["domestic"]).read_bytes(),original)

if __name__=="__main__":
    unittest.main()
