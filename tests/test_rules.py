import importlib.util
import json
import tempfile
import unittest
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
