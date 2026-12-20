"""Download paths, authentication isolation, old data and accurate application state."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from test_rules import rules

PUBLIC="https://raw.githubusercontent.com/Example/Rules/main/list.txt"
PRIVATE="https://raw.githubusercontent.com/Example/Private/refs/heads/main/domains.list"
TOKEN="github_pat_"+("a"*40)
def source(ident,url=PUBLIC,enabled=True):
    return {"id":ident,"name":ident,"kind":"domestic","format":"plain","url":url,"enabled":enabled,"min_rules":1}

class Downloads(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        cat=self.root/"catalog.json"; cat.write_text("[]")
        self.st=rules.Store(self.root/"state",cat)
        self.st.sources=[source("a"),source("b",PRIVATE,False)]
        self.calls=[]
        self.code=0;self.http="200 000";self.err="";self.payload=b"example.com\n"
    def curl(self,args,**kwargs):
        self.calls.append((args,kwargs))
        Path(args[args.index("-o")+1]).write_bytes(self.payload)
        return subprocess.CompletedProcess(args,self.code,self.http,self.err)
    def do_update(self,ident="a"):
        with patch.object(rules.subprocess,"run",side_effect=self.curl):
            return self.st.update_one(self.st.get(ident))
    def test_direct_tiny_curl_no_compression_no_inherited_proxy(self):
        with patch.dict(os.environ,{"https_proxy":"http://bad.example:9999","ALL_PROXY":"http://bad","NO_PROXY":""}):
            self.assertTrue(self.do_update())
        args,kw=self.calls[-1]
        self.assertEqual(args[:2],["curl","-q"])
        self.assertNotIn("--compressed",args)
        self.assertEqual(args[args.index("--noproxy")+1],"*")
        self.assertFalse(any(k.lower().endswith("_proxy") for k in kw["env"]))
        self.assertEqual(self.st.state["a"]["download"]["http_code"],200)
    def test_proxy_407_and_authenticated_local_proxy(self):
        self.st.set_download("proxy","http://127.0.0.1:7890","https://gh-proxy.com/")
        self.code=22;self.http="000 407"
        self.assertFalse(self.do_update())
        self.assertIn("407",self.st.state["a"]["error"])
        self.st.set_proxy_auth("admin","a:b c")
        self.code=0;self.http="200 200"
        self.assertTrue(self.do_update())
        args,kw=self.calls[-1]
        self.assertIn("proxy-user",kw["input"])
        self.assertNotIn("a:b c"," ".join(args))
        self.assertNotIn("a:b c",str(self.st.download_status()))
        self.st.set_download("proxy","http://127.0.0.1:7891","https://gh-proxy.com/")
        self.assertTrue(self.do_update())
        self.assertNotIn("proxy-user",self.calls[-1][1]["input"])
        with self.assertRaises(ValueError):
            self.st.set_download("proxy","http://192.168.1.1:7890","https://gh-proxy.com/")
    def test_mirror_public_only_and_private_token_direct_api(self):
        self.st.set_download("mirror","http://127.0.0.1:7890","https://gh-proxy.com/")
        self.assertTrue(self.do_update())
        self.assertEqual(self.calls[-1][0][-1],"https://gh-proxy.com/"+PUBLIC)
        self.st.set_github_token("Example/Private",TOKEN)
        self.assertTrue(self.do_update("b"))
        args,kw=self.calls[-1]
        self.assertEqual(args[-1],"https://api.github.com/repos/Example/Private/contents/domains.list?ref=main")
        self.assertNotIn("--location",args)
        self.assertNotIn(TOKEN," ".join(args))
        self.assertIn(TOKEN,kw["input"])
        self.assertEqual((self.st.root/"download-credentials.json").stat().st_mode & 0o777,0o600)
        self.assertNotIn(TOKEN,str(self.st.download_status()))
        self.assertNotIn(TOKEN,(self.st.root/"state.json").read_text())
        self.assertTrue(self.do_update("a"))
        self.assertNotIn(TOKEN,self.calls[-1][1]["input"])
        self.assertEqual(self.calls[-1][0][-1],"https://gh-proxy.com/"+PUBLIC)
        s=self.st.get("a");s["url"]="https://example.org/rules?access=secret"
        self.assertTrue(self.do_update())
        self.assertEqual(self.calls[-1][0][-1],s["url"])
        self.assertNotIn(TOKEN,self.calls[-1][1]["input"])
    def test_private_redirect_rejected_and_tls_report(self):
        self.st.set_github_token("Example/Private",TOKEN)
        self.http="302 000"
        self.assertFalse(self.do_update("b"))
        self.assertIn("302",self.st.state["b"]["error"])
        self.code=35; self.http="000 000";self.err="SSL - returned (-0x7280) "+TOKEN
        self.assertFalse(self.do_update())
        self.assertIn("TLS 握手",self.st.state["a"]["error"])
        self.assertIn("0x7280",self.st.state["a"]["error"])
        self.assertNotIn(TOKEN,self.st.state["a"]["error"])
    def test_probe_does_not_write_subscriptions_or_apply(self):
        with patch.object(rules.subprocess,"run",side_effect=self.curl):
            result=self.st.probe_download("a")
        self.assertTrue(result["ok"])
        self.assertFalse(self.st.file("a").exists())
        self.assertFalse((self.st.root/"generation.json").exists())
    def test_failed_source_retains_export_and_separate_summary(self):
        self.assertTrue(self.do_update())
        old=self.st.generate()
        export=(self.st.root/"export"/"domestic.txt").read_text()
        self.st.get("b")["enabled"]=True
        self.code=22; self.http="404 000"
        with patch.object(rules.subprocess,"run",side_effect=self.curl):
            result=self.st.update()
        self.assertEqual(result["download_status"],"failed")
        self.assertEqual(result["application"]["state"],"blocked")
        self.assertEqual(result["generation"]["missing_enabled"],["b"])
        self.assertFalse(result["generation"]["export_updated"])
        self.assertEqual((self.st.root/"export"/"domestic.txt").read_text(),export)
        self.assertEqual(self.st.file("a").read_text(),"domain:example.com\n")
    def test_metadata_changes_not_stale_and_identical_aggregate(self):
        self.assertTrue(self.do_update())
        gen=self.st.generate()
        live=dict(gen["sources"]["a"],duplicates=123,conflicts=5)
        active={"active":True,"config_verified":True,"native_snapshot_ok":True,
                "generation":"older","sources":{"a":live}}
        with patch.object(self.st,"integration_status",return_value=active),patch.object(self.st,"live_statistics",return_value={}):
            a=self.st.status()["sources"][0]
            self.assertEqual(a["live_state"],"loaded")
        active["generation"]=gen["id"];active["sources"]={}
        with patch.object(self.st,"integration_status",return_value=active),patch.object(self.st,"live_statistics",return_value={}):
            self.assertEqual(self.st.status()["sources"][0]["live_state"],"loaded")
    def test_legacy_enabled_source_survives_migration(self):
        cat=Path(__file__).parents[1]/"root/usr/share/tgeek-mosdns-rules/sources.json"
        self.assertEqual(len(rules.readjson(cat)),10)
        rules.writejson(self.st.cfg,[source("personal-openai",PRIVATE)])
        st=rules.Store(self.st.root,cat)
        self.assertTrue(st.get("personal-openai")["enabled"])
        self.assertTrue(all(not s["enabled"] for s in st.sources if s["id"]!="personal-openai"))
        with patch.object(st,"integration_status",return_value={}),patch.object(st,"live_statistics",return_value={}):
            self.assertTrue(st.status()["sources"][0]["legacy"])
