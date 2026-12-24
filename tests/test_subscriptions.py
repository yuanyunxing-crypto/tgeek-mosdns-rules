"""Subscription center migration, format conversion and conflicts."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_rules import rules, fixture

META="https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/"

class Subscriptions(unittest.TestCase):
    def test_catalog_migration_keeps_user_choices(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            catalog=Path(__file__).resolve().parents[1]/"root/usr/share/tgeek-mosdns-rules/sources.json"
            current=[{"id":"china-list","name":"old","kind":"domestic","enabled":False,
                      "format":"plain","url":"https://example.org/old.txt"},
                     {"id":"chat-gpt","name":"user","kind":"foreign","enabled":True,
                      "format":"auto","url":META+"openai.mrs"}]
            rules.writejson(root/"sources.json",current)
            st=rules.Store(root,catalog)
            self.assertEqual(st.get("china-list"),current[0])
            self.assertEqual(st.get("chat-gpt"),current[1])
            self.assertFalse(st.get("ai-foreign")["enabled"])
            self.assertEqual(st.get("ai-foreign")["kind"],"foreign_auto")
            self.assertTrue(all(not s["enabled"] for s in st.sources if s["id"] not in {"china-list","chat-gpt"}))
            self.assertEqual(rules.readjson(root/"sources.json"),current)

    def test_subscription_protection_switch(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            catalog=root/"catalog.json"; catalog.write_text("[]")
            st=rules.Store(root/"state",catalog)
            source={"id":"video","name":"Video","kind":"ads","format":"auto","enabled":False,"seed":["full:ads.example.com"]+["full:r%d.googlevideo.com"%i for i in range(30)]}
            st.sources=[source]
            self.assertTrue(st.update_one(source))
            self.assertEqual(st.state["video"]["count"],1)
            st.set_protection("video",False)
            self.assertTrue(st.update_one(source))
            self.assertEqual(st.state["video"]["count"],31)
            st.set_protection("video",True)
            self.assertTrue(st.update_one(source))
            self.assertEqual(st.state["video"]["count"],1)
            self.assertFalse(source.get("protection_changed",False))

    def test_mrs_known_text_resolution(self):
        self.assertEqual(rules.text_equivalent(META+"openai.mrs"),META+"openai.list")
        prox="https://gh-proxy.com/github.com/metacubex/meta-rules-dat/raw/refs/heads/meta/geo/geosite/groq.mrs"
        self.assertEqual(rules.text_equivalent(prox),"https://gh-proxy.com/"+META+"groq.list")
        self.assertIsNone(rules.text_equivalent("https://example.org/private.mrs"))
        self.assertIsNone(rules.text_equivalent(META.replace("geosite","geoip")+"cn.mrs"))

    def test_update_existing_mrs_url_and_error_retains_previous(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            catalog=root/"catalog.json"; catalog.write_text("[]")
            st=rules.Store(root/"state",catalog)
            source={"id":"chat-gpt","name":"ChatGPT","kind":"foreign","format":"auto",
                    "url":META+"openai.mrs","enabled":False}
            st.sources=[source]
            payload=[b"+.openai.com\nchatgpt.com\n"]
            def download(args,**kwargs):
                self.assertEqual(args[-1],META+"openai.list")
                Path(args[args.index("-o")+1]).write_bytes(payload[0])
                return subprocess.CompletedProcess(args,0,"200 000","")
            with patch.object(rules.subprocess,"run",side_effect=download):
                self.assertTrue(st.update_one(source))
                self.assertEqual(st.file("chat-gpt").read_text(),"domain:openai.com\nfull:chatgpt.com\n")
                self.assertEqual(st.state["chat-gpt"]["effective_url"],META+"openai.list")
                payload[0]=b"\x28\xb5\x2f\xfd\x99"
                with patch.object(rules.shutil,"which",return_value=None):
                    self.assertFalse(st.update_one(source))
                self.assertIn("Zstandard",st.state["chat-gpt"]["error"])
                self.assertEqual(st.state["chat-gpt"]["count"],2)
                self.assertEqual(st.file("chat-gpt").read_text(),"domain:openai.com\nfull:chatgpt.com\n")

    def test_compressed_utf16_and_binary_errors(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"download"
            for raw in (gzip.compress(b"+.example.com\n"),"+.example.com\n".encode("utf-16")):
                path.write_bytes(raw)
                text,fmt=rules.decode_subscription(path,"https://example.org/rules.txt","clash")
                self.assertEqual(rules.parse(text,fmt,"foreign_auto")[0],["domain:example.com"])
            path.write_bytes(b"\xb5\x00\xf4")
            with self.assertRaisesRegex(ValueError,"不是 UTF"):
                rules.decode_subscription(path,"https://example.org/geosite.dat","auto")
            path.write_bytes(b"\x28\xb5\x2f\xfd\x99")
            with patch.object(rules,"find_mihomo",return_value=None):
                with self.assertRaisesRegex(ValueError,"MRS 二进制"):
                    rules.decode_subscription(path,"https://example.org/foo.mrs","mrs")
            path.write_bytes(b"<html>404</html>")
            with self.assertRaisesRegex(ValueError,"网页"):
                rules.decode_subscription(path,"https://example.org/test","auto")

    def test_provider_import_with_skip_and_dedup(self):
        data='''rule-providers:
          fakeipfilter_domain: {<<: *domain, url: "https://example.org/fakeip-filter.mrs"}
          private_domain: {<<: *domain, url: "https://example.org/private.mrs"}
          myip: {<<: *ip, url: "https://example.org/ip.mrs"}
          otherip:
            url: "https://example.org/otherip.mrs"
            behavior: ipcidr
          game-guoneixiazai: {<<: *class, url: "https://example.org/game.list"}
          ai: {<<: *domain, url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.mrs"}
          steam_cn: {<<: *class, url: "https://example.org/steam.list"}
          BanProgramAD:
            type: http
            url: "https://example.org/ad.list"
          geolocation-!cn: {<<: *domain, url: "https://example.org/foreign.mrs"}
          '''
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            cat=root/"catalog.json";cat.write_text("[]")
            st=rules.Store(root/"state",cat)
            r=st.import_sources(data)
            self.assertEqual(len(r["added"]),4)
            self.assertEqual(len(r["skipped"]),5)
            self.assertEqual(st.get("ai")["kind"],"foreign_auto")
            self.assertEqual(st.get("steam_cn")["kind"],"domestic")
            self.assertEqual(st.get("banprogramad")["kind"],"ads")
            self.assertTrue(all(not s["enabled"] for s in st.sources))
            self.assertEqual(len(st.import_sources(data)["added"]),0)
            with self.assertRaises(ValueError):
                st.import_sources('bad: {url: "http://example.org/list"}')
            self.assertEqual(len(st.sources),4)

    def test_generated_overlap_and_dedup(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            cat=root/"catalog.json";cat.write_text("[]")
            st=rules.Store(root/"state",cat)
            for ident,kind,rows in [
                ("d1","domestic",["domain:cdn.example.com","full:same.example.com"]),
                ("d2","domestic",["full:same.example.com"]),
                ("f1","foreign_auto",["domain:example.com","full:cdn.example.com","full:other.net"]),
                ("f2","foreign",["full:override.example.net"])]:
                st.sources.append({"id":ident,"name":ident,"kind":kind,"enabled":True,"format":"mosdns","seed":rows})
            result=st.set_manual("domestic","full:manual.example.net")
            self.assertEqual(result["duplicates"]["domestic"],1)
            self.assertEqual(result["auto_foreign_conflicts"],2)
            self.assertEqual(result["sources"]["f1"]["conflicts"],2)
            self.assertEqual(Path(result["paths"]["domestic_manual"]).read_text(),"full:manual.example.net\n")
            self.assertEqual(result["counts"]["foreign_auto"],3)
            native=fixture()
            conf=rules.build_profile(native,result["paths"],"native-fallback")
            main=next(p["args"] for p in conf["plugins"] if p["tag"]=="main_sequence")
            def pos(k):
                return next(i for i,x in enumerate(main) if x.get("matches")=="qname $tgeek_rules_"+k)
            self.assertLess(pos("domestic_manual"),pos("foreign"))
            self.assertLess(pos("foreign"),pos("domestic"))
            self.assertLess(pos("domestic"),pos("foreign_auto"))
            self.assertGreater(pos("foreign_auto"),next(i for i,x in enumerate(main) if x.get("exec")=="$query_is_local_domain"))

    @unittest.skipUnless(os.environ.get("MIHOMO_TEST_BINARY"),"requires real Mihomo converter in CI")
    def test_real_mrs_roundtrip(self):
        core=os.environ["MIHOMO_TEST_BINARY"]
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            txt=root/"input.txt";txt.write_text("+.example.com\nexact.example.net\n")
            mrs=root/"input.mrs"
            subprocess.run([core,"convert-ruleset","domain","text",str(txt),str(mrs)],check=True,timeout=45)
            self.assertTrue(mrs.read_bytes().startswith(b"\x28\xb5\x2f\xfd"))
            with patch.object(rules,"find_mihomo",return_value=core):
                decoded,fmt=rules.decode_subscription(mrs,"https://example.org/input.mrs","auto")
            self.assertEqual(rules.parse(decoded,fmt,"foreign_auto")[0],["domain:example.com","full:exact.example.net"])
            # IP-CIDR MRS may not be converted as domain, no accidental IP rule.
            txt.write_text("192.0.2.0/24\n")
            ip=root/"ip.mrs"
            subprocess.run([core,"convert-ruleset","ipcidr","text",str(txt),str(ip)],check=True,timeout=45)
            (root/"converted.txt").unlink()
            with patch.object(rules,"find_mihomo",return_value=core):
                with self.assertRaises(ValueError):
                    rules.decode_subscription(ip,"https://example.org/ip.mrs","mrs")
