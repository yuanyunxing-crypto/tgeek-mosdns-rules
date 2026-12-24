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
    def test_protection_opt_out_keeps_explicit_exceptions(self):
        raw="full:manifest.googlevideo.com\nfull:ads.example.com\n@@||ads.example.com^\n"
        rows,stats=rules.parse(raw,"auto","ads",False)
        self.assertEqual(rows,["full:manifest.googlevideo.com"])
        self.assertEqual(stats["protected_filtered"],0)
        self.assertEqual(stats["excluded"],1)
        rows,stats=rules.parse(raw,"auto","ads")
        self.assertEqual(rows,[])
        self.assertEqual(stats["protected_filtered"],1)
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
        self.assertLess(commands.index("$query_is_tgeek_ads_domain"),commands.index("$lazy_cache"))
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
                    self.assertEqual(st.application_progress()["state"],"error")
                    self.assertEqual(st.application_progress()["failed_stage"],"rollback")
                else:
                    result=st.apply("native-fallback","ali")
                    self.assertTrue(result["active"])
                    self.assertTrue(result["config_verified"])
                    self.assertNotEqual(current[0],str(native))
                    self.assertEqual(st.restart_service.call_count,1)
                    self.assertTrue(result["runtime_verified"])
                    st.live_health=Mock(return_value=health)
                    st.test_profile=Mock(side_effect=AssertionError("Identical profile should not launch isolated resolver"))
                    again=st.apply("native-fallback","ali")
                    self.assertTrue(again["unchanged"])
                    self.assertEqual(st.restart_service.call_count,1)
                    self.assertEqual(st.application_progress()["stage"],"unchanged")
                    self.assertEqual(st.application_progress()["state"],"done")
                    saved=rules.readjson(st.root/"integration.json")
                    for phase in ("activating","restoring","rollback_failed"):
                        rules.writejson(st.root/"integration.json",{**saved,"phase":phase})
                        self.assertFalse(st.integration_status()["active"])
                        self.assertFalse(st.integration_status()["runtime_verified"])
                    rules.writejson(st.root/"integration.json",saved)
                    st.running_config=lambda path:[43] if str(path)==current[0] else []
                    self.assertTrue(st.integration_status()["active"])
                    self.assertFalse(st.integration_status()["runtime_verified"])
                    st.running_config=lambda path:[42] if str(path)==current[0] else []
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

    def test_snapshot_survives_native_restart_and_reapply(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            var=root/"var"/"mosdns"; var.mkdir(parents=True)
            etc=root/"etc"/"mosdns"/"rule"; etc.mkdir(parents=True)
            native=root/"native.json"
            catalog=root/"catalog.json"; catalog.write_text("[]")
            sources=[
                ("geosite_apple","domain_set",var/"geosite_apple.txt","domain:apple.com\n"),
                ("geosite_cn","domain_set",var/"geosite_cn.txt","domain:baidu.com\n"),
                ("geoip_cn","ip_set",var/"geoip_cn.txt","180.0.0.0/8\n"),
                ("adlist","adblock_set",var/"geosite_category-ads-all.txt","domain:ads.example.com\n"),
                ("hosts","hosts",etc/"hosts.txt",""),
                ("redirect","redirect",etc/"redirect.txt",""),
            ]
            conf=fixture()
            for tag,kind,src,data in sources:
                src.write_text(data)
                conf["plugins"].append(plugin(tag,{"files":[str(src)]},kind))
            native.write_text(json.dumps(conf))
            st=rules.Store(root/"state",catalog,native)
            st.check_activation_support=Mock()
            st.clean_uci=Mock()
            st.uci_fingerprint=Mock(return_value="same")
            current=[str(native)]
            st.current_config=lambda:current[0]
            st.running_config=lambda path:[42] if str(path)==current[0] else []
            st.set_config=lambda path:current.__setitem__(0,str(path))
            def fake_test():
                raw=(st.root/"preview-profile.json").read_bytes()
                info=rules.readjson(st.root/"preview.json")
                self.assertTrue(rules.verify_native_snapshot(st.root,info["native_snapshot"]))
                return {"ok":True,"profile_sha256":hashlib.sha256(raw).hexdigest()}
            st.test_profile=fake_test
            def restart():
                # Reproduce JaminHome: stock custom-mode startup removes
                # temporary /var/mosdns rule input files.
                if current[0]!=str(native):
                    for file in var.iterdir():
                        file.unlink()
            st.restart_service=restart
            def health(path,port,*args,**kwargs):
                p=json.loads(Path(path).read_text())
                tags={x["tag"]:x for x in p["plugins"]}
                for tag,kind,src,data in sources:
                    snapshot=Path(tags[tag]["args"]["files"][0])
                    self.assertTrue(snapshot.is_file())
                    self.assertIn(str(st.root/"native-data"),str(snapshot))
                    self.assertEqual(snapshot.read_text(),data)
                return {"pids":[42],"udp":True,"tcp":True}
            st.live_health=health
            active=st.apply("native-fallback","ali")
            self.assertTrue(active["active"])
            self.assertTrue(active["native_snapshot_ok"])
            self.assertEqual(active["native_snapshot_files"],len(sources))
            self.assertFalse((var/"geosite_apple.txt").exists())
            active2=st.apply("native-fallback","tencent")
            self.assertTrue(active2["active"])
            self.assertEqual(active2["native_snapshot"],active["native_snapshot"])
            self.assertEqual(active2["upstream"],"tencent")
            # Corruption is refused before configuration switch.
            snapshot=Path(active2["native_snapshot"][0]["path"])
            raw=snapshot.read_bytes()
            snapshot.write_bytes(bytes([raw[0]^1])+raw[1:])
            previous=current[0]
            with self.assertRaisesRegex(ValueError,"checksum mismatch"):
                st.apply("native-fallback","ali")
            self.assertEqual(current[0],previous)

    def test_metrics_exact_labels_and_absent_not_zero(self):
        raw="\n".join('mosdns_metrics_collector_query_total{name="%s"} %s'%(name, i+3)
            for i,name in enumerate(rules.METRIC_NAMES))
        raw=raw.replace('name="tgeek_total"} 3','name="tgeek_total"} 20')
        self.assertEqual(rules.parse_metrics(raw),{"total":20,"ads":4,"domestic":5,"foreign":6})
        with self.assertRaisesRegex(ValueError,"missing"):
            rules.parse_metrics(raw.splitlines()[0])
        with self.assertRaisesRegex(ValueError,"Inconsistent"):
            rules.parse_metrics(raw.replace('name="tgeek_total"} 20','name="tgeek_total"} 1'))

    def test_ad_probe_skips_native_shadowed_first_sample(self):
        counters={"total":2,"ads":0,"domestic":0,"foreign":0}
        def read(conf): return dict(counters)
        def query(port,name,real=False):
            counters["total"]+=1
            if name=="tgeek.example.com": counters["ads"]+=1
            return ["0.0.0.0"]
        with patch.object(rules,"read_metrics",side_effect=read),patch.object(rules,"dns_sample",side_effect=query),patch.object(rules.time,"sleep"):
            proof=rules.probe_ad_samples({},5335,["native.example.com","tgeek.example.com"])
        self.assertEqual(proof["ads_sample"],"tgeek.example.com")
        self.assertEqual(proof["ad_attribution"],"counter_observed")
        self.assertEqual(proof["ad_probe_attempts"],2)
        self.assertEqual(proof["ad_sample_delta"]["ads"],1)

    def test_ad_probe_blackhole_without_tgeek_hit_is_explicit(self):
        # Reproduce OpenWrt v5.3.4-r15 report: total +1, ads still zero.
        counters={"total":2,"ads":0,"domestic":0,"foreign":0}
        def read(conf): return dict(counters)
        def query(port,name,real=False):
            counters["total"]+=1
            return ["0.0.0.0"]
        with patch.object(rules,"read_metrics",side_effect=read),patch.object(rules,"dns_sample",side_effect=query),patch.object(rules.time,"sleep"):
            proof=rules.probe_ad_samples({},5335,["native.example.com"])
        self.assertEqual(proof["counters"],{"total":3,"ads":0,"domestic":0,"foreign":0})
        self.assertEqual(proof["ad_attribution"],"unconfirmed")
        self.assertIn("did not increase",proof["ad_warning"])

    def test_ad_probe_rejects_no_blackhole_or_no_query_counter(self):
        for answer,increment in ((["8.8.8.8"],1),(["0.0.0.0"],0)):
            with self.subTest(answer=answer,increment=increment):
                counters={"total":2,"ads":0,"domestic":0,"foreign":0}
                def query(port,name,real=False):
                    counters["total"]+=increment
                    return answer
                with patch.object(rules,"read_metrics",side_effect=lambda c:dict(counters)),patch.object(rules,"dns_sample",side_effect=query),patch.object(rules.time,"sleep"):
                    with self.assertRaisesRegex(ValueError,"blackhole or total-counter"):
                        rules.probe_ad_samples({},5335,["native.example.com"])

    def test_delayed_ad_counter_and_counter_reset(self):
        before={"total":2,"ads":0,"domestic":0,"foreign":0}
        later={**before,"total":3,"ads":1}
        with patch.object(rules,"read_metrics",side_effect=[{**before,"total":3},later]),patch.object(rules.time,"sleep"):
            after,delta=rules.await_metric_delta({},before,total=1,ads=1)
        self.assertEqual(after,later)
        self.assertEqual(delta["ads"],1)
        with self.assertRaisesRegex(ValueError,"reset"):
            rules.metric_delta(before,{**before,"total":0})

    def test_configuration_follow_native_save_and_persistent_rule_edit(self):
        for mode in ("native-save","managed-uci","native-rule-edit","custom","disabled","stopped","failure","manual-restore"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                root=Path(td)
                catalog=root/"catalog.json"; catalog.write_text("[]")
                native=root/"native.json"; native.write_text(json.dumps(fixture()))
                st=rules.Store(root/"state",catalog,native)
                active_path=str(st.root/"managed"/"profile.json")
                rules.writejson(st.root/"integration.json",{"phase":"active","active_path":active_path,
                    "policy":"native-fallback","upstream":"ali","native_uci_sha256":"old",
                    "native_inputs_signature":"files-old","native_snapshot":[]})
                st.set_follow(True)
                current=[str(native) if mode in ("native-save","failure","manual-restore") else active_path]
                if mode=="custom":
                    current[0]="/etc/mosdns/config_custom.yaml"
                st.current_config=lambda:current[0]
                st.enabled=lambda:mode!="disabled"
                st.clean_uci=Mock()
                st.running_config=lambda p:[] if mode=="stopped" else [42]
                st.uci_fingerprint=lambda:"new" if mode in ("native-save","managed-uci") else "old"
                st.native_input_signature=lambda *a:"files-new" if mode=="native-rule-edit" else "files-old"
                def restore(disarm=True):
                    self.assertFalse(disarm)
                    current[0]=str(native)
                st.restore_native=Mock(side_effect=restore)
                st.apply=Mock(side_effect=ValueError("validation failed") if mode=="failure" else None)
                if mode=="manual-restore":
                    st.set_follow(False,reason="restore")
                candidate=st.reconcile_candidate()
                if mode in ("custom","disabled","stopped","manual-restore"):
                    self.assertIsNone(candidate)
                    st.apply.assert_not_called()
                    continue
                self.assertIsNotNone(candidate)
                self.assertEqual(st.reconcile(candidate),mode!="failure")
                st.apply.assert_called_once_with("native-fallback","ali",follow_update=True)
                if mode in ("managed-uci","native-rule-edit"):
                    st.restore_native.assert_called_once_with(disarm=False)
                else:
                    st.restore_native.assert_not_called()
                if mode=="failure":
                    self.assertFalse(rules.readjson(st.root/"follow.json")["enabled"])
                    self.assertIsNone(st.reconcile_candidate())

    def test_follow_rechecks_changes_before_switch(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); catalog=root/"catalog.json";catalog.write_text("[]")
            st=rules.Store(root/"state",catalog,root/"native.json")
            st.reconcile_candidate=Mock(return_value={"key":"new"})
            st.apply=Mock()
            self.assertFalse(st.reconcile({"key":"old"}))
            st.apply.assert_not_called()

    def test_missing_native_data_refuses_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            native=fixture()
            native["plugins"].append(plugin("geosite_apple",{"files":[str(root/"missing.txt")]},"domain_set"))
            with self.assertRaisesRegex(ValueError,"Native rule source missing before apply"):
                rules.snapshot_native_inputs(native,root)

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
