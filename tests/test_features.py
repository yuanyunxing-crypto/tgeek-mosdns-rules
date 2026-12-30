import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_rules import rules, fixture, plugin


class Features(unittest.TestCase):
    def config(self):
        n=fixture()
        n["plugins"].append(plugin("adlist",{"files":["/var/mosdns/disable-ads.txt"]},"adblock_set"))
        tags={p["tag"]:p for p in n["plugins"]}
        tags["query_is_reject_domain"]["args"]=[
            {"matches":"qname $blocklist","exec":"black_hole 0.0.0.0 ::"},
            {"matches":"qname $adlist","exec":"black_hole 0.0.0.0 ::"},
            {"matches":"has_resp","exec":"accept"},
            {"matches":"qname $blocklist","exec":"reject 3"},
            {"matches":"qname $adlist","exec":"reject 3"},
            {"matches":"qtype 65","exec":"reject 3"},
        ]
        return n

    def build(self, f):
        native=self.config()
        before=json.dumps(native,sort_keys=True)
        p=rules.build_profile(native,{k:"/tmp/"+k for k in rules.ROUTE_KINDS},"native-fallback","native",f)
        self.assertEqual(json.dumps(native,sort_keys=True),before)
        return {x["tag"]:x for x in p["plugins"]}

    def test_ads_off_preserves_baseline_and_routes(self):
        tags=self.build({"ads_enabled":False})
        self.assertNotIn("tgeek_rules_ads",tags)
        seq=tags["main_sequence"]["args"]
        self.assertNotIn("$query_is_tgeek_ads_domain",[x["exec"] for x in seq])
        self.assertIn({"matches":"qname $tgeek_rules_foreign","exec":"$forward_remote_upstream"},seq)
        self.assertIn({"matches":"qname $tgeek_rules_domestic","exec":"$forward_local"},seq)
        reject=tags["query_is_reject_domain"]["args"]
        self.assertNotIn("qname $adlist",[x.get("matches") for x in reject])
        self.assertIn({"matches":"qname $blocklist","exec":"reject 3"},reject)
        self.assertIn({"matches":"qtype 65","exec":"reject 3"},reject)

    def test_routing_off_retains_native_apple_and_ads(self):
        tags=self.build({"routing_enabled":False})
        self.assertNotIn("tgeek_rules_domestic",tags)
        seq=tags["main_sequence"]["args"]
        self.assertIn("$query_is_apple_domain",[x["exec"] for x in seq])
        self.assertIn("$query_is_tgeek_ads_domain",[x["exec"] for x in seq])
        self.assertIn("$fallback",[x["exec"] for x in seq])

    def test_exempt_guards_ads_only_and_skips_shared_cache(self):
        tags=self.build({"exempt":"192.168.2.20\n2001:db8::20\n192.168.2.20"})
        seq=tags["main_sequence"]["args"]
        guard="!client_ip 192.168.2.20/32 2001:db8::20/128"
        for row in tags["query_is_reject_domain"]["args"]:
            if isinstance(row.get("matches"),list) and "qname $adlist" in row["matches"]:
                self.assertIn(guard,row["matches"])
        self.assertIn({"matches":"qname $blocklist","exec":"reject 3"},tags["query_is_reject_domain"]["args"])
        self.assertIn(guard,next(x["matches"] for x in seq if x["exec"]=="$query_is_tgeek_ads_domain"))
        cache=next(x for x in seq if x["exec"]=="$lazy_cache")
        self.assertIn("!qname $tgeek_rules_ads",cache["matches"])
        self.assertIn("!qname $adlist",cache["matches"])
        self.assertFalse(any("client_ip" in str(x.get("matches")) for x in seq if x["exec"]=="$forward_remote_upstream"))

    def test_invalid_and_loopback_addresses_refused(self):
        for bad in ("192.168.2.20/24","0.0.0.0/0","::/0","127.0.0.1","::1","::ffff:127.0.0.1","a;echo", "224.0.0.1"):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                rules.validate_features({"exempt":bad})
        with self.assertRaises(ValueError):
            rules.validate_features({"ads_enabled":"false"})

    def test_disabled_ads_missing_does_not_hold_routing(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            catalog=root/"catalog.json"
            catalog.write_text(json.dumps([
                {"id":"cn","name":"cn","kind":"domestic","format":"mosdns","enabled":True,
                 "min_rules":1,"seed":["domain:cn.example.com"]},
                {"id":"ads","name":"ads","kind":"ads","format":"mosdns","enabled":True,
                 "min_rules":1,"url":"https://example.com/ads"}]))
            st=rules.Store(root/"state",catalog)
            self.assertEqual(st.generate()["missing_enabled"],["ads"])
            saved={**rules.FEATURE_DEFAULTS,"ads_enabled":False}
            gen=st.set_features(saved)
            self.assertEqual(gen["missing_enabled"],[])
            self.assertEqual(gen["suppressed_enabled"],["ads"])
            self.assertEqual(gen["counts"]["domestic"],1)
            self.assertEqual(gen["counts"]["ads"],0)
            self.assertTrue(st.get("ads")["enabled"])
            gen2=st.set_features({**saved,"exempt":"192.168.2.20"})
            self.assertNotEqual(gen["id"],gen2["id"])
            self.assertEqual(st.features()["exempt"],["192.168.2.20/32"])
            st.update_one=Mock(return_value=True)
            st.update("all")
            st.update_one.assert_called_once_with(st.get("cn"))
            self.assertEqual(st.set_features(rules.FEATURE_DEFAULTS)["missing_enabled"],["ads"])

    def test_supported_native_off_empty_file(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            n=self.config()
            empty=root/"disable-ads.txt"
            empty.write_text("")
            next(p for p in n["plugins"] if p["tag"]=="adlist")["args"]["files"]=[str(empty)]
            (root/"snapshot").mkdir()
            stable,manifest=rules.snapshot_native_inputs(n,root/"snapshot")
            self.assertEqual(manifest[0]["size"],0)
            p=rules.build_profile(stable,{k:str(root/k) for k in rules.ROUTE_KINDS},"native-fallback",
                                  features={"ads_enabled":False})
            self.assertIn("tgeek_rules_domestic",[x["tag"] for x in p["plugins"]])

    def test_feature_validation_failure_does_not_write(self):
        with tempfile.TemporaryDirectory() as td:
            st=rules.Store(Path(td),Path(td)/"missing.json")
            with self.assertRaises(ValueError):
                st.set_features({"ads_enabled":False})
            self.assertFalse((Path(td)/"features.json").exists())


    def test_native_ads_absent_routes_and_empty_ads(self):
        native=self.config()
        native["plugins"]=[p for p in native["plugins"] if p["tag"]!="adlist"]
        for p in native["plugins"]:
            if p["type"]=="sequence":
                p["args"]=[r for r in p["args"] if r.get("matches") not in ("qname $adlist",)]
        paths={k:"/tmp/"+k for k in rules.ROUTE_KINDS if k!="ads"}
        conf=rules.build_profile(native,paths,"native-fallback",features={"ads_enabled":False})
        tags={x["tag"]:x for x in conf["plugins"]}
        self.assertNotIn("adlist",tags)
        self.assertNotIn("tgeek_rules_ads",tags)
        self.assertTrue(rules.profile_probe_name(conf))
        self.assertIn("$forward_remote_upstream",[r["exec"] for r in tags["main_sequence"]["args"]])
        self.assertNotIn("!qname $adlist",json.dumps(tags["main_sequence"]))

    def test_profile_identity_changes_with_rules_and_only_when_ads_off(self):
        a=self.build({"ads_enabled":False})
        name=rules.profile_probe_name({"plugins":list(a.values())})
        self.assertRegex(name,r"^tgeek-health-[0-9a-f]{24}\.invalid$")
        b=self.build({"ads_enabled":True})
        self.assertEqual(rules.profile_probe_name({"plugins":list(b.values())}),"")
        c=self.build({"ads_enabled":False,"routing_enabled":False})
        self.assertNotEqual(rules.profile_probe_name({"plugins":list(c.values())}),name)

    def test_apply_feature_job_persists_exact_settings(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            st=rules.Store(root,root/"catalog.json")
            f={**rules.FEATURE_DEFAULTS,"ads_enabled":False}
            with patch.object(rules.subprocess,"Popen",return_value=Mock(pid=999999)) as proc:
                st.queue_job("apply","native-fallback","native",f)
                proc.assert_called_once()
            self.assertFalse(st.features()["ads_enabled"])
            with self.assertRaises(ValueError):
                st.queue_job("apply","bad","native",rules.FEATURE_DEFAULTS)
            self.assertFalse(st.features()["ads_enabled"])

    def test_coverage_uses_exact_and_suffix_rules_not_live_claim(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            catalog=root/"catalog.json"
            catalog.write_text(json.dumps([{"id":"youtube-full","kind":"ads","enabled":True,"name":"yt","format":"mosdns"}]))
            st=rules.Store(root/"state",catalog)
            path=st.file("youtube-full")
            path.parent.mkdir()
            path.write_text("domain:ads.example.com\nfull:video.example.com\n")
            g="a"*20
            active=st.root/"generated"/g/"ads.txt"
            active.parent.mkdir(parents=True)
            active.write_text("domain:ads.example.com\n")
            st.integration_status=Mock(return_value={"active":True,"config_verified":True,"native_snapshot_ok":True,
                "runtime_verified":True,"generation":g,"features":{"ads_enabled":True}})
            rows=st.domain_coverage("a.ads.example.com\nvideo.example.com\na.video.example.com")["domains"]
            self.assertTrue(rows[0]["active"])
            self.assertFalse(rows[1]["active"])
            self.assertEqual(rows[1]["sources"][0]["matches"],["full:video.example.com"])
            self.assertFalse(rows[2]["sources"])
            st.integration_status=Mock(return_value={"active":False})
            self.assertIsNone(st.domain_coverage("ads.example.com")["domains"][0]["active"])
            with self.assertRaises(ValueError):
                st.domain_coverage("https://example.com")

    def test_live_health_zero_counter_identity_and_dual_stack(self):
        for ads,identity,expected in ((False,True,True),(False,False,False),(True,True,False)):
            with self.subTest(ads=ads,identity=identity), tempfile.TemporaryDirectory() as td:
                root=Path(td)
                st=rules.Store(root,root/"catalog.json")
                tags=self.build({"ads_enabled":ads})
                conf={"api":{"http":"127.0.0.1:9091"},"plugins":list(tags.values())}
                for p in conf["plugins"]:
                    if p["type"] in ("udp_server","tcp_server"):
                        p["args"]["listen"]="[::]:53"
                target=root/"managed"/"candidate.json"
                target.parent.mkdir()
                target.write_text(json.dumps(conf))
                st.running_config=Mock(return_value=[42])
                zeros={"total":0,"ads":0,"domestic":0,"foreign":0}
                def query(port,name,real=True,tcp=False,server="127.0.0.1"):
                    if name.startswith("tgeek-health-"):
                        return [rules.HEALTH_PROBE_IP] if identity and server=="::1" else []
                    return ["8.8.8.8"]
                with patch.object(rules,"read_metrics",return_value=zeros),patch.object(rules,"dns_sample",side_effect=query),patch.object(rules.time,"sleep"):
                    if expected:
                        health=st.live_health(target,53)
                        self.assertTrue(health["udp"] and health["tcp"] and health["profile_identity_verified"])
                        self.assertFalse(health["statistics_verified"])
                        self.assertEqual(health["probes"]["udp"]["address"],"::1")
                        self.assertEqual(health["probes"]["tcp"]["proof"],"profile_identity")
                        self.assertNotIn("counters",health)
                    else:
                        with self.assertRaisesRegex(ValueError,"Runtime DNS health check failed"):
                            st.live_health(target,53)

    def test_redirect_diagnostics_read_only_and_exact_port(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            st=rules.Store(root,root/"catalog.json")
            conf=self.config()
            conf["api"]={"http":"127.0.0.1:9091"}
            for plugin in conf["plugins"]:
                if plugin["type"] in ("udp_server","tcp_server"):
                    plugin["args"]["listen"]="[::]:53"
            target=root/"candidate.json"
            target.write_text(json.dumps(conf))
            st.running_config=Mock(return_value=[22414])
            nft="""table inet nikki {
 chain output {
  meta l4proto { tcp, udp } th dport 53 counter packets 351 bytes 26692 redirect to :1053
  th dport 5353 counter packets 1 bytes 42 redirect to :1053
  th dport 53 counter packets 2 bytes 42 redirect to :53
  th dport 53 counter packets 612 bytes 36438 return
 }
 chain prerouting {
  meta l4proto { tcp, udp } th dport 53 counter packets 191046 bytes 15621311 redirect to :1053
 }
}
"""
            sockets="""tcp 0 0 :::53 :::* LISTEN 22414/mosdns
udp 0 0 :::1053 :::* 4950/mihomo
tcp 0 0 127.0.0.1:9091 0.0.0.0:* LISTEN 22414/mosdns
udp 0 0 0.0.0.0:67 0.0.0.0:* 21952/dnsmasq
"""
            with patch.object(rules.subprocess,"run",side_effect=[Mock(stdout=nft),Mock(stdout=sockets)]) as call,patch.object(rules,"read_metrics",return_value={"total":0}):
                report=st.listener_diagnostics(target)
            self.assertEqual(report["redirect_hints"],[
                {"table":"inet nikki","chain":"output","from":53,"to":1053,"packets":351},
                {"table":"inet nikki","chain":"prerouting","from":53,"to":1053,"packets":191046},
            ])
            self.assertEqual([x["expected_process"] for x in report["sockets"]],[True,False,True])
            self.assertEqual([x.args[0] for x in call.call_args_list],[["nft","-a","list","ruleset"],["netstat","-lnptu"]])
            self.assertEqual(json.loads(target.read_text()),conf)

    def test_listener_addresses_and_dig_config_ignore(self):
        conf={"plugins":[{"type":"tcp_server","args":{"listen":"[::]:53"}},{"type":"udp_server","args":{"listen":"0.0.0.0:53"}}]}
        self.assertEqual(rules.listener_addresses(conf,"tcp"),["::1","127.0.0.1"])
        self.assertEqual(rules.listener_addresses(conf,"udp"),["127.0.0.1","::1"])
        with patch.object(rules.subprocess,"run",return_value=Mock(returncode=0,stdout="8.8.8.8\n")) as call:
            self.assertEqual(rules.dns_sample(53,"www.baidu.com",server="::1"),["8.8.8.8"])
            cmd=call.call_args.args[0]
            self.assertEqual(cmd[:3],["dig","-r","@::1"])
            self.assertIn("+notcp",cmd)
            self.assertIn("+ignore",cmd)

    def test_feature_action_false_saved_and_acknowledged_without_generation(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            st=rules.Store(root,root/"catalog.json")
            st.generate=Mock(side_effect=AssertionError("save must not generate"))
            f={**rules.FEATURE_DEFAULTS,"ads_enabled":False}
            payload=json.dumps({"action":"save","settings":f,"policy":"native-fallback","upstream":"native"})
            response=st.feature_action(payload)
            self.assertIs(response["saved_features"]["ads_enabled"],False)
            self.assertIs(json.loads((root/"features.json").read_text())["ads_enabled"],False)
            st.generate.assert_not_called()
            with self.assertRaises(ValueError):
                st.feature_action(payload.replace('"ads_enabled": false','"ads_enabled": "false"'))
            with self.assertRaises(ValueError):
                st.feature_action(payload.replace(', "ads_enabled": false',''))
            self.assertFalse(st.features()["ads_enabled"])

    def test_feature_action_apply_and_queued_worker_checks_exact_settings(self):
        import os
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            st=rules.Store(root,root/"catalog.json")
            f={**rules.FEATURE_DEFAULTS,"ads_enabled":False,"exempt":"192.168.2.20"}
            payload=json.dumps({"action":"apply","settings":f,"policy":"native-fallback","upstream":"native"})
            with patch.object(rules.subprocess,"Popen",return_value=Mock(pid=os.getpid())) as proc:
                response=st.feature_action(payload)
                proc.assert_called_once()
            self.assertIs(response["saved_features"]["ads_enabled"],False)
            self.assertEqual(response["job"]["requested_features"],st.features())
            st.apply=Mock(return_value={"runtime_verified":True})
            st.queued_apply("native-fallback","native")
            st.apply.assert_called_once()
            st.persist_features({**rules.FEATURE_DEFAULTS,"ads_enabled":True})
            with self.assertRaisesRegex(ValueError,"changed after request"):
                st.queued_apply("native-fallback","native")
            st.apply.assert_called_once()

    def test_feature_rpc_signature_acl(self):
        import subprocess
        from test_rules import ROOT
        signature=json.loads(subprocess.check_output(["sh",str(ROOT/"root/usr/libexec/rpcd/tgeek-mosdns-rules"),"list"]))
        self.assertEqual(signature["feature_action"],{"payload":"string"})
        acl=json.loads((ROOT/"root/usr/share/rpcd/acl.d/luci-app-tgeek-mosdns-rules.json").read_text())
        self.assertIn("feature_action",acl["luci-app-tgeek-mosdns-rules"]["write"]["ubus"]["tgeek-mosdns-rules"])
