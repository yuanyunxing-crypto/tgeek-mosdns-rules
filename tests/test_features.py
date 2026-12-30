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
