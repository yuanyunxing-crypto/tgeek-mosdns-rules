"""Dry-run installer release/target selection. No installation or network."""
import subprocess
import unittest
from pathlib import Path

INSTALLER=Path(__file__).resolve().parents[1]/"install-online.sh"


class InstallerCompatibility(unittest.TestCase):
    def probe(self,release,target="x86/64"):
        return subprocess.run(["sh",str(INSTALLER),"--check-version",release,target],
                              text=True,capture_output=True,timeout=5)

    def test_24_10_stable_series(self):
        for version in [f"24.10.{i}" for i in range(10)]+["24.10.12"]:
            with self.subTest(version=version):
                result=self.probe(version)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.strip(),"opkg luci-app-tgeek-mosdns-rules_1.0.0-r7_all.ipk")

    def test_25_12_stable_series(self):
        for version in [f"25.12.{i}" for i in range(10)]+["25.12.12"]:
            with self.subTest(version=version):
                result=self.probe(version)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.strip(),"apk luci-app-tgeek-mosdns-rules-1.0.0-r7.apk")

    def test_bad_or_untested_releases_are_refused(self):
        for version in ("24.10","24.10.","24.10.0-rc1","24.10.0-SNAPSHOT","24.10.x","24.10.1.2",
                        "23.05.5","25.12","25.12.","25.12.0-rc1","25.12.6-SNAPSHOT","25.12.x",
                        "25.12.1.2","25.11.1","26.01.1","SNAPSHOT",""):
            with self.subTest(version=version):
                result=self.probe(version)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse(result.stdout.strip())

    def test_unknown_target_is_refused(self):
        for target in ("x86/generic","mediatek/filogic","armsr/armv8",""):
            for version in ("24.10.0","25.12.0","25.12.8"):
                with self.subTest(target=target,version=version):
                    result=self.probe(version,target)
                    self.assertNotEqual(result.returncode,0)
                    self.assertFalse(result.stdout.strip())
