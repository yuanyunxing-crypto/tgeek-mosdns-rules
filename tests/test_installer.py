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
                self.assertEqual(result.stdout.strip(),"opkg luci-app-tgeek-mosdns-rules_1.0.8-r1_all.ipk")

    def test_25_12_stable_series(self):
        for version in [f"25.12.{i}" for i in range(13)]+["25.12.25","25.12.99","25.12.100"]:
            with self.subTest(version=version):
                result=self.probe(version)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.strip(),"apk luci-app-tgeek-mosdns-rules-1.0.8-r1.apk")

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


class InstallerDependencyFlow(unittest.TestCase):
    """Execute the whole installer with fake firmware and package-manager tools.

    No real package operations, network or system files are used. The real
    shell, awk, sha256sum, and mktemp still exercise the installer logic.
    """
    deps = ("luci-base","rpcd","python3","curl","bind-dig","ca-bundle","zstd")

    def run_installer(self,manager,missing=(),answer="y",failure="",mode=""):
        import hashlib
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            bindir=root/"bin"
            bindir.mkdir()
            state=root/"installed"
            state.write_text("".join(x+"\n" for x in self.deps if x not in missing))
            log=root/"calls"
            log.touch()
            release=root/"openwrt_release"
            version="25.12.0" if manager=="apk" else "24.10.0"
            package=("luci-app-tgeek-mosdns-rules-1.0.8-r1.apk" if manager=="apk"
                     else "luci-app-tgeek-mosdns-rules_1.0.8-r1_all.ipk")
            release.write_text(f"DISTRIB_RELEASE='{version}'\nDISTRIB_TARGET='x86/64'\n")
            script=root/"installer.sh"
            # Only redirect the firmware release file; the production script and
            # installation/confirmation paths otherwise execute unchanged.
            ca=root/"ca-certificates.crt"
            if failure!="ca":
                ca.write_text("CI certificate bundle fixture\n")
            script.write_text(INSTALLER.read_text().replace("/etc/openwrt_release",str(release)).replace("/etc/ssl/certs/ca-certificates.crt",str(ca)))
            payload=b"test fixture package\n"
            sums=root/"SHA256SUMS"
            sums.write_text(hashlib.sha256(payload).hexdigest()+"  "+package+"\n")
            artifact=root/package
            artifact.write_bytes(payload)
            pm=r'''#!/bin/sh
mgr=${0##*/}
case "$1" in
  info) [ "$2" = -e ] && grep -Fx "$3" "$TEST_STATE" >/dev/null ;;
  status)
    if grep -Fx "$2" "$TEST_STATE" >/dev/null; then
        printf 'Package: %s\nStatus: install user installed\n' "$2"
    fi
    exit 0 ;;
  update)
    echo "$mgr update" >> "$TEST_LOG"
    [ "$TEST_FAILURE" != update ] ;;
  add|install)
    echo "$mgr $*" >> "$TEST_LOG"
    if [ "$TEST_FAILURE" = install ]; then exit 1; fi
    shift
    case "$1" in --allow-untrusted|./*) exit 0;; esac
    for dep in "$@"; do
      if [ "$TEST_FAILURE" = remaining ] && [ "$dep" = bind-dig ]; then continue; fi
      echo "$dep" >> "$TEST_STATE"
    done ;;
  *) exit 1;;
esac
'''
            curl=r'''#!/bin/sh
[ "$1" != -q ] || shift
if [ "$1" = --version ]; then
  [ "$TEST_FAILURE" != curl ] || exit 1
  if [ "$TEST_FAILURE" = nohttps ]; then echo "Protocols: http"; else echo "Protocols: http https"; fi
  exit 0
fi
out=""
while [ "$#" -gt 1 ]; do
  if [ "$1" = -o ]; then out="$2"; shift 2; else shift; fi
done
[ -n "$out" ] || exit 2
echo "download ${1##*/}" >> "$TEST_LOG"
cp "$TEST_FIXTURE/${1##*/}" "$out"
'''
            for name,body in {"apk":pm,"opkg":pm,"curl":curl,"id":"#!/bin/sh\necho 0\n",
                              "dig":'#!/bin/sh\n[ "$TEST_FAILURE" != dig ]\n',
                              "zstd":'#!/bin/sh\n[ "$TEST_FAILURE" != zstd ]\n',
                              "python3":'#!/bin/sh\n[ "$TEST_FAILURE" != python ]\n'}.items():
                f=bindir/name
                f.write_text(body)
                f.chmod(0o755)
            env=dict(os.environ,PATH=str(bindir)+":/usr/bin:/bin",
                TEST_STATE=str(state),TEST_LOG=str(log),TEST_FAILURE=failure,
                TEST_FIXTURE=str(root),TGEEK_GITHUB_PREFIX="")
            result=subprocess.run(["sh",str(script)]+([mode] if mode else []),env=env,text=True,capture_output=True,
                input=answer+"\n",timeout=10)
            calls=log.read_text().splitlines()
            return result,calls,package

    def test_missing_bind_dig_auto_installs_on_both_managers(self):
        for manager,verb in (("opkg","install"),("apk","add")):
            with self.subTest(manager=manager):
                result,calls,package=self.run_installer(manager,missing=("bind-dig",))
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(calls[:2],[manager+" update",f"{manager} {verb} bind-dig"])
                self.assertEqual(calls[2:4],["download "+package,"download SHA256SUMS"])
                self.assertIn("依赖检查通过",result.stdout)
                self.assertEqual(calls[-1],f"{manager} {verb} "+("--allow-untrusted " if manager=="apk" else "")+"./"+package)

    def test_bootstrap_all_missing_dependencies(self):
        for manager,verb in (("opkg","install"),("apk","add")):
            with self.subTest(manager=manager):
                result,calls,_=self.run_installer(manager,missing=self.deps)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(calls[:2],[manager+" update",f"{manager} {verb} "+" ".join(self.deps)])
                self.assertTrue(calls[2].startswith("download "))

    def test_skip_update_when_dependencies_present(self):
        for manager in ("opkg","apk"):
            with self.subTest(manager=manager):
                result,calls,package=self.run_installer(manager)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(calls[:2],["download "+package,"download SHA256SUMS"])
                self.assertEqual(len(calls),3)

    def test_cancel_before_any_package_operation(self):
        for manager in ("opkg","apk"):
            with self.subTest(manager=manager):
                result,calls,_=self.run_installer(manager,missing=("bind-dig",),answer="n")
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(calls,[])

    def test_fail_closed_on_dependency_update_or_install_failure(self):
        for manager,verb in (("opkg","install"),("apk","add")):
            for failure in ("update","install","remaining","dig"):
                with self.subTest(manager=manager,failure=failure):
                    result,calls,_=self.run_installer(manager,missing=("bind-dig",),failure=failure)
                    self.assertNotEqual(result.returncode,0,result.stdout)
                    expected=[manager+" update"]
                    if failure!="update":
                        expected.append(f"{manager} {verb} bind-dig")
                    self.assertEqual(calls,expected)
                    self.assertIn("停止",result.stderr)

    def test_missing_ca_and_zstd_auto_install(self):
        for manager,verb in (("opkg","install"),("apk","add")):
            result,calls,_=self.run_installer(manager,missing=("ca-bundle","zstd"))
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(calls[:2],[manager+" update",f"{manager} {verb} ca-bundle zstd"])

    def test_deps_only_never_download_or_install_plugin(self):
        for manager,verb in (("opkg","install"),("apk","add")):
            result,calls,_=self.run_installer(manager,missing=("ca-bundle","zstd"),mode="--deps-only")
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(calls,[manager+" update",f"{manager} {verb} ca-bundle zstd"])
            result,calls,_=self.run_installer(manager,mode="--deps-only")
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(calls,[])
            result,calls,_=self.run_installer(manager,missing=("ca-bundle",),answer="n",mode="--deps-only")
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(calls,[])

    def test_check_deps_read_only(self):
        for manager in ("opkg","apk"):
            good,calls,_=self.run_installer(manager,mode="--check-deps")
            self.assertEqual(good.returncode,0,good.stderr)
            self.assertEqual(calls,[])
            bad,calls,_=self.run_installer(manager,missing=("zstd",),mode="--check-deps")
            self.assertNotEqual(bad.returncode,0)
            self.assertIn("zstd",bad.stderr)
            self.assertEqual(calls,[])

    def test_broken_runtime_fails_closed_without_upgrade(self):
        for manager in ("opkg","apk"):
            for failure in ("ca","zstd","python","curl","nohttps","dig"):
                with self.subTest(manager=manager,failure=failure):
                    result,calls,_=self.run_installer(manager,failure=failure)
                    self.assertNotEqual(result.returncode,0)
                    self.assertEqual(calls,[])
                    self.assertIn("停止",result.stderr)

    def test_dependency_declarations_stay_in_sync(self):
        import re
        root=INSTALLER.parent
        deps=set(self.deps)
        installer=INSTALLER.read_text()
        make=(root/"Makefile").read_text()
        build=(root/"scripts/build-package.sh").read_text()
        self.assertEqual(set(re.search(r'^DEPENDENCIES="([^"]+)"',installer,re.M)[1].split()),deps)
        self.assertEqual(set(re.search(r'^LUCI_DEPENDS:=(.*)$',make,re.M)[1].replace("+","").split()),deps)
        self.assertEqual(set(re.search(r'--info "depends:([^"]+)"',build)[1].split()),deps)
        self.assertEqual({x.strip() for x in re.search(r'^Depends: (.+)$',build,re.M)[1].split(",")},deps)
