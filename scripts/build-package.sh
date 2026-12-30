#!/bin/sh
set -eu
# Architecture-independent script/JS package. Use each release's native packing tools.
[ "$#" -eq 3 ] || { echo "usage: $0 SDK_DIR RELEASE OUTPUT_DIR" >&2; exit 2; }
repo=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
sdk=$(realpath "$1")
release="$2"
mkdir -p "$3"
dist=$(realpath "$3")
name=luci-app-tgeek-mosdns-rules
version=1.0.9-r2
stage=$(mktemp -d)
postinst=$(mktemp)
prerm=$(mktemp)
qa=""
trap 'rm -rf "$stage"; rm -f "$postinst" "$prerm"; [ -z "$qa" ] || rm -rf "$qa"' EXIT HUP INT TERM
cp -a "$repo/root/." "$stage/"
mkdir -p "$stage/www"
cp -a "$repo/htdocs/." "$stage/www/"
find "$stage" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$stage" -type f -name '*.pyc' -delete
chmod 755 "$stage/etc/init.d/tgeek-mosdns-rules" "$stage/usr/bin/tgeek-mosdns-rules" "$stage/usr/libexec/rpcd/tgeek-mosdns-rules" "$stage/usr/libexec/tgeek-mosdns-rules/rules.py"
cat > "$postinst" <<'POST'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache.* /tmp/luci-indexcache
if [ -x /etc/init.d/rpcd ]; then
    /etc/init.d/rpcd reload >/dev/null 2>&1 || true
    # Reload may leave an older executable RPC schema in some firmwares.
    # Restart only if the newly installed method is not registered.
    if command -v ubus >/dev/null 2>&1; then
        sleep 1
        if ! ubus -v list tgeek-mosdns-rules 2>/dev/null | grep -q '"feature_action"'; then
            /etc/init.d/rpcd restart >/dev/null 2>&1 || true
            sleep 1
            ubus -v list tgeek-mosdns-rules 2>/dev/null | grep -q '"feature_action"' ||
                echo "TGEEK: RPC method registration not confirmed; reload rpcd and sign in again." >&2
        fi
    fi
fi
/usr/bin/python3 /usr/libexec/tgeek-mosdns-rules/native_luci.py sync || true
/etc/init.d/tgeek-mosdns-rules enable >/dev/null 2>&1 || true
/etc/init.d/tgeek-mosdns-rules restart >/dev/null 2>&1 || true
exit 0
POST
cat > "$prerm" <<'PRE'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
[ "${1:-}" = upgrade ] && exit 0
/etc/init.d/tgeek-mosdns-rules stop >/dev/null 2>&1 || true
/etc/init.d/tgeek-mosdns-rules disable >/dev/null 2>&1 || true
/usr/bin/python3 /usr/libexec/tgeek-mosdns-rules/native_luci.py remove || true
exit 0
PRE
chmod 755 "$postinst" "$prerm"
case "$release" in
  25.*)
    apk="$sdk/staging_dir/host/bin/apk"
    [ -x "$apk" ] || { echo "SDK apk host tool missing" >&2; exit 1; }
    # Do not export SDK LD_LIBRARY_PATH: it would break runner shell/fakeroot.
    # Package files need root ownership. CI invokes this branch using sudo.
    [ "$(id -u)" -eq 0 ] || { echo "APK packing requires root (sudo on CI)" >&2; exit 1; }
    chown -R 0:0 "$stage"
    export SOURCE_DATE_EPOCH=0
    # Usually the SDK tool is self-contained. If not, use only its own loader
    # and libraries for the apk process, not for the host's shell or utilities.
    loader="$sdk/staging_dir/host/lib/ld-linux-x86-64.so.2"
    if "$apk" --version; then
        run_apk() { "$apk" "$@"; }
    elif [ -x "$loader" ] && "$loader" --library-path "$sdk/staging_dir/host/lib" "$apk" --version; then
        run_apk() { "$loader" --library-path "$sdk/staging_dir/host/lib" "$apk" "$@"; }
    else
        echo "SDK apk host tool cannot run" >&2
        exit 1
    fi
    out="$dist/$name-$version.apk"
    run_apk mkpkg --files "$stage" --info "name:$name" --info "version:$version" --info "arch:noarch" --info "license:MIT" --info "origin:tgeek-mosdns-rules" --info "url:https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules" --info "maintainer:TGEEK" --info "depends:luci-base rpcd python3 curl bind-dig ca-bundle zstd" --info "description:TGEEK MosDNS rule subscriptions and validated MosDNS configuration integration" --script "post-install:$postinst" --script "post-upgrade:$postinst" --script "pre-deinstall:$prerm" --output "$out"
    test -s "$out"
    run_apk adbdump "$out" > "$dist/APK-METADATA.txt"
    # Actual installation and dependency resolution in an isolated root.
    # The local dummy packages represent ONLY the exact seven declared dependencies;
    # no network, host installation or maintainer-script execution is allowed.
    qa=$(mktemp -d)
    mkdir -p "$qa/root" "$qa/empty"
    for dep in luci-base rpcd python3 curl bind-dig ca-bundle zstd; do
        run_apk mkpkg --files "$qa/empty" --info "name:$dep" --info "version:1.0-r0" --info "arch:noarch" --info "description:CI-only dependency fixture" --output "$qa/$dep.apk"
    done
    # Prove each missing dependency is rejected, then solve with the complete set.
    for missing in bind-dig ca-bundle zstd; do
        mkdir -p "$qa/missing-$missing"
        set --
        for dep in luci-base rpcd python3 curl bind-dig ca-bundle zstd; do
            [ "$dep" = "$missing" ] || set -- "$@" "$qa/$dep.apk"
        done
        if run_apk --root "$qa/missing-$missing" --arch x86_64 --no-network --no-scripts --allow-untrusted add --initdb "$@" "$out"; then
            echo "ERROR: package installed without $missing" >&2
            exit 1
        fi
        echo "Missing $missing correctly rejects incomplete installation: PASS"
    done
    run_apk --root "$qa/root" --arch x86_64 --no-network --no-scripts --allow-untrusted add --initdb "$qa/luci-base.apk" "$qa/rpcd.apk" "$qa/python3.apk" "$qa/curl.apk" "$qa/bind-dig.apk" "$qa/ca-bundle.apk" "$qa/zstd.apk" "$out"
    run_apk --root "$qa/root" --no-network info -R "$name" > "$dist/APK-DEPENDENCIES.txt"
    for dep in luci-base rpcd python3 curl bind-dig ca-bundle zstd; do
        grep -Fx "$dep" "$dist/APK-DEPENDENCIES.txt" >/dev/null
    done
    test -x "$qa/root/usr/bin/tgeek-mosdns-rules"
    test -x "$qa/root/usr/libexec/rpcd/tgeek-mosdns-rules"
    test -f "$qa/root/www/luci-static/resources/view/tgeek-mosdns-rules/overview.js"
    test -f "$qa/root/usr/libexec/tgeek-mosdns-rules/native_luci.py"
    echo "APK dependency solver and isolated installation: PASS"
    chmod a+r "$out" "$dist/APK-METADATA.txt" "$dist/APK-DEPENDENCIES.txt"
    ;;
  24.*)
    mkdir -p "$stage/CONTROL"
    cat > "$stage/CONTROL/control" <<'CONTROL'
Package: luci-app-tgeek-mosdns-rules
Version: 1.0.9-r2
Architecture: all
Maintainer: TGEEK
Section: luci
Priority: optional
Depends: luci-base, rpcd, python3, curl, bind-dig, ca-bundle, zstd
Installed-Size: 0
Description: TGEEK MosDNS rule subscriptions and validated MosDNS configuration integration
CONTROL
    cp "$postinst" "$stage/CONTROL/postinst"
    cp "$prerm" "$stage/CONTROL/prerm"
    [ -x "$sdk/scripts/ipkg-build" ] || { echo "SDK ipkg-build missing" >&2; exit 1; }
    SOURCE_DATE_EPOCH=0 fakeroot sh -c 'chown -R 0:0 "$1"; exec "$2" "$1" "$3"' sh "$stage" "$sdk/scripts/ipkg-build" "$dist"
    out="$dist/${name}_${version}_all.ipk"
    test -s "$out"
    tar -tzf "$out" > "$dist/IPK-CONTENTS.txt"
    # Validate archive metadata and critical payload without executing scripts.
    python3 - "$out" "$version" <<'QA'
import io, sys, tarfile
def members(archive):
    return {member.name.removeprefix("./"):member for member in archive.getmembers()}
def nested(archive,name):
    return tarfile.open(fileobj=io.BytesIO(archive.extractfile(members(archive)[name]).read()),mode="r:*")
with tarfile.open(sys.argv[1],"r:*") as outer:
    with nested(outer,"control.tar.gz") as ctrl:
        m=members(ctrl)
        fields=dict(line.split(": ",1) for line in ctrl.extractfile(m["control"]).read().decode().splitlines() if ": " in line)
        assert fields["Version"] == sys.argv[2], fields
        assert fields["Architecture"] == "all", fields
        assert {x.strip() for x in fields["Depends"].split(",")} == {"luci-base","rpcd","python3","curl","bind-dig","ca-bundle","zstd"}, fields
        assert "postinst" in m and "prerm" in m
    with nested(outer,"data.tar.gz") as data:
        m=members(data)
        for path in ("usr/bin/tgeek-mosdns-rules","usr/libexec/tgeek-mosdns-rules/rules.py",
                     "etc/init.d/tgeek-mosdns-rules","www/luci-static/resources/view/tgeek-mosdns-rules/overview.js",
                     "usr/libexec/tgeek-mosdns-rules/native_luci.py"):
            assert path in m, path
print("IPK architecture, version, dependencies and payload: PASS")
QA
    ;;
  *) echo "unsupported release: $release" >&2; exit 1;;
esac
(cd "$dist" && sha256sum "$name"* > SHA256SUMS)
