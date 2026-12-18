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
version=1.0.0-r1
stage=$(mktemp -d)
postinst=$(mktemp)
trap 'rm -rf "$stage"; rm -f "$postinst"' EXIT HUP INT TERM
cp -a "$repo/root/." "$stage/"
mkdir -p "$stage/www"
cp -a "$repo/htdocs/." "$stage/www/"
find "$stage" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$stage" -type f -name '*.pyc' -delete
chmod 755 "$stage/usr/bin/tgeek-mosdns-rules" "$stage/usr/libexec/rpcd/tgeek-mosdns-rules" "$stage/usr/libexec/tgeek-mosdns-rules/rules.py"
cat > "$postinst" <<'POST'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
rm -f /tmp/luci-indexcache.* /tmp/luci-indexcache
[ ! -x /etc/init.d/rpcd ] || /etc/init.d/rpcd reload >/dev/null 2>&1 || true
exit 0
POST
chmod 755 "$postinst"
case "$release" in
  25.*)
    apk="$sdk/staging_dir/host/bin/apk"
    [ -x "$apk" ] || { echo "SDK apk host tool missing" >&2; exit 1; }
    # APK v3 with the exact target release SDK host utility; no cross compilation required.
    export LD_LIBRARY_PATH="$sdk/staging_dir/host/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    out="$dist/$name-$version.apk"
    SOURCE_DATE_EPOCH=0 fakeroot sh -c 'chown -R 0:0 "$1"; exec "$2" mkpkg --files "$1" --info "name:luci-app-tgeek-mosdns-rules" --info "version:1.0.0-r1" --info "arch:noarch" --info "license:MIT" --info "origin:tgeek-mosdns-rules" --info "url:https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules" --info "maintainer:TGEEK" --info "depends:luci-base rpcd python3 curl" --info "description:TGEEK MosDNS rule subscriptions and safe configuration preview" --script "post-install:$3" --output "$4"' sh "$stage" "$apk" "$postinst" "$out"
    test -s "$out"
    "$apk" adbdump "$out" > "$dist/APK-METADATA.txt"
    ;;
  24.*)
    mkdir -p "$stage/CONTROL"
    cat > "$stage/CONTROL/control" <<'CONTROL'
Package: luci-app-tgeek-mosdns-rules
Version: 1.0.0-r1
Architecture: all
Maintainer: TGEEK
Section: luci
Priority: optional
Depends: luci-base, rpcd, python3, curl
Installed-Size: 0
Description: TGEEK MosDNS rule subscriptions and safe configuration preview
CONTROL
    cp "$postinst" "$stage/CONTROL/postinst"
    [ -x "$sdk/scripts/ipkg-build" ] || { echo "SDK ipkg-build missing" >&2; exit 1; }
    SOURCE_DATE_EPOCH=0 fakeroot sh -c 'chown -R 0:0 "$1"; exec "$2" "$1" "$3"' sh "$stage" "$sdk/scripts/ipkg-build" "$dist"
    out="$dist/${name}_${version}_all.ipk"
    test -s "$out"
    tar -tzf "$out" > "$dist/IPK-CONTENTS.txt"
    ;;
  *) echo "unsupported release: $release" >&2; exit 1;;
esac
(cd "$dist" && sha256sum "$name"* > SHA256SUMS)
