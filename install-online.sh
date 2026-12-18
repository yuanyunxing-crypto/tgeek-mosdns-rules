#!/bin/sh
set -eu
[ "$(id -u)" -eq 0 ] || { echo "请以 root 运行" >&2; exit 1; }
[ -r /etc/openwrt_release ] || { echo "需要 OpenWrt 系统" >&2; exit 1; }
. /etc/openwrt_release
case "${DISTRIB_RELEASE:-}" in
  25.12.6) package=luci-app-tgeek-mosdns-rules-1.0.0-r3.apk; manager=apk ;;
  24.10.8) package=luci-app-tgeek-mosdns-rules_1.0.0-r3_all.ipk; manager=opkg ;;
  *) echo "仅支持已构建的 OpenWrt 25.12.6 / 24.10.8；停止安装。" >&2; exit 1 ;;
esac
[ "${DISTRIB_TARGET:-}" = x86/64 ] || { echo "仅在 x86/64 目标构建验证；停止安装。" >&2; exit 1; }
command -v "$manager" >/dev/null
command -v curl >/dev/null
command -v sha256sum >/dev/null
# An explicitly supplied proxy prefix may be used when direct GitHub TLS fails.
# No silent fallback to a third-party mirror.
prefix=${TGEEK_GITHUB_PREFIX:-}
case "$prefix" in
  '') ;;
  https://*/) echo "使用管理员指定的 HTTPS 镜像：$prefix" ;;
  *) echo "TGEEK_GITHUB_PREFIX 必须是以 / 结尾的 HTTPS URL" >&2; exit 1 ;;
esac
base='https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/download/v1.0.0-preview.3'
work=$(mktemp -d /tmp/tgeek-mosdns-rules.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cd "$work"
curl -fLsS --retry 2 --connect-timeout 15 --max-time 120 -o "$package" "$prefix$base/$package"
curl -fLsS --retry 2 --connect-timeout 15 --max-time 60 -o SHA256SUMS "$prefix$base/SHA256SUMS"
awk -v p="$package" '$2==p || $2=="*"p {print; n++} END {if(n!=1) exit 1}' SHA256SUMS > package.sha256
sha256sum -c package.sha256
echo "预览版：安装不会接管 DNS。进入插件并明确应用后才会切换 MosDNS 配置并重启原生服务。"
echo "第三方包未使用 OpenWrt 官方签名；仅在信任发布来源时安装。"
printf '确认安装？[y/N] '
read -r answer
case "$answer" in y|Y) ;; *) echo "取消安装"; exit 0;; esac
if [ "$manager" = apk ]; then
  apk add --allow-untrusted "./$package"
else
  opkg install "./$package"
fi
echo "安装完成。LuCI → 服务 → TGEEK MosDNS Rules"
