#!/bin/sh
set -eu
# All numeric patch releases within stable 24.10 and 25.12 are accepted; no maximum patch version.
# The portable IPK/APK are built against the first stable SDK of each series.
select_package() {
  release=$1
  target=$2
  [ "$target" = x86/64 ] || {
    echo "不支持的目标：${target:-未知}；目前仅验证 x86/64。" >&2
    return 1
  }
  case "$release" in
    24.10.*)
      patch=${release#24.10.}
      case "$patch" in
        ''|*[!0-9]*)
          echo "不支持的版本：$release；仅支持 OpenWrt 24.10 正式维护版本。" >&2
          return 1 ;;
      esac
      package=luci-app-tgeek-mosdns-rules_1.0.9-r1_all.ipk
      manager=opkg ;;
    25.12.*)
      patch=${release#25.12.}
      case "$patch" in
        ''|*[!0-9]*)
          echo "不支持的版本：$release；仅支持 OpenWrt 25.12 正式维护版本。" >&2
          return 1 ;;
      esac
      package=luci-app-tgeek-mosdns-rules-1.0.9-r1.apk
      manager=apk ;;
    *)
      echo "不支持的版本：${release:-未知}；支持 OpenWrt 24.10.x / 25.12.x。" >&2
      return 1 ;;
  esac
}
# The package metadata declares the same seven dependencies. Keep these in
# sync: dependency preflight is needed before fetching the release with curl.
DEPENDENCIES="luci-base rpcd python3 curl bind-dig ca-bundle zstd"
package_installed() {
  case "$manager" in
    apk) apk info -e "$1" >/dev/null 2>&1 ;;
    opkg) opkg status "$1" 2>/dev/null | awk '$1=="Status:" && $NF=="installed" {found=1} END {exit !found}' ;;
    *) return 1 ;;
  esac
}
missing_dependencies() {
  for dep in $DEPENDENCIES; do
    package_installed "$dep" || printf '%s\n' "$dep"
  done
}
ensure_dependencies() {
  # Only pull missing packages from the router's configured trusted repositories.
  # Never replace feed definitions, force dependencies, or upgrade the whole OS.
  missing=$(missing_dependencies)
  if [ -n "$missing" ]; then
    printf '缺少依赖，将自动补齐：\n%s\n' "$missing"
    if ! "$manager" update; then
      echo "软件源索引更新失败。请检查现有软件源和网络；已停止 TGEEK 安装。" >&2
      return 1
    fi
    # All names originate from the fixed dependency list above.
    # shellcheck disable=SC2086
    case "$manager" in
      apk) apk add $missing || {
        echo "自动补齐依赖失败（apk）；已停止 TGEEK 安装。" >&2
        return 1
      } ;;
      opkg) opkg install $missing || {
        echo "自动补齐依赖失败（opkg）；已停止 TGEEK 安装。" >&2
        return 1
      } ;;
      *) return 1 ;;
    esac
  else
    echo "软件包依赖已齐全，跳过软件源更新。"
  fi
  remaining=$(missing_dependencies)
  if [ -n "$remaining" ]; then
    printf '依赖仍不完整，已停止安装：\n%s\n' "$remaining" >&2
    return 1
  fi
  check_runtime
}
check_runtime() {
  # No network or configuration changes; do not require optional libcurl codecs.
  failed=0
  for required in curl dig python3 zstd; do
    if ! command -v "$required" >/dev/null 2>&1; then
      echo "依赖已登记但命令不可用：$required" >&2
      failed=1
    fi
  done
  if [ "$failed" -ne 0 ]; then
    echo "依赖运行检查失败，已停止；请检查对应系统软件包。" >&2
    return 1
  fi
  if ! curl_info=$(curl -q --version 2>/dev/null); then
    echo "curl 无法运行；检查固件匹配的 curl/libcurl。" >&2
    failed=1
  elif ! printf '%s\n' "$curl_info" | awk '$1=="Protocols:" {for(i=2;i<=NF;i++) if($i=="https") found=1} END {exit !found}'; then
    echo "curl/libcurl 不支持 HTTPS；请检查固件软件源。无需 --compressed 功能。" >&2
    failed=1
  fi
  if [ ! -r /etc/ssl/certs/ca-certificates.crt ] || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    echo "CA 根证书文件缺失、不可读或为空；检查 ca-bundle。" >&2
    failed=1
  fi
  if ! dig -v >/dev/null 2>&1; then
    echo "dig 无法运行；检查 bind-dig。" >&2
    failed=1
  fi
  if ! zstd --version >/dev/null 2>&1; then
    echo "zstd 无法运行；检查 zstd 软件包。" >&2
    failed=1
  fi
  if ! python3 -c 'import argparse, copy, fcntl, gzip, zlib, io, bisect, collections, hashlib, http.client, ipaddress, json, os, re, resource, shutil, socket, stat, subprocess, sys, tempfile, time, urllib.parse, pathlib, getpass, termios' >/dev/null 2>&1; then
    echo "Python 基础模块不完整（含压缩、HTTPS、凭据输入及事务模块）；检查完整 python3 软件包。" >&2
    failed=1
  fi
  if [ "$failed" -ne 0 ]; then
    echo "依赖运行检查失败，已停止。已登记但损坏的依赖不强制重装或升级，请按提示修复对应组件。" >&2
    return 1
  fi
  echo "依赖检查通过（HTTPS、CA、Python、dig、zstd）；不要求 libcurl 压缩功能。"
}
check_dependencies() {
  missing=$(missing_dependencies)
  if [ -n "$missing" ]; then
    printf '缺少依赖：\n%s\n' "$missing" >&2
    echo "请运行 sh install-online.sh --deps-only 补齐缺少软件包。" >&2
    return 1
  fi
  check_runtime
}
# Read-only compatibility probe. This branch never installs packages.
if [ "${1:-}" = --check-version ]; then
  [ "$#" -eq 3 ] || { echo "用法：$0 --check-version 24.10.0 x86/64" >&2; exit 2; }
  select_package "$2" "$3"
  printf '%s %s\n' "$manager" "$package"
  exit 0
fi
mode=install
case "${1:-}" in
  '') [ "$#" -eq 0 ] || exit 2 ;;
  --check-deps) [ "$#" -eq 1 ] || exit 2; mode=check ;;
  --deps-only) [ "$#" -eq 1 ] || exit 2; mode=deps ;;
  *) echo "用法：$0 [--check-deps|--deps-only|--check-version VERSION TARGET]" >&2; exit 2 ;;
esac
if [ "$mode" != check ] && [ "$(id -u)" -ne 0 ]; then
  echo "请以 root 运行" >&2; exit 1
fi
[ -r /etc/openwrt_release ] || { echo "需要 OpenWrt 系统" >&2; exit 1; }
. /etc/openwrt_release
select_package "${DISTRIB_RELEASE:-}" "${DISTRIB_TARGET:-}"
for required in "$manager"; do
  command -v "$required" >/dev/null 2>&1 || {
    echo "缺少必要命令：$required；请检查当前固件的软件包管理器和基础工具。" >&2
    exit 1
  }
done
printf '已识别 OpenWrt %s (%s)，包管理器 %s，适配包 %s\n' "$release" "$target" "$manager" "$package"
case "$mode" in
  check) check_dependencies; exit 0 ;;
  deps)
    echo "只检查并补齐依赖，不下载安装 TGEEK 插件，不修改 DNS 配置。"
    printf '确认补齐缺少的依赖？[y/N] '
    read -r answer
    case "$answer" in y|Y) ;; *) echo "取消"; exit 0;; esac
    ensure_dependencies
    exit 0 ;;
esac
command -v sha256sum >/dev/null 2>&1 || { echo "缺少 sha256sum；停止安装" >&2; exit 1; }
# An explicitly supplied proxy prefix may be used when direct GitHub TLS fails.
# No silent fallback to a third-party mirror.
prefix=${TGEEK_GITHUB_PREFIX:-}
case "$prefix" in
  '') ;;
  https://*/) echo "使用管理员指定的 HTTPS 镜像：$prefix" ;;
  *) echo "TGEEK_GITHUB_PREFIX 必须是以 / 结尾的 HTTPS URL" >&2; exit 1 ;;
esac
echo "V1.0.9-preview.1 测试版：新安装不会接管 DNS。进入插件并明确应用后才会切换 MosDNS 配置。"
echo "第三方包未使用 OpenWrt 官方签名；仅在信任发布来源时安装。"
echo "确认后将仅从现有系统软件源补齐缺少的依赖，不升级整个系统。"
printf '确认安装 / 升级及补齐依赖？[y/N] '
read -r answer
case "$answer" in y|Y) ;; *) echo "取消安装"; exit 0;; esac
ensure_dependencies
base='https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/download/v1.0.9-preview.1'
work=$(mktemp -d /tmp/tgeek-mosdns-rules.XXXXXX)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cd "$work"
curl -fLsS --retry 2 --connect-timeout 15 --max-time 120 -o "$package" "$prefix$base/$package"
curl -fLsS --retry 2 --connect-timeout 15 --max-time 60 -o SHA256SUMS "$prefix$base/SHA256SUMS"
awk -v p="$package" '$2==p || $2=="*"p {print; n++} END {if(n!=1) exit 1}' SHA256SUMS > package.sha256
sha256sum -c package.sha256
if [ "$manager" = apk ]; then
  apk add --allow-untrusted "./$package"
else
  opkg install "./$package"
fi
echo "安装完成。LuCI → 服务 → TGEEK MosDNS Rules"
if ! command -v mosdns >/dev/null 2>&1 || [ ! -x /etc/init.d/mosdns ]; then
  echo "提示：尚未检测到原生 MosDNS 服务。请先安装与当前固件匹配的 MosDNS（本插件不自动替换原生服务）。"
fi
