# 旧版 TGEEK DNS 补丁清理、MosDNS Rules 迁移及 Nikki 共存

适用于准备安装/升级 TGEEK MosDNS Rules V1.0.1 的 OpenWrt 24.10.x / 25.12.x x86/64 路由器。不同设备可能安装不同版本，必须逐台核实，不要在生产路由器直接运行批量清理命令。

[安装说明](INSTALL.md) · [项目首页](../README.md)

## 1. 先确认当前设备实际运行的版本（只读）

在 LAN SSH 或现场控制台执行：

```sh
echo '===== 系统与软件包 ====='
cat /etc/openwrt_release
if command -v apk >/dev/null 2>&1; then
    apk info | grep -E '^(tgeek-dns-engine|luci-app-tgeek-mosdns-rules|mosdns|luci-app-mosdns|nikki|luci-app-nikki)(-|$)' || true
elif command -v opkg >/dev/null 2>&1; then
    opkg list-installed | grep -E '^(tgeek-dns-engine|luci-app-tgeek-mosdns-rules|mosdns|luci-app-mosdns|nikki|luci-app-nikki)( |$)' || true
fi
echo '===== TGEEK CLI ====='
for c in tgeek-dns tgeek-mosdns tgeek-mosdns-rules tgeek-mosdns-ports update-awa-mosdns-rule.sh; do
    command -v "$c" || true
done
echo '===== DNS 配置与端口 ====='
uci -q get mosdns.config.configfile
uci -q get mosdns.config.listen_port
uci -q get dhcp.@dnsmasq[0].port
uci -q get nikki.proxy.ipv4_dns_hijack
uci -q get nikki.proxy.ipv6_dns_hijack
uci -q get nikki.mixin.tun_dns_hijack
ps w | grep -E '[m]osdns|[m]ihomo|[t]geek-dns'
netstat -lntup 2>/dev/null | grep -E ':(53|1053|5335|5533|5535|5354|9091|9092)[[:space:]]' || true
echo '===== 可能的历史目录 ====='
ls -ld /etc/tgeek-dns /etc/tgeek-dns-engine /usr/libexec/tgeek-dns-v21 /usr/share/tgeek-mosdns /etc/tgeek-mosdns-rules /etc/mosdns/tgeek-* 2>/dev/null || true
echo '===== 旧补丁可能的持久化引用（仅文件名） ====='
grep -rlE 'tgeek-dns|tgeek-mosdns|update-awa-mosdns-rule' /etc/config /etc/init.d /etc/rc.local /etc/crontabs /etc/hotplug.d /etc/nftables.d 2>/dev/null || true
echo '===== 防火墙表 ====='
nft list tables 2>/dev/null || true
```

端口取决于设备配置，不能因为存在 5335 就判断为旧补丁。原生 LuCI MosDNS 的 UCI、53 监听、dnsmasq port=0 或 5335、Nikki 1053 都可能是管理员的合法配置。命令输出如包含私密订阅地址、Token、设备信息，分享前先脱敏。

如存在 CLI，分别运行适配该产品的只读状态命令：

- 新版：`tgeek-mosdns-rules status`
- TGEEK DNS Engine：`tgeek-dns version`，按版本运行 `integration-status` 或 `production-status`（详见下节）
- 旧脚本：`/usr/bin/tgeek-mosdns status` 和 `/usr/bin/tgeek-mosdns audit`（以现装版本支持的命令为准）

如果没有 CLI，但进程、UCI 或 firewall 仍引用旧组件，属于**可能存在未完成的卸载/回退**。先保留历史文件，不要再安装另一版进行覆盖。

## 2. 恢复前备份

先从 LuCI → 系统 → 备份/升级导出系统备份；再备份自定义文件与运行状态。检查磁盘剩余空间。示例只读打包配置，不自动恢复或删除任何文件：

```sh
(
set -e
umask 077
B="/root/tgeek-pre-rules-$(date +%Y%m%d-%H%M%S)"
mkdir "$B"
sysupgrade -b "$B/openwrt-config.tar.gz"
set --
for p in etc/config/mosdns etc/config/nikki etc/config/dhcp etc/config/firewall etc/nikki etc/mosdns etc/tgeek-dns etc/tgeek-dns-engine etc/tgeek-mosdns-rules etc/crontabs/root etc/nftables.d etc/init.d/mosdns etc/init.d/nikki; do
    if [ -e "/$p" ]; then set -- "$@" "$p"; fi
done
[ "$#" -gt 0 ] && tar -C / -czf "$B/dns-files.tar.gz" "$@"
nft list ruleset > "$B/nft-before.txt" 2>/dev/null || true
echo "备份保存在 $B"
)
```

将备份复制到可信电脑并离线保管。其中可能包含代理凭据；不要上传公开 GitHub。原有 TGEEK 回退目录也应保留。不要直接恢复整份历史 Nikki、DHCP、防火墙快照覆盖后来增加的设备和应用规则，只在核对差异后针对性恢复。

## 3. 根据已安装版本选择清理方式

| 已安装的产品 | 必须先执行的恢复 | 是否需要卸载 |
| --- | --- | --- |
| TGEEK MosDNS Rules 1.0.0 / preview | 只是同产品升级时无需恢复，备份后直接升级 | 不需要 |
| TGEEK DNS Engine V3.0.0 alpha / V2.2 联合接管 | 原版 `integration-stop`，先检查事务状态 | 恢复并验收后卸载旧包 |
| TGEEK DNS Engine V2.1 production | 原版 `production-stop` | 恢复并验收后卸载旧包 |
| TGEEK DNS Engine V2.0/2.1 仅预览 | 确认未接管、无活动事务及残留引用 | 确认后卸载旧包 |
| 历史 TGEEK MosDNS 2.2.x / AWA / 端口 / LuCI 脚本补丁 | 依具体版本的备份与已知文件清单恢复 | 脚本补丁不能仅靠包管理器卸载 |
| 已卸载 MosDNS 或 DNS Engine，但保留配置 | 检查是否仍被引用，必要时恢复原生服务 | 仅隔离确认不再使用的旧数据 |

### 3.1 V2.2 及 V3.0 alpha（联合接管/独立接管）

参考[原 V2.2-r6 文档](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.2.0-preview.6)及[V3.0 alpha.3 文档](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v3.0.0-alpha.3)。使用设备上**当前安装版本**的命令，不能拿新版本直接覆盖活动事务。较早版本可能不具备 restore-check、diagnose，先查阅其 README/命令帮助。

```sh
tgeek-dns version
tgeek-dns integration-status
tgeek-dns integration-restore-check
```

确认恢复预检无冲突（原有文件、已管理 DNS 字段、未提交 UCI 等）后，单独执行：

```sh
tgeek-dns integration-stop
tgeek-dns integration-status
tgeek-dns integration-diagnose
```

预期事务已恢复/停止（如 rolled_back、active=false），不再引用旧 managed 配置或旧 TGEEK DNS 劫持对象；根据输出检查原生 MosDNS、dnsmasq、Nikki、IPv4/IPv6 和 DHCP 的实际状态。若有冲突、残留 nft 对象、运行路径异常或恢复失败，停止，不应强行删除旧目录/回退日志。不能将诊断命令不存在等同于恢复成功。不要随意禁用 Nikki 的 DNS 劫持或套用其他设备的 53/5335/1053 配置。

### 3.2 V2.1 production

参考[原 V2.1-r5 文档](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.1.0-preview.3.1)。

```sh
tgeek-dns version
tgeek-dns production-status
```

只有确认为该版本的活动生产接管才运行：

```sh
tgeek-dns production-stop
tgeek-dns production-status
```

该版本恢复可能涉及 DHCP/Nikki 的历史快照；若存在后续配置漂移，遵从原版本的阻断提示，不强制覆盖。仅预览版本则确认没有活动事务、隔离测试进程及旧网络引用，不运行不存在的 production-stop。

### 3.3 旧脚本式 TGEEK MosDNS、广告、端口及 LuCI 补丁

旧脚本可能直接改写原生 MosDNS 生成脚本、LuCI 页面、广告订阅、cron、端口/DHCP，或加入 Nikki 的 YouTube 联动。不同代际备份与作用范围不一样，不能用一条通用 rm 命令清除。

先只读识别版本、补丁状态：

```sh
grep '^VERSION=' /usr/bin/tgeek-mosdns 2>/dev/null
# 下列命令仅在对应 CLI 确实存在且所装版本支持时运行：
/usr/bin/tgeek-mosdns status
/usr/bin/tgeek-mosdns audit
/usr/bin/tgeek-mosdns-ports status
/usr/bin/update-awa-mosdns-rule.sh --version
```

参考[旧 MosDNS 脚本项目](https://github.com/yuanyunxing-crypto/tgeek-mosdns)及对应发行版的 README。若设备仍有支持旧补丁迁移的 V2.1 或 V2.2 Engine 版本，并且没有任何活动接管事务，可利用其[原版已知补丁迁移机制](https://github.com/yuanyunxing-crypto/tgeek-dns-engine/tree/release/v2.1.0-preview.2.1)：

```sh
tgeek-dns migrate --dry-run
```

仅当输出明确列出已识别补丁、可信的原版文件、无冲突/阻断，且当前备份已完成时，才单独执行 `tgeek-dns migrate --apply` 并核验结果。不要执行 `migrate --rollback` 作为清理，它是撤销迁移，可能重新引入历史补丁。

没有受支持迁移命令时，需要按**设备上实际版本**的备份逐项恢复：

- 旧版支持 dns-guard status/disable 时，先看状态，仅对确认为旧工具创建的防护规则执行其关闭命令。
- 旧 AWA 脚本支持 nikki-status/nikki-disable 时，先核验确实存在该工具自己的 Nikki YouTube 联动；经比对配置后才能执行关闭。历史命令可能重启 Nikki，因此安排维护窗口。
- 2.2.4-r3-rc2 的 custom-local rollback、LuCI 集成 rollback、端口布局 rollback、核心 rollback last 使用不同快照。仅按故障范围恢复对应内容，**不等于卸载所有补丁**。例如 rollback last 可能把系统恢复为另一个仍有补丁的版本。见[原版本说明](https://github.com/yuanyunxing-crypto/tgeek-mosdns-v2.2.1-stable/tree/main/releases/2.2.4-r3-rc2)。
- 更早的 rollback initial/uninstall 可能恢复最初配置和 crontab，导致之后修改的 Nikki 应用/设备分流、DHCP、其他计划任务丢失。不要不经比对直接执行。若原始程序已删除，优先针对性比较现存原版文件、包归属、同版本可信软件包和备份，再定恢复方案。不能验证原始状态则停止。

### 3.4 恢复原版并确认正常后，卸载旧 Engine 软件包

仅当 3.1/3.2 已成功停止、3.3 已处理必要历史补丁，并已确认从 LAN 查询及实际网站访问正常时，使用系统对应命令：

```sh
# OpenWrt 24.10（不要加 --autoremove / --force-depends）
opkg remove tgeek-dns-engine
```

```sh
# OpenWrt 25.12（检查交互中计划删除的依赖，不同意则取消）
apk del --interactive tgeek-dns-engine
```

不要卸载 mosdns、luci-app-mosdns、nikki、luci-app-nikki；如果只是升级 TGEEK MosDNS Rules，也不要卸载它。包管理器提示其他应用依赖或冲突时先停止。卸载后再次执行第 1 节检查。

### 3.5 历史残留目录安全处理

下列是可能的数据或备份，**并非全部可直接删除**：

- /etc/tgeek-dns、/etc/tgeek-dns-engine、/usr/libexec/tgeek-dns-v21、/usr/share/tgeek-mosdns：旧组件目录，只有确认恢复完成、不在进程/服务/配置/cron/防火墙引用中、具体文件不属于仍安装的软件包，才可归档隔离。
- /etc/mosdns/tgeek-ads-backup、tgeek-custom-local-backup、tgeek-luci-backup、tgeek-v22-safe-backup：历史恢复资料，建议保留离线备份。/etc/mosdns/rule 和 cache.dump 属原生 MosDNS 数据范围，不要整目录删除。
- /root/tgeek-dns-integration、tgeek-dns-cleanup.latest、tgeek-dns-v3-alpha1-install.*、tgeek-cleanup-*：历史安装/备份，确认不再需要后可归档；不要把其他 TGEEK UI、Docker 防火墙、白名单恢复、网络脚本当 DNS 残留。

检查具体文件的软件包归属，示例：

```sh
# 25.12
apk info -W /usr/libexec/tgeek-mosdns-releases.py
# 24.10
opkg search /usr/libexec/tgeek-mosdns-releases.py
```

若文件属于 luci-app-tgeek-ui 等仍使用的应用，保留。对于单个确认不再使用的目录，优先移动到已有备份目录、验证重启后网络无异常，再考虑删除。不要直接运行 rm -rf /etc/tgeek*、rm -rf /etc/mosdns 或 nft flush ruleset，也不要重置 Nikki 的 UCI/订阅/设备列表。仅有目录存在不代表仍在接管；恢复事务日志未清楚之前不能移动或删除。

## 4. 与 Nikki 共存及验收

### 会不会影响应用分流和设备分流？

- TGEEK MosDNS Rules 是 DNS 规则订阅与 MosDNS 配置生成器；不修改 Nikki 应用分流、策略组、节点、设备/MAC/IP ACL、流量劫持配置，也不主动操作 Nikki 服务。MRS 转换仅调用已经安装的 Mihomo 转换命令，不启动它。
- 下载和生成文件通常不改变 DNS；如果已接管且主动启用了订阅更新后自动应用，则可能自动重新加载。应用/恢复仅主动修改 mosdns.config.configfile，重启原生 MosDNS。原生钩子仍可能重载 DNS 劫持及 dnsmasq，产生短时 DNS 中断。
- DNS 规则不等于 Nikki 路由规则：国内/国外 DNS 的返回地址、CDN、Fake-IP 与真实 IP 会影响基于域名/IP/GeoIP 的流量匹配和体验。因此不能保证所有应用、设备实际出口完全不变。具体见 [Mihomo DNS 配置](https://wiki.metacubex.one/config/dns/) 和 [路由规则](https://wiki.metacubex.one/config/rules/)。
- 代理设备与绕过设备若使用相同 MosDNS，上游为 Nikki 127.0.0.1:1053 Fake-IP 时，绕过设备也可能收到不能直接访问的虚拟 IP。此插件不实现按设备选择 DNS 入口、不改变 Nikki ACL；旧 Engine 曾提供的独立绕过 DNS 通道不会由本插件自动重建。不能把旧 Engine 恢复后的分流表现等同于旧接管模式。保留绕过端的真实 DNS 路径或根据实际环境安排独立 DNS 入口，需要在目标机单独配置和验证。
- MosDNS 广告拦截影响使用它的所有客户端，包括某些不走 Nikki 的设备；保留原生白名单与必要的智能家居/打印机域名。YouTube 专项默认关闭；广泛的广告/国外域名规则可能影响登录、电视、打印和 CDN。
- 本插件不修改 Nikki 的 rule-providers。建议优先用国外 DNS（保护国内）分类导入公共服务规则，而不是将整份 geolocation-!cn、Apple、Microsoft 等全球域名列表设为强制国外。强制国外规则可覆盖普通国内判定；原生白/灰名单及广告处理仍有优先关系。仅导入有对应域名语义的规则，不导入 Fake-IP filter、IP、进程等非 DNS 规则。

### 建议验证顺序

1. 旧补丁恢复以后先从普通代理设备与 Nikki 绕过设备分别测试现有原生 DNS、国内 CDN、国外服务和设备 ACL，保留结果作为基线。核对原生 DNS 端口与实际监听。
2. 安装 V1.0.1 但不应用。先仅更新少量国内和广告规则，更新失败或规则为空时暂时停用该源；国外公共规则先用“保护国内”组。
3. 如需真实应用，从“保留原生 GeoSite 与回退（native-fallback）”开始，国内上游选择阿里/腾讯或继承原生；国外上游继续使用管理员实际设置，不由本插件自动写成 1053。确认运行正常后再开启配置联动、自动更新/应用。
4. 用真实 LAN DNS 地址测试（下面需替换为自己的 LAN IP）；代理与绕过设备均执行，按设备实际配置测试 A、AAAA、UDP、TCP，核对 Fake-IP 是否落在现配置的范围内：

```sh
dig @192.168.2.1 www.baidu.com A
dig @192.168.2.1 www.apple.com.cn A +tcp
dig @192.168.2.1 www.google.com A
dig @192.168.2.1 www.google.com AAAA +tcp
```

5. 对照 LuCI MosDNS 查询日志、TGEEK 实时统计、Nikki 连接/规则命中及实际网站访问；必要时核对 WAN 真实出口、IPv6、代理关闭和重启行为，试用 HP/爱普生、智能设备、局域网域名和 DDNS。DNS 查询成功不等于设备绕过或代理实际出口正确，不能视为无 DNS 泄露证明。

### 新版接管后出现异常

在本地管理入口先关闭联动和自动任务，再安全恢复：

```sh
tgeek-mosdns-rules follow off
tgeek-mosdns-rules auto_apply off
tgeek-mosdns-rules schedule off
tgeek-mosdns-rules restore
tgeek-mosdns-rules status
```

检查原生 DNS/实际客户端恢复后，若确需卸载新版，使用 `opkg remove luci-app-tgeek-mosdns-rules`（24.10）或 `apk del --interactive luci-app-tgeek-mosdns-rules`（25.12）。不要在 managed JSON 仍被运行中的 MosDNS 使用时卸载或删除规则文件。保留快照以便排障。
