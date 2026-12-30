# TGEEK MosDNS Rules 安装与升级（V1.0.9-preview.2 测试版）

[预览版 Release](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/tag/v1.0.9-preview.2) · [旧补丁清理与 Nikki 共存](legacy-cleanup.md) · [项目首页](../README.md)

## 1. 选择软件包

| 系统（x86/64） | 软件包管理器 | V1.0.9-preview.2 安装包 |
| --- | --- | --- |
| OpenWrt 24.10.x（含 24.10.0/24.10.1） | opkg | `luci-app-tgeek-mosdns-rules_1.0.9-r2_all.ipk` |
| OpenWrt 25.12.x（含 25.12.0 及后续正式维护版本） | apk | `luci-app-tgeek-mosdns-rules-1.0.9-r2.apk` |

24.10.0/24.10.8 和 25.12.0/25.12.6 SDK 构建验证。安装器按系列识别任意数字补丁版本，25.12.7、25.12.8、25.12.99 等均选择同一个 APK，不限制最大补丁号；未实测所有维护版本、第三方固件和其他架构，不支持 RC、SNAPSHOT 或其他大版本。不要混装 APK/IPK。先检查：

```sh
cat /etc/openwrt_release
df -h /overlay /tmp
command -v apk || command -v opkg
```

- 原生 MosDNS 及其 LuCI 必须与当前固件匹配；本插件不会安装/替换原生 MosDNS 核心，不接管 Nikki。
- 安装依赖为 `luci-base rpcd python3 curl bind-dig ca-bundle zstd`。从 V1.0.3 起，CA 根证书和 zstd 正式纳入依赖，确保 TLS 校验和压缩文本解析组件齐全。Mihomo 仍是可选的域名 MRS 二进制转换工具，不自动安装或更换 Nikki；常规文本订阅不需要 Mihomo。
- 新安装不自动接管 DNS；已经安装 TGEEK MosDNS Rules 1.0.0/preview 的设备可正常升级（保留原有规则及设置）；如仍在运行旧 TGEEK DNS Engine 或旧 MosDNS 脚本补丁，先参照[迁移文档](legacy-cleanup.md)安全恢复，不能叠加接管。
- 升级前备份，不要在生产路由器没有本地管理入口时执行 DNS 接管。规则订阅、配置联动和自动应用是独立功能。

V1.0.9-preview.2 完善 [独立分流与设备广告过滤](DEVICES.md)：关闭广告无需关闭分流，也不需要再返回原生 MosDNS 修改广告开关；可指定 IPv4/IPv6 设备豁免。在 TGEEK 点击验证并应用即可同时保存当前设置。

## 2. 在线安装（GitHub 直连）

通过 SSH 登录路由器，以 root 执行。下载正式版固定分支的脚本，确认来源后再执行，不使用 curl | sh。

```sh
(
set -e
cd /tmp
URL='https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.9-preview.2/install-online.sh'
curl -fLsS --connect-timeout 15 --max-time 120 -o tgeek-mosdns-rules-install.sh "$URL"
sh tgeek-mosdns-rules-install.sh
)
```

还没有 curl 时，将下载命令换为：

```sh
wget -O /tmp/tgeek-mosdns-rules-install.sh 'https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.9-preview.2/install-online.sh' &&
sh /tmp/tgeek-mosdns-rules-install.sh
```

询问时输入 y 确认。安装器自动识别系统，检查依赖，从原有可信软件源补齐缺项（不修改软件源、不全量升级），校验选中的安装包 SHA256，再安装。若软件源错误、依赖不足或校验失败，会停止。安装不会自动接管 DNS；已有接管配置按其原设置运行。

## 3. 在线安装（GitHub 代理加速）

GitHub 建连失败、SSL EOF 或 Release 下载超时时，可选管理员信任的第三方 HTTPS 加速服务。下面以 `gh-proxy.com` 为例，**两处都要使用相同前缀**：第一处负责下载安装脚本，第二处通过 `TGEEK_GITHUB_PREFIX` 传递给安装器，用于下载 Release 包和 SHA256SUMS。

```sh
(
set -e
cd /tmp
PREFIX='https://gh-proxy.com/'
URL='https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.9-preview.2/install-online.sh'
curl -fLsS --retry 2 --connect-timeout 15 --max-time 120 -o tgeek-mosdns-rules-install.sh "${PREFIX}${URL}"
TGEEK_GITHUB_PREFIX="$PREFIX" sh tgeek-mosdns-rules-install.sh
)
```

如果路由器没有 curl：

```sh
(
set -e
cd /tmp
PREFIX='https://gh-proxy.com/'
URL='https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.9-preview.2/install-online.sh'
wget -O tgeek-mosdns-rules-install.sh "${PREFIX}${URL}"
TGEEK_GITHUB_PREFIX="$PREFIX" sh tgeek-mosdns-rules-install.sh
)
```

- 也可以把 PREFIX 改为其他已验证、受信任的 HTTPS GitHub 加速地址（格式为 `https://加速域名/`，末尾必须有斜杠）。第三方服务的可用性、内容和信任状态并非项目保证。
- 镜像仅代理 GitHub 下载，不加速系统软件源，不会改变 Nikki 的规则、节点或设备配置，也不改变插件订阅更新地址。
- 发行版为第三方非 OpenWrt 官方签名包。镜像若同时提供包和 SHA256SUMS，匹配仅说明两者一致，不证明发布者身份。优先在可直连 GitHub 的可信电脑独立获取官方 Release 的 SHA256SUMS，并对实际脚本/安装包校验；不信任镜像时采用下面的离线传输方式。不要用 curl -k、wget --no-check-certificate 或强制忽略校验。
- 若目标路由器自身无法解析域名，先在其他可联网的电脑下载后离线传入，不必改动主路由 DNS 来安装。

## 4. 离线安装（本地安装包）

### 4.1 下载与传输

在可以访问 GitHub 的可信电脑打开[预览版 Release](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/tag/v1.0.9-preview.2)，下载与路由器匹配的软件包以及 SHA256SUMS。

| 文件 | GitHub 直连 | 第三方加速（可选） |
| --- | --- | --- |
| IPK | [下载 IPK](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/download/v1.0.9-preview.2/luci-app-tgeek-mosdns-rules_1.0.9-r2_all.ipk) | [加速 IPK](https://gh-proxy.com/https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/download/v1.0.9-preview.2/luci-app-tgeek-mosdns-rules_1.0.9-r2_all.ipk) |
| APK | [下载 APK](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/download/v1.0.9-preview.2/luci-app-tgeek-mosdns-rules-1.0.9-r2.apk) | [加速 APK](https://gh-proxy.com/https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/download/v1.0.9-preview.2/luci-app-tgeek-mosdns-rules-1.0.9-r2.apk) |
| SHA256SUMS | [下载校验文件](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/download/v1.0.9-preview.2/SHA256SUMS) | [加速校验文件](https://gh-proxy.com/https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/download/v1.0.9-preview.2/SHA256SUMS) |

在路由器创建独立目录：

```sh
mkdir -p /tmp/tgeek-mosdns-rules-offline
```

通过 LuCI 支持的本地上传功能、SFTP/SCP 或 U 盘将包及 SHA256SUMS 放进该目录。SCP 示例（在电脑执行，替换路由器 IP；Dropbear 不支持 SFTP 时用传统 SCP 的 -O）：

```sh
scp -O luci-app-tgeek-mosdns-rules-1.0.9-r2.apk SHA256SUMS root@192.168.2.1:/tmp/tgeek-mosdns-rules-offline/
```

上例用于 25.12；24.10 换成 IPK 文件名。若 GitHub 无法直连，加速下载也可通过上一表使用，但建议从独立可信渠道核对校验和。仅使用有权管理的路由器地址。

### 4.2 OpenWrt 24.10.x（IPK）

```sh
(
set -e
cd /tmp/tgeek-mosdns-rules-offline
PKG='luci-app-tgeek-mosdns-rules_1.0.9-r2_all.ipk'
awk -v p="$PKG" '$2==p || $2=="*"p {print; n++} END {if(n!=1) exit 1}' SHA256SUMS > package.sha256
sha256sum -c package.sha256
opkg install "./$PKG"
)
```

### 4.3 OpenWrt 25.12.x（APK）

```sh
(
set -e
cd /tmp/tgeek-mosdns-rules-offline
PKG='luci-app-tgeek-mosdns-rules-1.0.9-r2.apk'
awk -v p="$PKG" '$2==p || $2=="*"p {print; n++} END {if(n!=1) exit 1}' SHA256SUMS > package.sha256
sha256sum -c package.sha256
apk add --allow-untrusted "./$PKG"
)
```

`--allow-untrusted` 仅在这次安装已核验来源的第三方 APK 时使用，不修改全局信任配置；不能用它绕过来源真实性核验，也不能用来安装来路不明的依赖。

### 4.4 离线包安装但路由器仍可访问软件源

如果缺少依赖，先从路由器现有可信软件源补齐，再执行上述校验与安装。24.10：

```sh
opkg update && opkg install luci-base rpcd python3 curl bind-dig ca-bundle zstd
```

25.12：

```sh
apk update && apk add luci-base rpcd python3 curl bind-dig ca-bundle zstd
```

无需全量升级。出现依赖/ABI 冲突时停止，检查固件对应软件源，不使用强制依赖选项。也可直接使用 LuCI → 系统 → 软件包 → 上传软件包安装已核对 SHA256 的对应包；如 LuCI 不支持安装未签名 APK，使用上面的 SSH 命令。

### 4.5 路由器完全断网

如果七项依赖及其递归依赖已经安装，4.2/4.3 的本地包即可使用。先用相应包管理器查询：

```sh
# 24.10
opkg list-installed | grep -E '^(luci-base|rpcd|python3|curl|bind-dig|ca-bundle|zstd) '
# 25.12
apk info -e luci-base rpcd python3 curl bind-dig ca-bundle zstd
```

如果没有依赖，要在另一台联网设备上从**与目标机固件版本、架构、软件源一致**的可信官方/固件仓库备齐缺失包和所有递归依赖，核对官方发布的签名/校验值后上传到单独的 deps/ 目录。不要从任意版本的仓库混装 libc、Python 或其他核心包。没有完全匹配的依赖包时停止，不能靠跳过依赖检查实现离线安装。对于已验证并完整备齐的一组本地依赖，24.10 可通过 `opkg install ./deps/*.ipk`，25.12 可通过 `apk add --no-network ./deps/*.apk` 安装（若可信官方包签名验证失败，排查信任链，不要盲目添加 --allow-untrusted）。再执行相应 TGEEK 包安装命令。若目标机连软件源索引也没有且 opkg 需要在线拉取其他依赖，必须先准备完整离线仓库/索引或恢复可信源连通性。

V1.0.9-preview.2 离线安装包不附带全部依赖、MosDNS 或第三方订阅数据库。完全断网时新装插件可以打开界面，但订阅下载仍需网络；不能将空规则当作已生效规则。已有有效数据/快照的升级设备则应保留原数据。

## 5. 安装后验证（不直接启用接管）

```sh
command -v tgeek-mosdns-rules
command -v dig
dig -v
tgeek-mosdns-rules status
uci -q get mosdns.config.configfile
ps w | grep '[m]osdns'
```

打开 LuCI → 服务 → TGEEK MosDNS Rules，刷新页面。新安装应显示原生模式；升级设备可能继续显示以前的接管模式。更新订阅后确认各源有效条目和生成数，再根据[共存与验收步骤](legacy-cleanup.md#4-与-nikki-共存及验收)选择性应用，初期不启用自动应用。

若此前安装过其他 TGEEK DNS 补丁，先阅读[清理与迁移文档](legacy-cleanup.md)，不能通过删除整个 /etc/mosdns 或重置 Nikki 来解决冲突。

## 6. 订阅下载设置（V1.0.9-preview.2）

默认直连，不继承系统代理。若需 Nikki 本机代理认证、GitHub 加速、私有仓库只读 Token，以及规则目录精简后的历史订阅管理，见[订阅下载设置与排障](downloads.md)。


## 7. 只检查或补齐依赖（不升级插件、不接管 DNS）

已经安装可用的 V1.0.2 或 V1.0.3 时，也可以独立使用新版安装器：

```sh
cd /tmp
curl -fLsS -o tgeek-mosdns-rules-install.sh https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.9-preview.2/install-online.sh &&
sh tgeek-mosdns-rules-install.sh --check-deps
```

上述命令仅检查路由器的包登记、HTTPS 支持、CA 文件以及 Python、dig、zstd 运行能力，不安装任何软件包。若缺少依赖，确认使用已有可信软件源后执行：

```sh
sh /tmp/tgeek-mosdns-rules-install.sh --deps-only
```

只安装缺少的依赖及系统包管理器正常解析的递归依赖；不重新下载/安装 TGEEK 软件包，不运行 TGEEK 应用/恢复操作，也不修改 MosDNS 或 Nikki 配置。全齐且健康则跳过软件源更新。系统包管理器仍可能执行依赖软件自身的正常安装脚本，建议生产环境安排维护窗口；不执行系统全量升级或强行替换 curl/libcurl。未登记的包自动补齐；登记但无法运行的组件会明确报告并停止，由管理员核对软件源/固件后修复。HTTPS 证书验证不得禁用。

curl 的 `--compressed` 能力是固件编译选项，在 V1.0.2 及后续订阅下载器中不再要求此参数。补装 zstd 解决普通 Zstandard 压缩文件的解析，不会给已有 libcurl 增加编译时禁用的压缩能力；域名 MRS 转换仍依赖已有 Mihomo 转换器（如果实际需要）。没有 curl 时，用本说明前文的 wget 下载方式获取安装器。

## 8. 广告样本黑洞成功但计数为零（V1.0.4 起）

旧版出现 `Isolated statistics did not record the DNS sample` 且总计数已增加、ads 为 0 时，不要重装依赖、关闭原生广告或手改运行配置。升级后重新点击「保存并应用」。新版会尝试多个真实规则候选并观察每次新增计数。黑洞成功但 TGEEK 来源未确认时会明确显示提示；仍必须满足 UDP/TCP 真 IP 和 DNS 总计数验证、广告实际黑洞响应及运行后健康检查。

验证命令（LAN SSH）：

```sh
tgeek-mosdns-rules preview native-fallback ali
tgeek-mosdns-rules test
# 隔离测试通过后，确认允许短暂重启 DNS 再执行：
tgeek-mosdns-rules apply native-fallback ali
tgeek-mosdns-rules verify
```

`ad_attribution=counter_observed` 表示探测窗口内 TGEEK 广告计数增加；`unconfirmed` 表示真实黑洞响应已验证，但未观察到 TGEEK 广告计数增加，可能由原生、hosts 或其他规则处理。实时广告统计仍显示真实值，不会将原生拦截计入 TGEEK。

## 9. V1.0.9-preview.2 原生保存应用兼容与验收

**升级不需要卸载 V1.0.5 或 V1.0.4。** 保留订阅、规则快照、运行配置、联动和自动应用偏好；安装程序只适配原生页面并更新 TGEEK 守护进程，不主动重启 MosDNS。若已有联动因实际设置/规则改变而触发，它仍按原逻辑运行。

1. 在 TGEEK MosDNS Rules 检查「原生 LuCI 兼容」显示「已识别 TGEEK 托管路径」。
2. 确保没有尚未保存的原生 MosDNS 编辑，再点击「保存并应用」。观察正在准备、隔离验证、切换、重启、实际 DNS 验证等后台阶段。
3. 显示「已实际加载（验证通过）」及应用完成、PID、规则数量后，无须回到原生页面再次保存。完全相同的配置重复应用，正常应显示「规则未变化，运行验证通过（未重启）」。
4. 重新打开原生 MosDNS，必要时使用浏览器强制刷新（不要在仍有未保存编辑的页面刷新）。配置文件下拉框应显示「TGEEK 规则托管」。不改任何设置直接点「保存」或「保存并应用」，MosDNS 不应产生新的 UCI 变更，也不应触发全局应用倒计时。若只有其他插件存在待应用项，则保留原有待应用项并提示单独处理；若此前已保存真实 MosDNS UCI 修改，则继续正常应用。
5. 真实修改原生选项时正常保存应用，原生配置联动开启后等待其同步及健康验证。原生 UCI 快照、DNS 上游及端口不由兼容补丁修改。原生规则文件单独保存但没有 UCI 变更时，由既有配置联动检测文件变化（如已开启）。由于 MosDNS 仍是原生服务，真实配置改变可能短暂重启；不将 90 秒 LuCI 全局倒计时当作 TGEEK 应用进度。
6. 如提示页面配置已更新或会话存在旧配置路径待提交，查看 LuCI 全局待应用配置，保留需要的其他编辑，明确处理冲突后刷新。适配不会自行清空待应用项，也不会覆盖旧路径。若只读状态 RPC 不可用，适配后的表单暂时禁止提交；刷新仍失败时检查 rpcd、软件包版本与登录账号权限（需 TGEEK 只读权限），或用下文命令关闭前端适配。主动退出托管请用 TGEEK 中的「恢复原生 MosDNS」，而不是直接从原生下拉框覆盖托管路径。

LAN SSH 查询（只读）：

```sh
tgeek-mosdns-rules native-ui status
# 独立检查 SSH/root 可见的路径及是否有事务或未提交的修改
printf '{}\n' | tgeek-mosdns-rules rpc native_form_state
tgeek-mosdns-rules status | python3 -c '
import json,sys
d=json.load(sys.stdin)["result"]
a=d["integration"]
for k in ("phase","active","config_verified","native_snapshot_ok","runtime_verified","pending_rules","configured_path","running_pids"):
    print(k,":",a.get(k))
print("应用进度:",d["application_progress"])
'
uci changes mosdns
```

预期 `phase=active`，`active/config_verified/native_snapshot_ok/runtime_verified=True`，`pending_rules=False`。如果仅当前进程未经验证，请点击「验证运行中的规则」或执行 `tgeek-mosdns-rules verify`，它不会重启 DNS。原生 LuCI 会通过 RPC 会话保存变更，因此 SSH 的 `uci changes` 为空不代表浏览器其他会话没有待应用项。

### 原生前端适配的退出及排查

兼容实现只在已识别的原生 JS 表单布局中插入可逆的前端适配代码，不覆盖原生文件的其他内容。不支持、文件不存在或检测到非本插件的修改时，不强制覆盖。V1.0.5 的完整 V1 补丁会自动迁移到 V2；曾主动禁用兼容补丁的设备仍保持禁用。原生 MosDNS 升级后守护进程会再检测；浏览器已有页面必须重新加载。

```sh
# 查询，不改变 DNS
tgeek-mosdns-rules native-ui status
# 关闭前端兼容并移除本插件的完整补丁（不恢复 DNS、不重启 MosDNS）
tgeek-mosdns-rules native-ui disable
# 重新启用并尝试适配
tgeek-mosdns-rules native-ui enable
```

卸载前仍按原流程先恢复原生 MosDNS，再停止/卸载 TGEEK；卸载脚本会尝试移除前端适配。若适配状态为 unsupported，保持原生文件不变；请不要在原生页面不识别配置路径时保存，使用 TGEEK 应用/恢复并反馈实际 MosDNS LuCI 版本。若补丁被其他插件改动导致无法安全逆向移除，应先检查原生包版本与文件，不盲目覆盖。

V1.0.9-preview.2 不更改 MosDNS 核心、原生 init 脚本、Nikki、OAF、DHCP、防火墙、IPv6 网络配置或监听端口；仅在 TGEEK 托管配置中按独立开关及设备源 IP 控制补充分流与广告决策。兼容性仍需在实际路由器的浏览器中验证。

## 保留 V1.0.7 广告订阅保护

在订阅行关闭安全保护并确认，再点击更新；检查安全过滤统计并按原流程应用。默认保护开启，旧规则在更新成功前保留。关闭可能影响正常视频或登录。

## DNS 健康验证失败：先检查劫持，不绕过验证

如 MosDNS 监听 53、Mihomo 监听 1053，而 nft 显示 53 重定向到 1053，且 MosDNS 查询计数为 0，应先检查 DNS 劫持设置。TGEEK 不自动修改 Nikki 或防火墙；在确定 MosDNS 为主入口时，手动关闭竞争性 DNS 劫持并验证原代理分流。若使用 Fake-IP 专用 DNS，请确认架构适配。

新版独立设置区和 LuCI 页脚提供「保存并应用」；仅保存会持久化开关，应用失败时旧运行配置保持。升级后刷新页面或重新登录，确认版本显示 1.0.9-r2。页面「检查 DNS 监听（只读）」可查看当前监听与回滚前记录；重定向线索仅为可疑配置，不等于单个查询必然被截获。
