# TGEEK MosDNS Rules

**独立规则订阅与 MosDNS 实际调用 · 1.0.9 正式版（须在目标设备验证）**

适配 OpenWrt x86/64 24.10.x / 25.12.x 正式维护版本；使用 24.10.0 基线 IPK 和 25.12.0 基线 APK，并以 24.10.8、25.12.6 SDK 复核构建。APK 不锁定某个 25.12 补丁版本。此前用户已验证的原生自动生成模式为 OpenWrt 25.12.6、MosDNS 5.3.4-r15、luci-app-mosdns 1.7.15-r1；新版本需在目标路由器重新验证。安装不接管 DNS。使用原生 MosDNS 服务的自定义配置入口完成实际加载，不修改原生启动脚本。

## 1.0.9：纯分流兼容、广告控制及设备豁免

- 基于通过 CI 的 V1.0.9-preview.2 构建正式版，软件包 1.0.9-r3，方便从预览版 1.0.9-r2 正常升级。
- 独立设置区及 LuCI 页脚提供「保存并应用」，也可仅保存；校验开关读回结果，包括关闭广告过滤。应用失败保留旧生效配置，显示已保存与生效状态。纯分流 UDP/TCP 精确配置身份检测与统计验证分离，广告开启仍执行广告样本与计数验证。
- 新增只读 DNS 监听诊断（当前与最近回滚前记录），识别 53→1053 等竞争重定向线索；不修改 Nikki 或防火墙，不放宽严格运行验证。新增广告订阅覆盖和高过滤率提醒。

- 独立开关控制补充分流与广告规则；广告关闭时停用原生 adlist 与 TGEEK 广告订阅，即使广告订阅尚无有效文件也不阻断分流生成及应用。保留原生手动 blocklist、Hosts、PTR 及 HTTPS TYPE65 防护。
- 支持按 IPv4/IPv6 地址或 CIDR 豁免广告过滤，可从当前 DHCP 租约及 LAN 邻居表选择设备。设备仍执行正常 DNS 分流；采用共享缓存保护，避免豁免设备的广告域名结果影响普通设备。
- 模块暂停保留订阅配置、历史、下载文件、原生 export；暂停的来源不参与全量更新或运行生成，仍可单独手动更新订阅。
- 保留 1.0.7 每个广告订阅的独立安全保护、显式例外、数量下降保护及现有配置联动、隔离验证、事务回滚。完全不新增 Nikki 广告联动，不修改 Nikki、原生 DNS 端口、防火墙或 DHCP。
- **同一 APK 支持 OpenWrt x86/64 25.12.x 所有数字补丁版本的安装检测**（包括 25.12.6、25.12.7、25.12.8 及后续，不限定最大补丁号）。24.10.x 同理采用 IPK。基础 SDK 用于通用打包，不代表未来固件与 MosDNS 定制核心已实机验证；依赖及运行健康检查仍保留。
- [设备豁免与独立控制的使用及验收](docs/DEVICES.md) · [在线、加速及离线安装文档](docs/INSTALL.md)。

## 1.0.7：广告订阅独立安全保护

默认保持保护开启；在广告订阅行点击关闭安全保护并确认，再更新订阅，可保留 Google Video 等域名。开启保护后也需更新；更新成功前保留旧规则。关闭可能影响视频和登录。数量下降保护仍保留，显式切换回保护模式时按旧规则过滤后的数量比较。

## 1.0.6：原生 MosDNS 无修改不再重复保存应用

- 修复 V1.0.5 仅拦截表单保存、但 LuCI 页面级「保存并应用」仍会调用全局应用流程的问题。TGEEK 已托管且当前会话没有 MosDNS 待应用 UCI 项时，跳过全局应用和倒计时，不重启 DNS。
- 新增轻量只读状态 RPC，独立比较路由器 UCI 和当前浏览器会话的配置路径；识别过期页面、待提交的旧配置路径、SSH 未提交修改及正在执行的 TGEEK 事务。冲突时提示处理后刷新，不自动清除或覆盖配置。
- 原生实际修改仍保留 LuCI 原生保存、受检/不受检应用模式、既有联动；已单独保存的 MosDNS 修改也可继续正常应用。无 MosDNS 待应用项时，不替用户应用或撤销其他插件的待应用项。
- 自动将完整的 V1 前端补丁迁移至 V2，保留禁用选项与其他文件内容；不支持或已被修改的布局保持原样。TGEEK 分开显示当前规则已加载、新规则待应用、原生设置待同步。
- **规则管理只在 TGEEK 验证并应用即可；只有修改原生 DNS 参数才在原生 MosDNS 保存，并开启配置联动。** DNS 核心、规则、上游、回滚、Nikki 和网络设置保持 V1.0.5 不变。
- 升级后先刷新浏览器再检查[安装文档中的验收步骤](docs/INSTALL.md)。CI 与模拟 LuCI 测试不等同于实体路由器浏览器实测。

## 1.0.5：保存应用、真实状态及原生 LuCI 兼容

- 原生 MosDNS 配置文件下拉框动态显示「TGEEK 规则托管」，沿用原生的国内/国外 DNS、高级和 API 配置字段；无需修改 DNS 规则、分流策略或原生启动脚本。
- 已托管时，无编辑直接保存不写入 MosDNS UCI；如果页面打开后 TGEEK 已切换配置路径，则拒绝过期页面保存并提示刷新。真正改变原生设置仍走原生 LuCI 保存及既有配置联动机制，联动关闭时需自行同步。要退出托管，请先在 TGEEK 中恢复原生，再选择原生/自定义配置。
- 应用任务展示准备、隔离测试、切换、重启、实际 DNS 验证及失败回滚阶段。仅在事务完成、配置及快照校验通过且当前 PID 的 DNS 已验证时显示验证通过；新规则待应用、原生设置待同步、进程重启后待验证、原生和失败状态都单独显示。
- 完全相同且已验证的配置再次应用时，检查快照并重新进行运行中 DNS 健康检查，不重启服务。真实规则变化仍遵循 V1.0.4 隔离/正式验证和回滚。
- 原生 LuCI 适配采用可逆、受布局检查保护的最小前端补丁（仅作用于 `/www/luci-static/resources/view/mosdns/basic.js`，不支持的布局保持原样）。安装及守护进程自动检测适配；可关闭并逆向恢复，卸载尝试移除本插件自身补丁。不会额外修改原生 UCI、Nikki、DHCP、OAF、IPv6、防火墙或端口。
- 升级后刷新 LuCI 页面（必要时强制刷新浏览器缓存），检查兼容状态，验证运行规则。无须为了确认 TGEEK 已应用而返回原生 MosDNS 点击保存。具体见[安装升级及原生表单验收](docs/INSTALL.md)。

## 1.0.4：广告样本验证与统计归属修复

- 修复隔离测试已正常返回黑洞、总 DNS 计数正常，但首个广告样本由原生/hosts 等路径处理、TGEEK 广告计数为 0 时错误阻止应用的问题（用户实测 MosDNS v5.3.4-r15）。
- 从实际广告规则中分散选择最多 12 个不同域名，逐个检查黑洞应答和计数差值，短暂等待计数刷新；优先选择 TGEEK 广告计数确实增加的样本。
- 如果出现实际黑洞应答且 DNS 总计数增加，但候选样本均未增加 TGEEK 广告计数，则标记「黑洞响应正常，TGEEK 拦截来源未确认」。允许进入下一阶段 DNS 验证，不虚报广告命中；原生与 TGEEK 计数不相加。
- 保留隔离配置 SHA256、规则快照、UDP/TCP 实际解析、有效广告黑洞样本、总查询计数增量、切换后检查及失败回滚。不修改 DNS 上游、规则优先级、Nikki 或原生配置脚本。统计归属提示不等于证明每条 TGEEK 规则均命中，无需关闭原生广告拦截。

## 1.0.3：依赖补齐与安装自检（不改变 DNS 逻辑）

- 保留 V1.0.2 已修复的无 `--compressed` 下载器、10 项默认规则、既有配置及分流/回滚行为。curl 的压缩支持由固件编译决定，不靠强行替换 libcurl。
- APK/IPK 和 LuCI Makefile 完整声明七项依赖：`luci-base rpcd python3 curl bind-dig ca-bundle zstd`。由当前固件可信软件源自动选择匹配的 libcurl、TLS 库及 Python 模块；不额外安装 Nikki/Mihomo/MosDNS，不要求更换 TLS 后端。
- 新增 `sh install-online.sh --check-deps`（只读）和 `sh install-online.sh --deps-only`（确认后只补缺项、不下载安装 TGEEK、不修改 DNS 配置）。依赖已经齐全则不刷新源、不安装、不升级。
- 安装前验证 curl HTTPS、CA 证书文件、完整 Python 运行/认证模块、dig、zstd 命令可用。已登记但损坏或固件不兼容的组件明确提示并停止，不自动强制重装、更改源、跨版本升级 libcurl 或跳过 TLS 验证。
- 正常安装/离线包均声明相同依赖。完全断网时需要先准备与固件相符的完整依赖及递归依赖包；具体见[安装及依赖自检说明](docs/INSTALL.md)。

## 1.0.2：订阅可靠性与精简默认目录

- 修复精简 libcurl 不支持 `--compressed` 导致所有网络订阅失败的问题。默认直连，不继承系统代理或 curlrc；支持 Nikki 本地 HTTP/SOCKS5h 代理及可选账号认证、可信 GitHub HTTPS 加速前缀。
- LuCI 下载设置及连通性/内容检测；显示实际 HTTP、代理 CONNECT 状态及 curl/TLS 错误类型。区分后台任务完成、下载成功/失败、自动应用阻断/成功/未变化。测试下载不会修改规则或服务。
- 私有 GitHub 仓库支持按仓库设置只读 fine-grained PAT，经 GitHub 官方 Contents API 获取 raw 文件；第三方镜像永远不接收 Token。认证通过 LAN SSH 输入、仅存于 root 0600 文件，不返回 LuCI/日志。代理账号绑定已设置的本地代理端点。
- 单源失败沿用上一有效文件；任何已启用来源缺少有效文件时不发布新的 export、不切换实际运行配置。全部下载失败不自动应用。实际加载按照规则内容、类别与摘要判断，不受重叠统计变化影响。
- 默认目录从 62 项精简为 10 项：7 项默认开启（China List、Apple CN、Microsoft CN、Steam CN、爱普生中国区、涂鸦中国区、秋风 AWAvenue），3 项默认关闭（国外 AI 综合、国外综合 GeoSite、YouTube DNS 广告实验）。既有来源、开关、下载历史和自定义规则全部保留，退役的未启用历史来源默认隐藏，可在「历史订阅」管理/删除；仍开启的历史来源正常显示。特殊规则由管理员自行新增或从 Nikki 批量导入，个人规则不再预置到新装设备。
- [下载设置、私有认证和故障处理](docs/downloads.md)。保持原本的 DNS 应用、事务回滚与所有旧补丁恢复边界，不修改 Nikki 的应用分流、设备 ACL、节点、策略组或端口。

## 1.0.1：订阅中心与 MRS 兼容

- 新增经过地址核查的 MetaCubeX 服务/AI/国内 CDN/游戏/PT，以及个人 ziyong 规则和独立广告来源。所有新增源默认关闭，升级自动展示新目录，不覆盖原有开关、URL 或已下载文件。
- 新分类「国外 DNS（保护国内）」在已有强制国外、国内订阅和原生 CN 之后执行；原来的「指定国外 DNS」继续保留优先级。手动国内先于 TGEEK 强制国外，但原生白名单/灰名单及广告决策仍优先。公共规则不等于代理规则，不能保证实际 WAN 出口。
- MetaCubeX/wwqgtxx 已知 MRS 地址使用同源 LIST 文本，原始地址保留；其他域名 MRS 可使用已安装的 Mihomo 转换器离线转换（验证版本 v1.19.34，不启动代理服务）。IP-CIDR MRS、GeoSite DAT、正则/关键词、单标签 TLD、仅子域通配符等不能安全等价转换的规则不导入。支持 UTF-8、带 BOM 的 UTF-16、GZIP；普通 Zstandard 文本依赖可选系统 zstd，不自动安装 Mihomo 或 zstd。
- 批量导入常见 Nikki rule-providers URL 片段（不是全功能 YAML 解析器，不执行锚点），识别国内与广告名称；跳过 Fake-IP、私有、检测、IP、无效 GeoSite 引用及重复地址。所有新导入源关闭，先更新验证再启用。
- 展示原始行数、有效规则、跳过、规则重复/重叠、实际加载源计数；重叠按生成的国内/强制国外库统计，不等于完整或实际查询冲突，不含原生 GeoSite 的数量。
- 旧生效配置不强制切换，需更新选定源后验证并应用。保持所有已有依赖和回滚机制。

## 1.0.0 正式版：自动补齐安装依赖

本版基于 preview.8，将软件包修订号提升至 r9，允许已安装的预览版直接升级。保留订阅、用户选择和生效配置；首次安装仍需主动验证并应用。已有联动按原设置运行。

- APK/IPK 和 LuCI Makefile 正式声明 `luci-base`、`rpcd`、`python3`、`curl`、`bind-dig`；直接安装软件包时，系统软件包管理器也会解析依赖。
- 在线安装器在用户确认后检查已安装的软件包，仅缺失时刷新现有软件源索引并自动安装缺项；补齐后再次验证包状态、dig/curl/Python 模块。没有缺项则跳过索引更新。依赖失败时停止安装，不修改 DNS 配置。
- 即使 curl 尚未安装，也可先用系统自带 wget 下载安装器，确认后由安装器从原有软件源补齐 curl 和其他依赖。不会覆盖软件源、全量升级系统、跳过依赖或签名检查。
- 原生 MosDNS 仍由管理员按固件安装和管理，不自动更换其核心或 LuCI；依赖可用后仍需通过隔离和真实 DNS 测试才能应用规则。

## preview.7：OpenWrt 25.12.x 安装兼容

- 25.12.0 起的所有数字补丁正式版本统一选择 APK/apk，包括后续维护版本；24.10.x 继续使用 IPK/opkg。
- 官方 25.12.0 和 25.12.6 SDK 分别生成 APK 并做隔离依赖求解/安装验证，发布 25.12.0 基线 APK。24.10.0 和 24.10.8 两套 SDK 构建验证保持不变。
- 未来补丁号仅通过安装器识别逻辑测试，未发布版本无法预先实机验证。继续拒绝其他大版本、RC、SNAPSHOT 和非 x86/64；不强制依赖、不跳过 SHA256。
- 仅检测版本：`sh install-online.sh --check-version 25.12.8 x86/64`（不执行安装）。

## preview.6：OpenWrt 24.10.x 安装兼容

- 安装脚本不再仅允许 24.10.8；对 x86/64 的 24.10.0、24.10.1、24.10.2 等正式维护版本统一选择架构无关的 IPK，并检查 opkg 存在。
- 使用 24.10.0 基线 SDK 与 24.10.8 SDK 各自构建验证；发布 24.10.0 基线生成的 IPK。OpenWrt 25.12.6 继续使用 APK。
- 不使用强制依赖或强制架构选项。尚未验证其他 CPU 平台、24.10 RC/SNAPSHOT、其他固件大版本；目标机的 MosDNS 原生集成兼容性仍须隔离测试与真实查询验证。
- 仅检测版本可运行 `sh install-online.sh --check-version 24.10.0 x86/64`。

## preview.5：原生配置联动 + 实时命中数据

- 修复在 MosDNS 原生界面保存配置后切回自动 JSON，导致 TGEEK 规则不再实际加载的问题。新应用成功后开启配置联动（如曾主动关闭，则保持关闭）；升级自 preview.4 不自动切换，须重新验证并应用一次。
- 独立 procd 守护服务每 15 秒观察一次，连续两次配置状态稳定才执行。若原生服务在兼容补丁之外切回默认配置，联动可从新原生配置构建；正常使用应保持 TGEEK 托管路径。仍运行 managed 配置但原生 UCI 或持久化规则文件（包括原生白/黑名单、广告文件、GeoSite/GeoIP 数据）变化时先正常恢复原生再重新生成。继续使用 TGEEK 之前选择的策略及国内 DNS；若需由原生控制国内 DNS，请选择“继承原生”。
- 不接管未知自定义配置，不启动被停用或手动停止的 MosDNS；点击“恢复原生 MosDNS”会先关闭联动。自动重载失败会暂停联动，保留能恢复的原生配置并显示原因，不无限重试。
- 使用 MosDNS 原生 `metrics_collector` 的实时进程计数，区分 DNS 请求、TGEEK 广告拦截决策、国内及国外规则分支命中；展示原生统计的总请求及总拦截（与 TGEEK 计数不相加）。实际加载的每个来源与当前生成版本分开标记。新配置需通过隔离和实际运行的 DNS 样本及计数验证。
- 计数随 MosDNS 重启清零，包含健康检测请求；缺少数据时显示未确认而非 0。原生查询日志/统计继续由 MosDNS 管理，TGEEK 仅链接并读取汇总，无额外域名日志持久化。
- 保留 preview.4 的原生规则持久化快照及回滚保护。原生设置或规则文件的自动跟随与 TGEEK 订阅“更新后自动应用”独立，后者仍默认关闭。

## 核心功能

- 10 项常用规则目录；其他服务、设备、个人规则由管理员按需新增，旧版已保存的订阅保留。
- HTTPS 订阅、三类自定义规则、独立更新/停用/回退、规则来源与计数；识别 Hosts、AdGuard 常见域名格式、Mihomo/Clash 域名规则、MosDNS domain/full。
- 直接让 MosDNS 引用独立生成的国内、广告、指定国外规则文件。保留原生 hosts、手工白名单、GeoSite/GeoIP 规则（持久化快照）、灰名单、原生广告规则、远程上游、监听及 API 端口。
- **国内 DNS：** 阿里云 DoH、腾讯 DNSPod DoH、两者并发、继承原生上游。移除 Apple 专属 114 回退；Apple 中国区订阅命中后使用统一国内 DNS。仅选择阿里云/腾讯时替换国内上游；不会替换用户原有国外 DNS（例如 Nikki 1053 或 Cloudflare/Google）。
- **分流策略：** 默认保留原生 GeoSite 分流及回退；另可选择“指定国外域名，其他默认国内”。后者需要先配置国外规则或原生灰名单，否则部分国外业务可能无法访问。
- 应用前隔离 MosDNS 实例检测国内 A 记录（UDP/TCP、非 Fake-IP）及广告黑洞样本；应用后检查实际进程配置路径、实际监听 DNS UDP/TCP、广告样本；失败尝试恢复上一配置并检测。
- 显示已生成与已生效规则数量、运行配置和 PID；订阅更新后出现新规则可再次应用。每日 04:00 自动更新和“订阅更新后自动应用”独立、均默认关闭。自动应用仅在已有 TGEEK 生效配置时尝试，不会接管原生模式。
- YouTube 专项默认关闭；保护播放/auth 共用域名，DNS 拦截不能保证屏蔽视频内广告。

## 安装

正式发布分支：[release/v1.0.9](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/tree/release/v1.0.9)。
[Release 下载页](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/tag/v1.0.9)。
CI 验证 APK/IPK，包版本 1.0.9-r3，APK 测试使用 SDK 依赖求解器及隔离根目录。

### 完整安装文档

- [在线直连、GitHub 代理加速、离线 APK/IPK 安装与依赖补齐](docs/INSTALL.md)
- [旧 TGEEK DNS Engine / MosDNS 脚本补丁清理、升级迁移与 Nikki 分流验收](docs/legacy-cleanup.md)
- [订阅下载方式、代理认证、私有仓库与精简订阅](docs/downloads.md)

OpenWrt 24.10.x（x86/64）使用 IPK/opkg；25.12.x（x86/64）使用 APK/apk。已装同产品旧版可直接升级，不需要删除配置；若设备仍有旧 DNS Engine 或脚本接管补丁，先按照迁移指南完成恢复，不能叠加接管。

**在线直连：**

```sh
(
set -e
cd /tmp
curl -fLsS -o tgeek-mosdns-rules-install.sh https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.9/install-online.sh
sh tgeek-mosdns-rules-install.sh
)
```

**在线代理加速（仅选择自己信任的 HTTPS 加速站）：**

```sh
(
set -e
cd /tmp
PREFIX='https://gh-proxy.com/'
URL='https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.9/install-online.sh'
curl -fLsS --retry 2 --connect-timeout 15 --max-time 120 -o tgeek-mosdns-rules-install.sh "${PREFIX}${URL}"
TGEEK_GITHUB_PREFIX="$PREFIX" sh tgeek-mosdns-rules-install.sh
)
```

镜像第三方服务不保证可用，不是官方签名源。建议在可信电脑获取官方 Release 的校验值独立核验；SHA256 不能独立认证同时提供软件和校验文件的镜像。安装器自动补齐 `luci-base`、`rpcd`、`python3`、`curl`、`bind-dig`、`ca-bundle`、`zstd`。还没有 curl、需要离线文件、系统完全断网时见[完整安装说明](docs/INSTALL.md)。

## 使用和实际应用

1. 进入 LuCI → 服务 → TGEEK MosDNS Rules。
2. 更新已启用订阅，缺少有效规则时暂时停用该来源或更新成功；不要求启用实验规则。HP/YouTube 默认关闭。
3. 选择“保留原生 GeoSite 分流及回退”与“阿里云 DoH”（或腾讯/并发/继承原生），点击“保存并应用”。这是有明确确认的运行配置变更：先隔离测试、再切换 UCI 的 mosdns.config.configfile、重启原生 MosDNS 服务及检测。
4. 查看“已实际加载”、运行配置/PID、当前生效规则统计。“有新规则待应用”表示下载后尚未重新加载。
5. 为避免频繁重启，定时更新、更新后自动应用默认关闭。管理员可逐项启用；每次自动应用均进行隔离测试和回滚检查。手动更改规则开关及自定义域名后需要主动点击应用。
6. 生效配置持久保存在 `/etc/tgeek-mosdns-rules/managed/`，引用不可变规则快照。原生规则输入快照位于 `native-data/`，不依赖原生服务在自定义模式下生成 /var/mosdns。
7. 联动开启后，在原生 MosDNS 界面保留「TGEEK 规则托管」，仅修改需要调整的 DNS 参数并保存应用，等待约 15–30 秒稳定期及验证/重启时间。无参数修改无须再次保存。TGEEK 页面会重新显示实际加载、最近联动状态、广告拦截计数；未启用联动时仍需恢复原生再重新应用。

CLI（已安装并正常运行 MosDNS，不要与 LuCI 后台任务同时调用）：

```sh
tgeek-mosdns-rules status
tgeek-mosdns-rules update all
tgeek-mosdns-rules preview native-fallback ali
tgeek-mosdns-rules test
tgeek-mosdns-rules apply native-fallback ali
tgeek-mosdns-rules status
tgeek-mosdns-rules verify
tgeek-mosdns-rules restore
```

策略 `native-fallback` 或 `domestic-default`；国内 DNS `ali`、`tencent`、`both`、`native`。
定时更新 `tgeek-mosdns-rules schedule on|off`；更新后自动应用 `tgeek-mosdns-rules auto_apply on|off`；原生配置联动 `tgeek-mosdns-rules follow on|off`。

## Nikki 共存与安全边界

TGEEK 订阅只控制 DNS 规则，不改 Nikki 的应用分流、策略组、节点、rule-providers、MAC/IP 设备分流或 ACL。DNS 返回的真实 IP/Fake-IP/CDN 仍可能影响实际流量命中与访问；尤其 MosDNS 统一转发到 Nikki 1053 时，绕过设备也可能获得 Fake-IP，需逐设备验证。TGEEK Rules 不提供旧 Engine 的按设备独立 DNS 入口，不自动改动 Nikki。详情见[共存及验收](docs/legacy-cleanup.md#4-与-nikki-共存及验收)。


- 应用/恢复仅主动修改 `mosdns.config.configfile`。通过原生服务重启，它会按自己已有配置重新执行 DNS 劫持、dnsmasq 重载等钩子；可能短暂影响全网 DNS。TGEEK 不直接修改 Nikki、防火墙、DHCP、DNS 监听端口、MosDNS 启动脚本或原生 UCI 的其他字段。
- 当前使用独立持久化自定义 JSON；联动会重新生成而不是即时热更新，过程中可能短暂回到原生配置；可关闭联动或恢复原生后修改。恢复原生将恢复原先 Apple 优化行为（如果用户之前启用）。
- 避免将旧持久缓存（含可能的 Fake-IP 或旧路由应答）注入 managed 模式：保留内存缓存、不复用原生磁盘缓存。
- 隔离/运行样本验证不是 WAN 出口或全设备绕过验证；不能证明无 DNS 泄漏，也不保证国内域名全部命中相应 CDN。腾讯 DoH 域名引导解析用 Tencent 119.29.29.29；Ali 使用官方 IP DoH 地址。两家并发不是慢 150ms 才切换的主备策略。
- 默认不自动激活。异常状态记录在 `/etc/tgeek-mosdns-rules/integration.json`，支持尝试恢复。CI 使用模拟原生服务的事务测试，并用上游 MosDNS v5.3.4 二进制在 loopback 验证新计数和拦截；仍不代表所有原生 OpenWrt 补丁及目标路由器联动实测已通过。若实际脚本结构不兼容、启用来源缺文件、DNS 样本检测失败，则拒绝切换。设备域名库尚不完整。

## 规则来源

仅发布来源链接，不复制第三方完整规则库：
- https://github.com/Loyalsoldier/v2ray-rules-dat
- https://github.com/felixonmars/dnsmasq-china-list
- https://github.com/MetaCubeX/meta-rules-dat
- https://github.com/TG-Twilight/AWAvenue-Ads-Rule
- https://github.com/froggeric/DNS-blocklists
- https://www.epson.com.cn/faq/b99275027cb447128a7cd6a26eb868ee.html
- https://developer.tuya.com/cn/docs/iot/api-request?id=Ka4a8uuo1j4t4
- https://support.hp.com/cn-zh/document/ish_2240576-1759455-16

订阅独立校验；异常格式和数量骤降保留上一有效版本，单源失败不清空其他来源。第三方规则遵循其各自原项目许可证。

V1.0.2 支持私有 GitHub 订阅：从 LAN SSH 配置对应仓库的只读 Token，详见[下载设置](docs/downloads.md)。不要在 URL 中粘贴 Token 或把私有仓库改为公开；加速服务不提供私有仓库权限。

## 恢复与卸载

仍安装其他旧 DNS 补丁的设备必须参照[分版本清理与迁移文档](docs/legacy-cleanup.md)，不得直接删除 /etc/mosdns，也不得覆盖 Nikki 后续配置。

先运行 `tgeek-mosdns-rules follow off`、`tgeek-mosdns-rules auto_apply off`、`tgeek-mosdns-rules schedule off`、`tgeek-mosdns-rules restore` 并确认原生 DNS 正常，再卸载插件。不要在 managed 配置仍使用规则时删除 `/etc/tgeek-mosdns-rules`。如需要手动应急，确认无待提交的 MosDNS 变更后，切换回原生配置：

```sh
uci set mosdns.config.configfile='/var/etc/mosdns.json'
uci commit mosdns
/etc/init.d/mosdns restart
```

以上将重启原生 DNS，恢复原来的 UCI 行为（包括原 Apple 优化）。若不希望恢复 114，在原生界面关闭 Apple 优化即可。

## 开发校验

```sh
python3 -m unittest discover -s tests -v
node --check htdocs/luci-static/resources/view/tgeek-mosdns-rules/overview.js
```

此前 preview.2 已修复 APK 依赖格式，本版保留 SDK 隔离安装校验。
