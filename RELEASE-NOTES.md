# TGEEK MosDNS Rules V1.0.9 正式版

- 基线：已通过 CI 的 V1.0.9-preview.2，正式包版本 1.0.9-r3（高于预览版 r2，支持原位升级）。本次仅提升发布版本、包修订号与说明，不改变已测试的 DNS 规则及运行逻辑。
- 独立分流与广告过滤开关；关闭广告过滤可单独应用补充分流，不要求广告订阅有效，保留 Hosts、手动阻断及基础 DNS 防护。支持 IPv4/IPv6 IP/CIDR 设备豁免及共享缓存保护。
- LuCI 独立设置区及页脚提供「保存并应用」和「仅保存」；后端校验实际保存的布尔值，严格区分已保存与运行配置；失败保留原生或上一次有效配置。
- 纯分流 UDP/TCP 配置身份探针与统计检测，广告开启仍严格验证广告样本及计数。新增 DNS 监听、进程、API 计数与 nft 重定向的只读诊断；不忽略错误来强行接管 DNS。
- 保留已有广告规则与独立订阅安全保护、覆盖检查和高过滤率提示；公共视频 CDN 不默认强制封锁，不能保证所有 YouTube 视频广告均被 DNS 过滤。
- OpenWrt x86/64 24.10.x IPK 与 25.12.x APK（不限数字补丁号）；保留依赖、SDK 构建与 SHA256 校验。不自动修改 Nikki、DHCP、原生 DNS 端口或防火墙。
- 正式发布前执行完整 CI（含真实 MosDNS/Mihomo），目标设备仍须实机验收，特别是竞争 DNS 劫持。升级后建议刷新 LuCI，必要时重新登录。
- [在线、加速与离线安装](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.9/docs/INSTALL.md) · [设备豁免与独立控制](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.9/docs/DEVICES.md)

# 1.0.9-preview.2 · 保存并应用及 DNS 监听诊断

- 软件包 1.0.9-r2。独立设置旁以及 LuCI 页脚提供「保存并应用」，仅保存独立于 DNS 生成和验证。完整 JSON 字符串承载开关，后端读回核验 false、队列校验已保存设置与请求一致；应用失败不谎报生效。
- 升级检查 RPC 方法注册，必要时重启 RPCd（LuCI 可能需要重新登录；不重启 MosDNS）。保留 1.0.9-preview.1 的严格 DNS 健康验证与回滚，不通过忽略探针来强行接管 DNS。
- 新增当前与回滚前监听进程、DNS API 计数及 nft 直接端口重定向线索的只读检查；如发生 53→1053 竞争性 DNS 劫持，则提示排查实际 DNS 入口，不自动修改 Nikki、DNS 端口或防火墙。
- 保持 V1.0.8 正式版 Latest、已有规则及 24.10.x / 25.12.x 数字补丁支持。实际设备仍需在纠正 DNS 路径后验收。

# 1.0.9-preview.1 · 纯分流应用兼容与广告规则覆盖

- 基于 V1.0.8 正式版，软件包 1.0.9-r1。先发布预览供两类实际路由器验收；V1.0.8 保持 Latest 正式版。
- 验证并应用直接保存当前独立分流、广告与设备豁免设置，生成预览亦使用当前设置；不要求额外点击原生保存。纯分流可关闭广告而不下载广告订阅；空广告集不加载，移除原生广告专用判定和缓存条件，保留原生手动黑名单、Hosts/TYPE65 等。
- 按实际监听地址分别验证 UDP/TCP，忽略本机 digrc。纯分流配置加入仅回环可用的唯一配置身份探针（保留 .invalid 域名及 TEST-NET 地址）；统计计数无法确认时必须在同一地址及协议验证普通 DNS 与候选配置身份，明确标注统计未确认。开启广告时仍严格验证查询计数及有效广告样本。失败保留回滚。
- 新增广告域名覆盖检测（实际 TGEEK 配置、导出、订阅），保护大量过滤警告；单订阅保护切换后可直接更新。保留当前保护偏好、原规则、下载方式和显式例外，不强制封锁共享视频 CDN；无法承诺全部 YouTube 视频广告。
- 保持 24.10.x IPK / 25.12.x APK（不限数字补丁号），依赖检查及 x86/64 已验证目标；原生 MosDNS 核心、Nikki、DNS 端口、防火墙与 DHCP 均不修改。目标路由器实机复验仍必要。
- [安装文档](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.9-preview.1/docs/INSTALL.md) · [两种模式验收](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.9-preview.1/docs/DEVICES.md)

# 1.0.8 · 独立分流 / 广告控制与设备豁免

- 基于已发布 V1.0.7，合并通过测试的 V1.0.7-preview.1 独立控制功能；保留独立订阅广告保护与历史规则。
- DNS 补充分流和广告应用独立；关闭广告不要求广告规则有效，保留手动黑名单及正常分流。
- IPv4/IPv6 客户端豁免、LAN/DHCP 设备选择、广告域名共享缓存保护。
- 软件包版本 1.0.8-r1，单一 APK 支持 x86/64 的全部 OpenWrt 25.12.x 数字维护版本，不限于 25.12.6；单一 IPK 支持 24.10.x。仍拒绝不匹配架构、RC/SNAPSHOT、无效依赖。
- 保留原生配置联动、隔离及实际查询验证和回滚，不更换 MosDNS、不修改 Nikki、DHCP、端口或防火墙。真实路由器运行及未来版本的实际兼容性需要验收。
- [安装文档](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.8/docs/INSTALL.md) · [设备广告豁免](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.8/docs/DEVICES.md)

# 1.0.7 · 广告订阅独立安全保护

- 默认保留原有保护；每个广告订阅可独立关闭或开启，确认后手动更新。
- 显示安全过滤数量，保留显式例外和数量下降保护；切回保护模式时按过滤后的旧规则比较。
- 不修改 MosDNS 核心、Nikki、DNS 分流及原生保存应用联动。
- 关闭保护可能影响正常视频和登录；旧规则在更新成功前保留。
- [安装文档](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.7/docs/INSTALL.md)

# 1.0.6 · 原生 MosDNS 无修改不重复应用

- 基于 V1.0.5，仅修复保存应用、状态和前端兼容；原有 DNS 核心及分流规则不变。
- 拦截托管状态下没有 MosDNS 待应用 UCI 项的 LuCI 页面级全局应用，避免无修改触发 90 秒配置倒计时；保留其他页面未应用项。
- 比较当前 LuCI 会话与路由器实际 UCI 路径，禁止过期表单或待应用旧路径覆盖 TGEEK。真实参数修改及之前单独保存的 MosDNS 变更仍走原生保存应用，并由既有配置联动同步。
- 完整 V1 兼容补丁自动迁移 V2，可关闭或逆向移除；已修改的未知布局拒绝覆盖。状态界面区分已加载、待应用和原生待同步。
- 保留已有配置、订阅、联动偏好、依赖及 24.10.x IPK / 25.12.x APK 构建；升级不主动接管或重启 MosDNS。请在实际路由器浏览器刷新并验收无修改保存、真实设置修改和配置联动。

[安装及升级文档](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.6/docs/INSTALL.md)

# 1.0.5 · 保存应用与原生 LuCI 兼容性修复

- 以 V1.0.4 为基线，保留 DNS 核心、订阅目录、规则优先级、上下游及回滚逻辑。
- 自适应原生 MosDNS 表单：显示实际 TGEEK 托管路径，保留原生设置字段，无修改不写入；旧页面不得覆盖新配置。退出托管使用 TGEEK 恢复原生。
- 应用阶段、耗时、失败原因、运行路径/PID、当前进程验证状态明确显示；已完成切换不等于已验证。规则和配置完全相同的重复应用进行真实 DNS 验证但不重启。
- 原生前端小补丁按支持的布局自动适配，可手工关闭及恢复；不支持的布局不修改。升级不会自动切换原有 DNS 配置，已有联动按原设置运行。
- 支持原有 24.10.x IPK 和 25.12.x APK 安装及七项依赖自检。CI 包构建、模拟 LuCI 表单测试和实际 DNS 核心测试不等于实体路由器已验证。

[安装及升级文档](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.5/docs/INSTALL.md)

# 1.0.4 · 广告样本验证与计数归属修复

- 处理 MosDNS v5.3.4-r15 上 DNS 总计数正常、广告样本被黑洞、TGEEK 广告计数为零的隔离误判。
- 分散抽取最多 12 个实际广告域名，按查询前后计数差值选择能够确认计数增长的样本，并等待短暂计数刷新。
- 分开报告 DNS 健康与广告归属：真实黑洞应答且总计数正常、但 TGEEK 计数未增加时显示来源未确认，继续执行健康检查；不伪造计数，不关闭原生广告规则。
- 保留所有依赖检查、实际 UDP/TCP 解析、有效黑洞响应、原生输入快照、配置校验和回滚。不改变上游、规则优先级、Nikki 或 DHCP/防火墙设置。
- 升级后重新验证并应用。CI 验证上游 MosDNS 核心及 APK/IPK，定制核心和实际设备仍需重新实测。

[安装及升级文档](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.4/docs/INSTALL.md)

# 1.0.3 · 依赖补齐与安装自检

- 保留 V1.0.2 工作中的订阅、规则及 DNS 行为，不恢复不兼容的 curl --compressed 参数。
- APK/IPK/LuCI 完整声明 luci-base、rpcd、python3、curl、bind-dig、ca-bundle、zstd，匹配的 libcurl 和 Python 模块由系统软件源正常解析；不强行安装或替换 MosDNS、Nikki、Mihomo。
- 新增只读 --check-deps 与仅补缺项 --deps-only，后者需管理员确认，不下载安装插件、不修改现有 DNS 配置、不全量升级。已经齐全则不刷新软件源。
- 运行检查确认 HTTPS 协议支持、CA Bundle、Python 必需模块（含认证与压缩）、dig、zstd；已登记但坏掉/不兼容时清楚报错，不强制覆盖。四个 OpenWrt SDK 的包元数据和隔离依赖验证仍为发布门槛；实体机器仍需验收。

[安装及依赖修复文档](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.3/docs/INSTALL.md)

# 1.0.2 · 订阅更新可靠性 / 精简规则目录

- 修复不支持 `--compressed` 的 OpenWrt 精简 libcurl，默认直连，明确忽略环境代理与 curlrc。可设置 Nikki 本机 HTTP/SOCKS5h 代理（支持 407 所需账号密码）或 GitHub HTTPS 加速地址。
- 显示实际 HTTP / 代理 CONNECT / curl 错误码，检测规则内容与连通性；明确下载结果、自动应用阻断与已应用状态，不再用任务完成代表更新成功。
- GitHub 私有仓库使用对应仓库的只读 PAT 和官方 Contents API，禁止认证请求重定向或发往加速镜像。凭据仅管理员本机输入，root-only 文件保存；不会出现在 LuCI 或进程参数中。
- 保护之前有效文件；缺少有效来源时保留原 export 与实际配置，自动应用失败保留回退机制。生效状态按实际规则摘要判断。
- 新装仅 10 项常用订阅（7 项开启、3 项可选）；升级保留旧来源、状态、规则和用户自定义，默认隐藏未开启的历史来源，允许管理员按需删减。继续支持自定义 URL、手动规则及批量导入。
- 24.10.x / 25.12.x x86/64 双包，旧版本可直接升级，安装不会自动接管 DNS，不改变 Nikki/DHCP/防火墙。使用目标机确认各项 DNS 解析及流量分流；CI 不等同于实机验证。

[下载设置、授权和排障](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.2/docs/downloads.md) · [安装](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/blob/release/v1.0.2/docs/INSTALL.md)

# 1.0.1 · 公共订阅中心 / MRS 兼容与国内优先

- 新增分类公共和个人订阅，迁移保留旧设置，新增默认关闭；支持常见 Nikki 规则提供者批量导入及重复地址识别。
- 已知 MetaCubeX MRS 使用同源文本列表，其他域名 MRS 通过可用的 Mihomo v1.19.34 兼容 CLI 离线转换；GZIP、UTF-16 BOM、可选 zstd 文本解压，清晰错误及保留旧有效数据。
- 国内与原生 CN 优先于新公共国外 DNS 类别；保留既有强制国外及原生白/灰名单行为，用户手动国内优先于 TGEEK 强制国外。
- 新增原始、跳过、重复、重叠与已加载源计数。MRS IP/非域名行为、关键词、GeoSite DAT、无法等价转换的通配符不支持，实际路由器验证仍需要。
- 保留 24.10.x / 25.12.x x86/64 安装支持、自动依赖补齐、隔离健康检查和安全回滚。不改变原生 Nikki、防火墙、DHCP 或 DNS 入口。

# 1.0.0 · 正式发布（软件包 1.0.0-r9）

- 基于 preview.8 的功能和安全机制发布正式版，APK/IPK 软件包修订号升至 r9，支持从 r8 及更早预览版正常升级，无需卸载。
- 自动补齐依赖：luci-base、rpcd、python3、curl、bind-dig。仅在缺项时更新现有可信软件源索引并安装，失败停止，不升级整个系统。
- 支持 OpenWrt x86/64 24.10.x / 25.12.x 正式维护版本，发布基线 SDK 的 IPK/APK；另以 24.10.8 / 25.12.6 SDK 复核。
- 保留国内/国外规则订阅、广告拦截、阿里云/腾讯 DNS 选择、Apple 统一上游、MosDNS 配置联动、实际生效状态及实时计数；不直接修改 Nikki、DHCP、防火墙或原生启动脚本。
- 新安装不自动接管 DNS；升级保留既有订阅及配置，已有联动按原设置运行。原生 MosDNS 需由管理员管理；首次应用和配置切换仍须通过健康检查。
- 发布工作流必须完成事务回归、真实 MosDNS loopback DNS/计数测试、四套 SDK 打包校验和 SHA256 验证。正式发布不代表所有补丁版本、目标路由器及 DNS 出口均已实机验证。

# 1.0.0-preview.8 · 自动补齐安装依赖

- 修复缺少 `bind-dig` 导致 DNS 健康检查无法应用规则的问题。APK/IPK/LuCI 包元数据正式声明五项依赖（luci-base、rpcd、python3、curl、bind-dig）。
- 在线安装器在确认后使用对应包管理器自动补齐缺少的依赖，仅必要时更新当前软件源索引；安装前复查包状态和 curl/dig/Python 运行能力，失败停止。
- 不使用强制依赖、不修改系统软件源、不全量升级、不自动安装或替换原生 MosDNS。保留已有版本识别、SHA256 校验、隔离应用及回滚机制。
- 新增缺失依赖、依赖已齐全、软件源失败和依赖安装失败的回归测试，以及 APK 缺少 bind-dig 时必须拒绝安装的负向验证。

# 1.0.0-preview.7 · OpenWrt 25.12.x 安装兼容

- 解除 25.12.6 的单一版本限制，所有正式 25.12.x 补丁版本均选择 APK/apk；保留全部 24.10.x 正式版 IPK/opkg 支持。
- 25.12.0 和 25.12.6 官方 SDK 分别打包并验证依赖及隔离安装；发布 25.12.0 基线 APK，24.10.0 基线 IPK，继续复核 24.10.8。
- 支持后续 25.12 数字补丁号识别。未来固件的实际运行及原生 MosDNS 配置联动需在目标设备验证。
- 保持 x86/64 限制、包管理器检查、SHA256 校验、安装确认和应用前验证；不强制依赖、不自动接管 DNS。

# 1.0.0-preview.6 · OpenWrt 24.10.x 安装兼容

- 修复在早期正式版 OpenWrt 24.10.x（如 24.10.0、24.10.1、24.10.5）安装时被版本白名单错误拒绝的问题。
- x86/64 正式 24.10.x 自动选择 IPK/opkg；保留 25.12.6 APK/apk；安装前验证目标架构、包管理器及 SHA256，拒绝 RC/SNAPSHOT 和未知版本，不强制依赖。
- 使用官方 24.10.0 基线 SDK 构建发布 IPK，同时使用 24.10.8 SDK 复核打包。保留 preview.5 全部配置联动、实时拦截统计和安全回滚功能。
- 构建兼容并不等于所有早期固件上的原生 MosDNS 版本均已实机验证。首次应用仍需通过隔离测试和运行验证。

# 1.0.0-preview.5 · 原生配置联动与实时广告计数

- 原生 MosDNS 保存设置、切回自动配置、更新本地广告与黑白名单或 GeoSite/GeoIP 后，原规则接管意图保留；独立守护服务检测稳定变化，按原配置重新验证及应用。
- 新应用默认启用配置联动（可关闭）；从 preview.4 升级后请重新应用一次。主动恢复原生、未知自定义配置、停用或手动停止 MosDNS 不会被强制接管。自动同步失败暂停并提示，避免重复重启。
- LuCI 显示实时 TGEEK 请求数、广告拦截数、国内/国外规则分支命中，原生统计总请求及总拦截，订阅实际加载状态与上次 DNS 检测。当前进程计数含健康检测，重启清零，不与原生统计相加。
- TGEEK 广告规则以命名序列执行，A/AAAA 黑洞、其他查询类型拒绝；保留原生统计与原生白名单例外。新配置必须通过隔离及运行计数验证。
- 保留原生规则持久化、SHA256 检查和回滚机制；不直接修改 MosDNS/Nikki 的启动脚本、Nikki 代理配置、DHCP、防火墙。原生服务重启会执行其原有钩子，并可能导致短暂 DNS 中断。
- CI 事务回归及真实上游 MosDNS loopback 数据测试，不等同于目标路由器实机联动、全网 DNS 出口、广告误拦截与设备绕过验收。
- APK/IPK 使用官方 SDK 包装，包未签名；安装后需手动验证并应用。 
