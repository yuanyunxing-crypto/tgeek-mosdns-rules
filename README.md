# TGEEK MosDNS Rules

**独立规则订阅与 MosDNS 实际调用 · 1.0.0-preview.4（可应用预览版，须在目标设备验证）**

适配用户已验证的 OpenWrt 25.12.6 x86/64、MosDNS 5.3.4-r15、luci-app-mosdns 1.7.15-r1 原生自动生成模式；另外提供 OpenWrt 24.10.8 IPK 构建。安装不接管 DNS。使用原生 MosDNS 服务的自定义配置入口完成实际加载，不修改原生启动脚本。

## preview.4：修复原生服务启动时临时 GeoSite 文件消失

实机日志证实，原生服务在自定义配置模式启动时没有重新生成 `/var/mosdns/geosite_apple.txt`，此前隔离测试使用旧临时文件成功，但重启后生产实例无法初始化，已自动回滚。此版不再依赖这些临时文件。

- 启用前把原生 GeoSite、GeoIP、广告、hosts、redirect、手工规则等所有已知规则插件的 `args.files` 输入完整复制至 `/etc/tgeek-mosdns-rules/native-data/`，按 SHA256 内容标识去重。配置不引用原先临时输入路径。
- 隔离验证、实际运行、再次应用和重启共用同一套持久化原生规则快照。每次应用完整校验 SHA256，缺失或损坏时拒绝切换。
- 原生规则数据变更需要先恢复原生，由原生界面更新之后再次应用；TGEEK 自己的订阅仍独立更新，可选择更新后自动应用。旧快照保留以供回滚，避免手工删除生效配置引用的数据。
- 启动失败日志在回滚前保存到 `/etc/tgeek-mosdns-rules/last-activation-error.log`。

## 核心功能

- China List、Apple CN、Microsoft CN、Steam CN、秋风广告；可选中国区游戏、Google CN、智能电子设备、YouTube DNS 广告等。爱普生中国区、涂鸦中国区为初始规则；HP 全球安装和支持域名仅作为待验证候选。
- HTTPS 订阅、三类自定义规则、独立更新/停用/回退、规则来源与计数；识别 Hosts、AdGuard 常见域名格式、Mihomo/Clash 域名规则、MosDNS domain/full。
- 直接让 MosDNS 引用独立生成的国内、广告、指定国外规则文件。保留原生 hosts、手工白名单、GeoSite/GeoIP 规则（持久化快照）、灰名单、原生广告规则、远程上游、监听及 API 端口。
- **国内 DNS：** 阿里云 DoH、腾讯 DNSPod DoH、两者并发、继承原生上游。移除 Apple 专属 114 回退；Apple 中国区订阅命中后使用统一国内 DNS。仅选择阿里云/腾讯时替换国内上游；不会替换用户原有国外 DNS（例如 Nikki 1053 或 Cloudflare/Google）。
- **分流策略：** 默认保留原生 GeoSite 分流及回退；另可选择“指定国外域名，其他默认国内”。后者需要先配置国外规则或原生灰名单，否则部分国外业务可能无法访问。
- 应用前隔离 MosDNS 实例检测国内 A 记录（UDP/TCP、非 Fake-IP）及广告黑洞样本；应用后检查实际进程配置路径、实际监听 DNS UDP/TCP、广告样本；失败尝试恢复上一配置并检测。
- 显示已生成与已生效规则数量、运行配置和 PID；订阅更新后出现新规则可再次应用。每日 04:00 自动更新和“订阅更新后自动应用”独立、均默认关闭。自动应用仅在已有 TGEEK 生效配置时尝试，不会接管原生模式。
- YouTube 专项默认关闭；保护播放/auth 共用域名，DNS 拦截不能保证屏蔽视频内广告。

## 安装

预览发布分支：[release/v1.0.0-preview.4](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/tree/release/v1.0.0-preview.4)。
[Release 下载页](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/tag/v1.0.0-preview.4)。
CI 验证 APK/IPK，包版本 1.0.0-r4，APK 测试使用 SDK 依赖求解器及隔离根目录。

```sh
cd /tmp
curl -fLsS -o tgeek-mosdns-rules-install.sh https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.0-preview.4/install-online.sh
sh tgeek-mosdns-rules-install.sh
```

可自行指定已信任的 HTTPS 镜像前缀（默认直连）：`TGEEK_GITHUB_PREFIX=https://gh-proxy.com/ sh tgeek-mosdns-rules-install.sh`。
镜像不是官方签名源；SHA256 校验检查下载完整性，并非独立认证镜像。未签名第三方包要求安装确认。
依赖 Python 3、curl、LuCI；应用和隔离检测需要 dig（OpenWrt 的 bind-dig）。

## 使用和实际应用

1. 进入 LuCI → 服务 → TGEEK MosDNS Rules。
2. 更新已启用订阅，缺少有效规则时暂时停用该来源或更新成功；不要求启用实验规则。HP/YouTube 默认关闭。
3. 选择“保留原生 GeoSite 分流及回退”与“阿里云 DoH”（或腾讯/并发/继承原生），点击“验证并应用规则”。这是有明确确认的运行配置变更：先隔离测试、再切换 UCI 的 mosdns.config.configfile、重启原生 MosDNS 服务及检测。
4. 查看“已实际加载”、运行配置/PID、当前生效规则统计。“有新规则待应用”表示下载后尚未重新加载。
5. 为避免频繁重启，定时更新、更新后自动应用默认关闭。管理员可逐项启用；每次自动应用均进行隔离测试和回滚检查。手动更改规则开关及自定义域名后需要主动点击应用。
6. 生效配置持久保存在 `/etc/tgeek-mosdns-rules/managed/`，引用不可变规则快照。原生规则输入快照位于 `native-data/`，不依赖原生服务在自定义模式下生成 /var/mosdns。
7. 若要改变原生 MosDNS 设置（监听、缓存、上游、广告订阅等），先点击“恢复原生 MosDNS”，在原生界面设置、应用，再回到插件重新应用，否则旧配置快照不会自动反映原生设置。检测到 UCI 发生变化时拒绝重新应用，防止误恢复。原生 GeoSite/GeoIP、手工黑白名单或原生广告文件的更新也需要先恢复原生、更新、再重新应用。

CLI（已安装并正常运行 MosDNS，不要与 LuCI 后台任务同时调用）：

```sh
tgeek-mosdns-rules status
tgeek-mosdns-rules update all
tgeek-mosdns-rules preview native-fallback ali
tgeek-mosdns-rules test
tgeek-mosdns-rules apply native-fallback ali
tgeek-mosdns-rules status
tgeek-mosdns-rules restore
```

策略 `native-fallback` 或 `domestic-default`；国内 DNS `ali`、`tencent`、`both`、`native`。
定时更新 `tgeek-mosdns-rules schedule on|off`；更新后自动应用 `tgeek-mosdns-rules auto_apply on|off`。

## 安全边界

- 应用/恢复仅主动修改 `mosdns.config.configfile`。通过原生服务重启，它会按自己已有配置重新执行 DNS 劫持、dnsmasq 重载等钩子；可能短暂影响全网 DNS。TGEEK 不直接修改 Nikki、防火墙、DHCP、DNS 监听端口、MosDNS 启动脚本或原生 UCI 的其他字段。
- 当前使用独立持久化自定义 JSON，原生自动配置修改不直接生效；可先恢复原生再修改。恢复原生将恢复原先 Apple 优化行为（如果用户之前启用）。
- 避免将旧持久缓存（含可能的 Fake-IP 或旧路由应答）注入 managed 模式：保留内存缓存、不复用原生磁盘缓存。
- 隔离/运行样本验证不是 WAN 出口或全设备绕过验证；不能证明无 DNS 泄漏，也不保证国内域名全部命中相应 CDN。腾讯 DoH 域名引导解析用 Tencent 119.29.29.29；Ali 使用官方 IP DoH 地址。两家并发不是慢 150ms 才切换的主备策略。
- 默认不自动激活。异常状态记录在 `/etc/tgeek-mosdns-rules/integration.json`，支持尝试恢复。CI 使用模拟原生服务的事务测试，不代表所有实机版本已通过。若实际脚本结构不兼容、启用来源缺文件、DNS 样本检测失败，则拒绝切换。设备域名库尚不完整。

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

## 恢复与卸载

先运行 `tgeek-mosdns-rules auto_apply off`、`tgeek-mosdns-rules schedule off`、`tgeek-mosdns-rules restore` 并确认原生 DNS 正常，再卸载插件。不要在 managed 配置仍使用规则时删除 `/etc/tgeek-mosdns-rules`。如需要手动应急，确认无待提交的 MosDNS 变更后，切换回原生配置：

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
