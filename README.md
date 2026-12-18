# TGEEK MosDNS Rules

**独立规则订阅管理插件 · 1.0.0-preview.2（安全预览，待实机验证）**

首要目标是让 MosDNS 保持 DNS、广告过滤、缓存主职责，Nikki 保持独立代理角色。针对 OpenWrt 25.12.6 x86_64、MosDNS 5.3.4-r15、luci-app-mosdns 1.7.15-r1 原生自动生成模式设计，同时提供 OpenWrt 24.10.8 SDK 原生打包任务。

## preview.2 修复

- 修正 preview.1 APK 依赖字段误用逗号导致四个包被当成一个包的问题。
- 使用 SDK 的 APK 依赖求解器和临时根文件系统安装校验，核对四项依赖及安装文件；不在 CI 主机安装插件。
- 允许明确指定 HTTPS 下载镜像；仍默认直连 GitHub，镜像及其校验文件需由管理员确认信任。

## 当前预览包含

- LuCI 「服务 → TGEEK MosDNS Rules」。
- China List、Apple CN、Microsoft CN、Steam CN、秋风广告规则；Google CN、游戏和 YouTube DNS 专项规则默认关闭。中国区电子设备列表默认关闭待验证，爱普生中国区官网及涂鸦中国区接口为初始规则；HP 全球安装和支持域名仅作为需测试的候选。
- HTTPS 订阅、自定义国内/国外/广告三类、手动规则、独立启停、更新、回退、结果计数、格式转换、兼容常见 Hosts、Mihomo/Clash 域名、AdGuard 简单域名例外及 MosDNS domain/full 格式。
- 每日 04:00 更新可由管理员主动开启；只更新独立规则文件，不自动重启 DNS。
- 从原生运行配置生成独立 JSON 预览；提供独立 loopback 端口 isolated DNS 样本测试。
- 保留现有原生广告规则及手工白名单，避免把 China List 写入会绕过广告拦截的 MosDNS 原生白名单。
- 保护 YouTube 播放和认证共用域名，YouTube 专项规则默认关闭；DNS 级规则无法保证拦截视频内广告。

**本版不自动激活 DNS 分流配置，也不改动原生 MosDNS 文件、UCI、DNS 监听、DHCP、防火墙或 Nikki。** 规则下载后不代表已加载到正在运行的 MosDNS。设备品牌完整域名库、终端级查询学习及正式的一键应用/回滚尚待实机验收后开发。

## 规则来源

- https://github.com/Loyalsoldier/v2ray-rules-dat
- https://github.com/felixonmars/dnsmasq-china-list
- https://github.com/MetaCubeX/meta-rules-dat
- https://github.com/TG-Twilight/AWAvenue-Ads-Rule（官方 MosDNS v5 格式）
- https://github.com/froggeric/DNS-blocklists（DNS-only YouTube 实验）
- 爱普生中国区服务：https://www.epson.com.cn/faq/b99275027cb447128a7cd6a26eb868ee.html
- 涂鸦中国区数据中心：https://developer.tuya.com/cn/docs/iot/api-request?id=Ka4a8uuo1j4t4
- HP 安装服务：https://support.hp.com/cn-zh/document/ish_2240576-1759455-16

只发布来源 URL，不复制第三方完整规则库；订阅各自遵循原项目许可证。Microsoft/电子设备等自动转换订阅仍需路由器实际下载验证。地区规则不保证对应服务在所有中国大陆 ISP 上可达。

## 使用（APK/IPK 需通过 SDK workflow 构建）

1. 已安装并正常运行 MosDNS，依赖 Python 3、curl；隔离测试另外使用 dig。
2. 在 CI 生成对应版本 APK/IPK 后，下载到路由器，校验 CI 附件 SHA256。不要给生产系统强制升级 MosDNS / Nikki。
3. 在 LuCI 服务菜单打开插件，按需点击更新。若菜单缓存尚未刷新，重新登录 LuCI，必要时仅重启 rpcd。
4. **预览模式**：选择「指定国外域名，其他默认国内」或「保留原生分流及回退」，生成预览，运行隔离 DNS 测试。不要将预览配置直接替换路由器当前配置。
5. 如仅使用广告订阅，可以在原生 MosDNS 广告订阅入口手工加入本地文件 URL（必须确认当前 LuCI 版本支持 file://），保留原有 geosite.dat 订阅，再自行保存应用：
   `file:///etc/tgeek-mosdns-rules/export/ads.txt`。
   该入口不自动配置；文件更新后是否自动热重载取决于 MosDNS 版本，应通过实际 DNS 查询确认。国内路由规则切勿放入原生广告放行白名单。
6. 预览 JSON 私有保存在 `/etc/tgeek-mosdns-rules/preview-profile.json`。会引用不可变快照目录；更新规则后需要重新生成预览。它继承当前真实上游（包括 127.0.0.1:1053，若已配置），不会自动将其改为外部 DoH。若使用 1053，需要验证 Nikki 停止、代理和绕过设备；Fake-IP 及泄漏不能单凭预览测试证明。

CLI：
```sh
tgeek-mosdns-rules status
tgeek-mosdns-rules update all
tgeek-mosdns-rules toggle youtube-ads 0
tgeek-mosdns-rules preview domestic-default
tgeek-mosdns-rules test
tgeek-mosdns-rules schedule on
tgeek-mosdns-rules schedule off
```

每日更新不触发生产服务重启。预览生成之前应确认所有启用订阅都有有效文件，下载失败会保留上一次有效版本并显示错误。未知/危险格式不会默默转换，异常规则数量降低会拒绝更新；AdGuard 高级正则和脚本不执行。规则仅使用 HTTPS，保留原有手工规则。误放行例外采用保守排除，无法表达的上层规则不强行拦截。

## 停止与卸载

先停用定时更新：`tgeek-mosdns-rules schedule off`。如用户手工将本地 ads URL 加入 MosDNS 广告订阅，先在 MosDNS 中移除该 URL 并应用配置。随后卸载插件；不自动删除个人规则及备份。确认不需要后才手工删除 `/etc/tgeek-mosdns-rules`。本版不提供生产配置自动接管，卸载不会重置 MosDNS 或 Nikki。

## 开发与校验

```sh
python3 -m unittest discover -s tests -v
node --check htdocs/luci-static/resources/view/tgeek-mosdns-rules/overview.js
```

CI 用 OpenWrt SDK 自带 APK/IPK 原生工具打包 x86/64 25.12.6 APK 和 24.10.8 IPK；包版本号 1.0.0-r2，应用内显式标注 preview.2。SDK 及实际设备兼容性需要 CI/实机验证，未通过之前不标为稳定发布。

## 发布分支与在线安装

预览发布分支：[`release/v1.0.0-preview.2`](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/tree/release/v1.0.0-preview.2)。只有 APK 与 IPK 两项打包成功后 CI 才会自动创建 GitHub 预发布版本；请先确认 [Release 下载页](https://github.com/yuanyunxing-crypto/tgeek-mosdns-rules/releases/tag/v1.0.0-preview.2) 已存在。

OpenWrt 25.12.6 / 24.10.8 x86/64 在线安装（未签名预览包；脚本要求明确确认，校验 SHA256 后才安装）：

```sh
cd /tmp
curl -fLsS -o tgeek-mosdns-rules-install.sh https://raw.githubusercontent.com/yuanyunxing-crypto/tgeek-mosdns-rules/release/v1.0.0-preview.2/install-online.sh
# 可先阅读脚本，再运行：
sh tgeek-mosdns-rules-install.sh
```

在线安装不会自动启用规则或修改运行中的 DNS；安装后先更新规则、生成预览并运行隔离测试。


如 GitHub 直连 TLS 握手失败，可自行指定已信任的 HTTPS 镜像前缀，例如：

```sh
TGEEK_GITHUB_PREFIX=https://gh-proxy.com/ sh tgeek-mosdns-rules-install.sh
```

镜像不是官方签名源；SHA256 校验只能检查文件完整性，不能单独认证镜像来源。若路由器可直接访问 release 文件，优先使用直连。
