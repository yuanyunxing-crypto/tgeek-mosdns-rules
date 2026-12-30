# V1.0.9-preview.1 订阅下载与故障排查

V1.0.9-preview.1 保留 V1.0.2 下载行为以及 V1.0.3 依赖补齐（含 CA 和 zstd），保留 V1.0.4 广告样本验证，保留 V1.0.5 的保存应用及原生 LuCI 兼容，并阻止托管模式无待应用项时重复触发全局应用。[安装说明及仅补依赖模式](INSTALL.md) · [旧补丁清理/Nikki 共存](legacy-cleanup.md)

## 精简目录和升级

新安装只有如下 10 项（其他规则由管理员自行添加）：

| 订阅 | 默认 |
| --- | --- |
| China List 国内 CDN | 开启 |
| Apple 中国区 | 开启 |
| Microsoft 中国区 | 开启 |
| Steam 中国区 CDN | 开启 |
| 爱普生中国区 | 开启（本地内置） |
| 涂鸦中国区 IoT | 开启（本地内置） |
| 秋风 AWAvenue | 开启 |
| 国外 AI 综合 | 关闭（国外 DNS，保护国内） |
| 国外综合 GeoSite | 关闭（国外 DNS，保护国内；覆盖面较大，按需开启） |
| YouTube DNS 广告 | 关闭（实验，不保证过滤视频广告） |

升级不删除任何已经保存的规则、启用状态、用户添加的 URL 或当前生效配置。使用「常用 / 已启用」显示默认目录、已启用来源和自行新增来源；「历史订阅」查看已保存的旧内置来源，支持停用、删除。删除历史订阅前确认不再需要，应用后才移除其生效规则。个人订阅不再预装到新设备。对于 AI、Netflix、Steam 全球、打印机、PT、自建等特殊场景，用新增订阅、批量导入或手动域名规则；不需要安装全部服务规则。

## 选择下载方式

LuCI → 服务 → TGEEK MosDNS Rules → 订阅下载设置：

- **直连（默认）**：明确忽略系统代理环境和 curlrc。V1.0.1 在精简 libcurl 的 `--compressed` 兼容问题已修复，不依赖 libcurl 解压选项。下载文件本身为 GZIP 时仍可由 Python 解析。
- **Nikki 本地代理**：只允许回环 HTTP 或 SOCKS5h，例如 `http://127.0.0.1:7890`、`socks5h://127.0.0.1:1080`；根据实际监听修改。不会改 Nikki 规则、节点、认证设置。
- **GitHub HTTPS 加速**：管理员指定可信前缀（末尾 /），例如 `https://gh-proxy.com/`。仅改写可识别的 GitHub raw 规则 URL，不自动镜像任意网站或含查询参数的 URL。非 GitHub 订阅保持直连。加速服务非 GitHub 官方，不能证明返回内容正确或安全。私人仓库 Token 永远不会传给镜像。

保存后，输入订阅 ID（例如 china-list），点击「检测连通性及规则格式」。检测不写入订阅文件、不应用或重启 DNS。CLI 也可用：

```sh
tgeek-mosdns-rules probe china-list
```

## Nikki 代理 HTTP 407

先保存正确的本地代理地址，再在自己的路由器 LAN SSH 中执行（交互式输入账号密码，密码不回显）：

```sh
tgeek-mosdns-rules proxy_auth
```

认证绑定保存时的具体代理地址；变更端口、地址或协议后重新设置，防止凭据发送到旧地址之外。输入空账号即可清除凭据。不要在 URL 或命令参数中放密码。若 Nikki 并未开启 HTTP/SOCKS5h 代理服务，请直接用直连或可信镜像。

## 私有 GitHub 仓库

1. 在 GitHub Settings → Developer settings → Personal access tokens → Fine-grained tokens 中，为目标仓库创建最小权限、限定有效期的 Token（Repository access 仅本仓库，Contents: Read-only；不需要写权限）。
2. 在自己的路由器 SSH 输入：

```sh
tgeek-mosdns-rules github_token owner/repository
```

根据提示输入 Token，不放入命令参数、订阅 URL、公开仓库或聊天。每个仓库单独配置，输入空值可移除，Token 可在 GitHub 设置中撤销。当前解析支持 `https://raw.githubusercontent.com/OWNER/REPO/main/file.list`、`.../refs/heads/main/file.list` 及 GitHub raw 页面路径，使用单段分支名（如 main）或提交 SHA，文件名区分大小写；不支持含斜杠的分支名作为单独 ref。
3. 自定义订阅使用原始 raw URL（不带 Token）；更新相应 ID 或检测连通性。API 使用 `application/vnd.github.raw+json` 获取原始文件（参考 [GitHub Contents API](https://docs.github.com/en/rest/repos/contents#get-repository-content)），私有仓库必须可以访问 api.github.com。若选了 Nikki 本地代理，官方 API 经本机代理；若选镜像，私有仓库仍通过直连 GitHub API，绝不会把认证头发到镜像。认证请求不跟随重定向。
4. CLI 确认后再启用源。下载失败出现 HTTP 404 时，同时核对仓库、分支、大小写和 Token 的仓库访问权限；401/403/429 检查 Token、有效期、权限或 API 限流。

凭据文件 `/etc/tgeek-mosdns-rules/download-credentials.json` 为当前管理员所有的 0600 文件，不回传明文到 LuCI，凭据通过 curl 配置标准输入而非命令参数传递。文件为本地明文（不是加密保险库），路由器 root 和系统备份仍可能读取；保护设备与备份，禁止上传至公开仓库。已合法缓存的 Nikki 私有本地文件不会被插件自动扫描或复制。

## 失败不覆盖与状态说明

- 后台任务「已完成」只说明执行结束，最近订阅下载会单独显示成功/失败数量；CLI update 有订阅失败时返回非零退出码。
- HTTP 407 为代理认证问题；HTTP 404 可能为地址/权限；curl 2 为参数或功能问题；curl 6 为 DNS、7 为连接、28 为超时、35 为 TLS 握手、60 为证书验证问题。不会输出可能包含私密地址或凭据的完整 stderr，TLS 诊断展示 curl 真实退出码及可提取的实现错误码。
- 已存在有效文件时，单源失败保持旧文件及计数；启用且所属模块开启的来源缺少有效文件时应用阻断（暂停模块不要求其下载文件），现有实际运行配置和上一个有效 export 不覆盖。新装首次下载失败不要强行应用空规则。关闭失败且无缓存的来源后，可应用其余完整规则。
- 已接管且主动开启自动应用：有有效新规则、完整订阅文件、运行配置一致时才尝试隔离测试和应用；完全失败时保留旧运行配置。同一实际规则摘要不需要重新启动。
- 同一来源内容、分类和摘要未变时，其他订阅的重叠统计变化不会导致「旧规则仍生效」。若整体生成摘要与当前可信生效配置相同，也不需要重新应用。
- 本插件不会为修复下载改变 MosDNS/Nikki DNS 上游、端口或设备 ACL。安装器的 TGEEK_GITHUB_PREFIX 仅影响软件包下载；订阅下载方式在插件内部单独设置。
