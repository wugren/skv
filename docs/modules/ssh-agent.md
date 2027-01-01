# ssh-agent

当前仍是一个项目级模块，涵盖远程签名方案、Rust 服务端和客户端、交互管理台及静态原型。任务包使用 `modules/ssh-agent/`。

| 范围 | 当前状态 | 权威资料 |
|---|---|---|
| Rust 服务端 | `skv-server` 含 crate 内独立密钥库、诊断日志、客户端凭据管理、告警、只读系统概览聚合与默认注册的 Agent HTTP 接口；密钥库经管理员接口解锁后可用于托管密钥与 Agent 签名 | [包清单](../../src/skv-server/Cargo.toml) |
| Rust 客户端 | `skv-shim` 为本地 OpenSSH Agent，读取用户配置后通过 Bearer HTTP 调用 `skv-server` 完成列举、会话绑定和登录签名；支持 Windows 命名管道与 Linux/macOS Unix socket | [包清单](../../src/skv-shim/Cargo.toml) |
| Vault、网关、客户端 shim 与本地接入 | 服务端 HTTP 与 shim 本地接入已实现；设计基线见远程签名方案 | [设计基线](../远程签名SSH-Agent实现方案.md) |
| 管理台 | 服务端内嵌页面，同源调用账号和管理接口。静态原型仅用于演示 | [交互页面](../../src/skv-server/console/index.html) · [静态原型](../ssh-agent-console.html) |

发行镜像和安装包统一由 GitHub Actions [标签构建](#标签构建和下载)生成。以下工具用于开发调试。Cargo workspace 位于 `src/`。调试前请先安装 Python 3、Rust、Cargo 和本机编译环境。脚本会检查当前 Rust 工具链的 `wasm32-unknown-unknown` 目标、支持 wasm32 的 clang、llvm-ar 和匹配项目版本的 wasm-bindgen CLI。工具齐全时直接构建。缺少可自动安装的工具时，脚本会列出版本、来源和位置并询问一次。输入 `y` 或 `yes` 后才会下载、安装并继续本次构建。回车、拒绝、输入中断或无交互终端时，脚本会提示手动安装方法并以非零状态退出。授权仅限本次。

Rust 目标由 rustup 安装到当前工具链。Windows x64 使用上游发布的 wasm-bindgen 和 LLVM 压缩包，校验 SHA-256 后解压到 `%LOCALAPPDATA%\ssh-agent\tools` 下的版本目录。LLVM 下载约 943 MB，已有可用的 clang 和 llvm-ar 时无需下载。其他平台通过 Cargo 安装 CLI，默认缓存位于 `~/.cache/ssh-agent/tools`，需自行准备 LLVM。删除对应版本目录即可清理缓存。脚本不会修改全局 PATH。

离线或非交互构建请预先运行 `rustup target add wasm32-unknown-unknown` 和 `cargo install wasm-bindgen-cli --version 0.2.130 --locked`，并将所需工具加入 PATH。可通过 `WASM_BINDGEN`、`CC_wasm32_unknown_unknown` 和 `AR_wasm32_unknown_unknown` 指定工具路径。显式指定的工具无效时构建会停止，需修正或取消对应设置。

从仓库根执行 `python scripts/package.py --debug` 构建调试版。脚本调用 `src/tls-wasm/build.py` 构建浏览器包，将同批 `secure-channel.js`、`tls.js`、`tls_bg.wasm` 从 `src/tls-wasm/pkg/` 复制到 `src/skv-server/console/wasm/` 后再编译服务端。生成和复制的资源不提交，禁止手改。单独执行 Cargo 工作区构建或测试前先执行 `python scripts/package.py --assets-only`。只构建 shim 可直接执行 `cargo build --manifest-path src/Cargo.toml --locked -p skv-shim`。两端命令行参数由 clap 解析，均支持 `--help` 与 `--version`：`skv-server --help` 列出服务端描述及 `--config <yaml-or-json-file>`、`--version` 的说明；`skv-shim --help` 列出默认启动及 `connect`、`add`、`remove`、`refresh` 子命令描述，各子命令也支持 `<子命令> --help` 查看该命令与 `host`、`--config <path>` 参数说明。裸机运行 `skv-server --config <配置文件>` 默认在回环地址启动管理服务，默认端口为 `8080`。

### 同一个镜像的两种部署方式

[GitHub Actions](#标签构建和下载) 在 Ubuntu 24.04 上使用 Node.js 24 和 `python3 scripts/package.py --buckyos-web`，按 `scripts/package-lock.json` 执行 `npm ci`，将 BuckyOS 浏览器 SDK、管理台和内层 TLS 的 WASM 编译进服务端。Docker 只从仓库复制已编译的程序。独立运行无需连接 BuckyOS。

正式版本发布成功后，在 Linux amd64 上从 GHCR 拉取镜像。私有包需先用有读取权限的账号登录 `ghcr.io`。以下以 `v0.1.0` 为例，两种部署方式都可以使用该镜像。

```sh
image=ghcr.io/wugren/skv-server:0.1.0
docker pull "$image"
docker run --rm "$image" --version
docker image inspect --format '{{.Id}}' "$image"
```

独立部署也可以从 Actions 下载并解压 `skv-server-linux-amd64`，导入相同构建的归档。

```sh
docker load --input skv-server-linux-amd64.tar.gz
```

使用归档时，将 `COMMIT_SHA` 设为导入时显示的 `skv-server:<完整提交 SHA>` 中的完整 SHA，并与工作流提交核对。

```sh
image="skv-server:$COMMIT_SHA"
docker run --rm "$image" --version
docker image inspect --format '{{.Id}}' "$image"
```

**独立部署**。将 `SKV_DATA` 设为宿主机私有目录的绝对路径，例如 `$HOME/skv-server`。按[服务端启动配置](#独立模式的服务端启动配置)将[配置示例](../../src/skv-server/config.example.yaml)放入该目录，改名为 `config.yaml`，设置独立管理员密码。挂载整个目录以持久化用户目录、签发密钥和旧版数据。镜像以非 root 用户 `10001:10001` 运行，须允许该用户读写目录和已有数据。若沿用专用非 root 服务账号，可在该账号下添加 `--user "$(id -u):$(id -g)"` 匹配原属主，保持目录私有。

镜像不再提供默认配置参数，必须显式传入 `--config`。镜像内置 `SKV_CONTAINER=1`，服务在容器内绑定所有 IPv4 接口，默认端口为 8080。禁止使用主机网络。只向宿主机回环发布端口，跨机访问请在前面部署 HTTPS 网关。

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  --mount "type=bind,src=$SKV_DATA,dst=/var/lib/skv-server" \
  "$image" --config /var/lib/skv-server/config.yaml
```

已有部署须保持原配置文件名、挂载路径和工作目录。原先挂载到 `/data` 的实例继续用 `dst=/data`，在镜像名之前加 `--workdir /data`，之后传 `--config /data/config.yaml`，沿用原 `vault.path`（例如 `/data/vault/vault.skv`）。

**管理台语言**。SKV（显示名 SSH Key Vault）支持简体中文、繁体中文、英语、日语、韩语、法语、德语、西班牙语、俄语和阿拉伯语。账号、密钥名称和原始日志保留原文。浏览器语言偏好保存在 `skv.locale`；从旧版本升级后原 `skv-agent.locale` 偏好不再读取，需要重新选择语言。

- **独立部署**。首次访问时，独立部署按浏览器的语言偏好顺序匹配。可在登录页或登录后的管理台切换语言，无需重新登录。当前浏览器会为该站点记住选择，选回“跟随浏览器”即可清除偏好。浏览器禁用本地存储时，切换只在当前页面生效。
- **BuckyOS**。BuckyOS 安装优先采用受信桌面提供的语言，其次采用可读取的当前账号语言。无论从桌面打开还是直接访问应用，管理台都不提供语言选择器，也不读取独立部署的语言偏好。平台语言不可用时按浏览器偏好匹配。

两种部署都在没有匹配语言时使用英语。应用在 `dapp_meta/app.json` 的 `presentation` 中为 `title`、`summary` 与 `description` 提供 BuckyOS 支持的 10 种语言（`en`、`zh-CN`、`zh-TW`、`ja`、`ko`、`fr`、`de`、`es`、`ru`、`ar`）的显示名与描述，安装确认页和桌面按当前语言选择文案，缺失时回退基础语言、英语或首个非空值。BuckyOS 桌面通过 `presentation.links.app_icon_url` 读取应用图标；本应用将其设为相对应用 web host 的 `icon.svg`，由服务端内嵌的匿名静态资源 `/icon.svg` 提供，内容与管理台品牌标记相同的蓝底白色钥匙 SVG。`presentation.icons` 需要对象 ID 且当前不向浏览器提供，保持为空。修改管理台页面或该图标资源后，需重新构建服务端镜像并重新打包 PIKG 才会在运行应用中生效。应用先后从旧名称 ssh-agent、skv-agent 更名为 SKV（显示名 SSH Key Vault，应用 DID `did:bns:skv.wugren`）；旧实例及其数据保留原状，不会自动迁移。

**安装到 BuckyOS**。在对应版本的仓库根目录准备 Python 3、Node.js 24 和 npm。脚本使用 [PIKG 配置](../../dapp_meta/pikg.json) 指定的镜像；每次打包前总是拉取并核对远端 tag 的 linux/amd64 镜像，不复用本地已有 tag，私有镜像需先执行 `docker login ghcr.io`，拉取或核对失败则停止打包并保留已有离线包。脚本默认使用 [AppDoc](../../dapp_meta/app.json) 中的发布者 `did:bns:wugren`，应用 DID 为 `did:bns:skv.wugren`。

```sh
python scripts/package.py --pikg --output skv-0.1.0.pikg
```

其他发布者可用 `--pikg "$PUBLISHER_DID"` 指定自己的单标签 BNS DID。脚本仅在临时目录更新发布者、作者及对应的应用 DID，检查打包前后镜像 ID 一致并校验包。请使用新的输出文件名，核对并保留镜像 ID 和包摘要。通过目标 Zone 的应用安装器导入该包，由将要管理此实例的用户安装。发布者和安装者可为不同主体。

**打包与发布 App**。本应用只有一套配置，读取 `dapp_meta/app.json` 与 `dapp_meta/pikg.json`，不区分开发或正式渠道。准备 Python 3、Node.js 24 和 npm 后，可在仓库根目录打包输出到 `dist/`；每次打包前总是拉取并核对配置镜像的远端 tag（linux/amd64），不复用本地已有 tag，私有镜像需先执行 `docker login ghcr.io`，拉取或核对失败则停止打包并保留已有离线包：

```sh
python scripts/pack_app.py
```

脚本复用 `scripts/package.py` 的 PIKG 打包流程，生成按元数据命名的 `dist/skv-0.1.0.pikg`，并输出应用 DID、版本、镜像 ID、包摘要和路径。成功时替换 `dist/` 中同版本已有离线包，失败时保留原包且不留下临时目录；脚本不登录镜像仓库或 Zone，也不发布。

**镜像布局与摘要规范化**。`scripts/package.py` 在 `pikg pack` 后、`pikg info` 校验前检查 Docker 镜像子包：从镜像归档的 `manifest.json` 读取并校验配置内容，将 AppDoc 的 `docker_image_digest` 修正为镜像 config digest（而不是 containerd image store 下 `docker image inspect .Id` 返回的 manifest digest），并同步重算受影响的 PIKG 内容摘要、`PackageMeta`、`pkg_objid` 与 `app_doc_id`。子包统一为 OCI layout：保留兼容 Docker classic 加载的 `manifest.json`，并包含 `index.json`、`oci-layout` 与 `blobs/sha256` 下的 config、gzip layer 与 manifest；classic `docker save` 的 legacy 布局会在打包时转换为相同结构。这样无论打包机及目标节点使用 Docker classic 镜像存储还是 containerd image store，生成的包都满足 BuckyOS 节点的镜像摘要校验和加载要求。脚本输出与返回的包摘要为规范化后 PIKG 文件的实际 SHA-256；校验或转换失败会中止打包并保留已有输出。

发布脚本使用同一套配置，默认读取已安装 BuckyOS CLI 当前生效配置中的 HTTPS Zone 与端点，也可显式指定远程 Zone 域名。CLI 默认位于 `BUCKYOS_ROOT` 下的 `bin/buckyos.cmd`（Windows，默认 `C:\buckyos`）或 `bin/buckyos`（其他平台，默认 `/opt/buckyos`），可用 `BUCKYOS_ROOT` 指定安装目录，且需支持 `app publish <pikg>`（例如 0.7.233）：

```sh
python scripts/publish_app.py
python scripts/publish_app.py --zone zone.example.com
```

脚本在隔离临时目录重新打包，不读取、移动或覆盖 `dist/` 中已有离线包；核对包信息、公开 Zone DID 和已登录用户后只调用一次 `app publish`。成功时输出版本、摘要和应用 DID。CLI 会独立登录，提交前会提示再次输入用户名和密码，有密码的会话还可能按提示确认。失败时脚本只输出固定错误码和安全提示，不回显 CLI 原始输出或凭据，不自动重试、升版或签名：登录失败、上传前失败或同版本内容冲突说明未发布或未变更；已上架但 App DID 发布失败或结果未确认时，请先核对目标 Zone 的货架与应用服务，再决定是否重试。发布者和安装者可为不同主体；其他发布者仍可用上方 `--pikg` 命令生成包后手动导入。

- App 不传 `--config`。节点按 BuckyOS 的 `src/kernel/node_daemon/src/app_loader.rs` 注入 `BUCKYOS_APP_DID`、`BUCKYOS_APP_ID`、`BUCKYOS_APP_INSTANCE_ID`、`BUCKYOS_OWNER_USER_ID`、`BUCKYOS_APP_TOKEN`、`BUCKYOS_ZONE_CONFIG`、`BUCKYOS_HOST_GATEWAY` 和 `BUCKYOS_DATA_DIR`。实例 ID 必须是 `<app_id>@<安装者>`。混用本地配置、标记不完整、平台初始化失败都停止启动。服务通过受信任的内部网关 3180 端口调用 Verify Hub 和 Control Panel，必须隔离这段 HTTP 链路。禁止在镜像、日志、手工配置中放入运行时令牌。
- 单个 `www` Web 端点映射容器 HTTP 8080，`scope` 为空字符串，`allow_guest` 为真。确认安装后的网关仍允许访客请求到达应用，否则无 Cookie 的 shim 会被重定向。对外仅开放受信任的 HTTPS 域名，保留 Authorization、Host、Origin、WebSocket 升级和平台的 `/sso_refresh` 路由。用宿主机防火墙或网络策略限制映射端口只供网关访问，尤其要检查 Docker 发布端口的转发规则。从外部网络验证直连失败后再接入真实密钥。
- 两种 Docker 部署均需绑定支持文件锁的宿主机 ext4 私有目录，确保容器用户（默认 `10001:10001`）可读写该目录及已有数据。容器可写层或其他文件系统可能在首次保存密钥时失败。App 使用实例独占的持久目录，保留 `users/`、`admin-signing.der`、旧版原件和配套文件。升级前停止旧实例并完整备份。回退时用原镜像、原启动参数及对应的目录备份，禁止两个实例共用目录。独立模式和 App 不自动互迁。重启后重新登录并按需解锁。
- 匿名访问仅提供登录页、静态资源、登录入口和最小模式信息。`GET /account/auth_config` 返回 `{"mode":"local"}` 或 `{"mode":"buckyos","app_id":"…"}`。只有 App 注册 `POST /account/buckyos_login`，要求 Bearer 用户会话和 `X-SKV-Login-Nonce`（32 字节随机数，无填充 Base64url）。返回 `subject`、`session`、`expires_at`（Unix 秒）、`proof_public_key` 和 `signature`。失败按格式、令牌、授权、限流和上游不可用分别返回 400、401、403、429、503。限流按直连地址每分钟 30 次，同一代理后的用户共享配额。
- 管理台只在 Zone 的 HTTPS 子域使用平台登录，并只允许该 Zone 的 `https://sys.<zone_host>` 嵌入。首次信任依赖网关可靠分发页面、脚本和 WASM。服务在管理台脚本中提供当前进程证明公钥、Zone 域名和实例摘要，浏览器以它们核对登录响应和内层 TLS。能替换整个页面的网关也能替换信任信息。禁止跨实例缓存或改写资源。
- App 允许本 Zone 的实例 Owner 以及获 BuckyOS 应用授权的有效普通用户或管理员登录。服务先核验目标实例、用户会话和当前账号，再查询该实例对实际用户的授权。服务令牌仅用于本实例权限检查。平台无法确认时暂停操作。管理台 JWT 最多 300 秒且不超过平台会话到期时间。退出网页后 BuckyOS 仍保持登录。SSH 签名需独立客户端凭据及已解锁的个人 Vault。

### 多用户和旧版数据升级

独立部署可继续使用一个 `account`，或替换为 `accounts` 数组。每项包含 `username` 和 `password`，用户名唯一且稳定，最多一项提供实例级 `signing_key`。两种写法互斥，重启后生效。变更用户名相当于切换个人目录，禁止将原用户名重新分配给其他人。BuckyOS 不从本地配置读取账号，应用可用范围由平台设置。两种模式的 `admin-signing.der` 均留在实例级，禁止随个人数据导出。

每人独占 `service.sqlite3`、`vault/vault.skv` 和守卫文件，独立部署使用配置文件同级的 `users/<用户名>/`，例如 `users/admin/service.sqlite3` 和 `users/admin/vault/vault.skv`。BuckyOS 使用 `BUCKYOS_DATA_DIR/users/<user_id>/`。用户名按原样保留，文件系统管理者可见。请避开以点开头、以点结尾、含路径分隔符、控制字符或 Windows 非法字符的名字以及保留设备名。不同用户在目标文件系统上必须能区分。必须整体持久挂载。服务器启动时重建客户端凭据索引。策略、审计、签名记录、通知和备份恢复由个人库管理。平台撤权在服务核验时生效，观察到撤权后停用客户端授权并锁库，重新授权后需手动启用。已签发的 SSH 签名无法撤回。

旧实例先停止服务，备份整个数据目录和外置 Vault，确保空间足够容纳新副本。**不迁移试用版哈希目录**。独立模式忽略 `<配置文件>.sqlite3.users/`，其中新增的记录和撤权状态不会同步到新库。若保留了单用户旧库，升级前务必核对其凭据和撤权状态。BuckyOS 若已有不兼容的 `users/`，服务会拒绝启动，须停服备份并将旧目录另存后再使用新布局。独立模式先用原单账号登录完成升级，再切换到多账号配置。BuckyOS 下仅原 Owner 登录触发旧库升级。其他用户先登录只会获得空库。升级在临时目录核验数据库及加密文件后发布，保留原文件，原口令解锁后原有效客户端凭据仍可用。严禁用旧程序同时访问原件。识别到归属冲突、损坏或不支持的结构时停止升级，排查前不要删除用户目录、注册标记、旧库或守卫。回滚前停写，保全新增数据，核对吊销和停用状态，再恢复同一时刻的程序、配置及所有数据。

普通退出不会主动锁库。使用“锁定并退出”或 `POST /api/admin/v1/vault/lock` 可锁定本人库，等待超过 5 秒返回 202 并在后台继续清理。重启服务后需重新登录和解锁。新旧管理台不可混用。

### 管理台使用

启动管理服务后访问 [本地管理台](http://127.0.0.1:8080/)，自定义端口时使用配置中的端口。固定的页面、`/icon.svg` 与 `/console/` 下的静态资源由 [console.rs](../../src/skv-server/src/console.rs) 编译时嵌入，更新页面后需重新构建服务。独立模式登录使用配置中的管理员账号。访问和刷新令牌仅保存在页面内存，刷新浏览器需重新登录。页面内的刷新按钮重新查询数据。退出清除当前页面会话，服务端没有注销接口。登录页和登录后的顶栏右上角均提供仅含图标的 GitHub 按钮（悬停提示与可访问名称随界面语言显示“GitHub 仓库”），点击在新标签页打开项目仓库 `https://github.com/wugren/skv`；窄屏下顶栏和登录卡片会为按钮留出空间。

管理台提供概览、托管密钥与加密备份恢复、客户端授权、签名日志、告警通道、审计查询。不可用的服务会显示提示。签发或轮换客户端凭据后请立即保存，关闭弹窗后无法再次查看完整凭据。客户端授权列表操作列提供启用/停用、编辑（非已吊销）、详情与删除按钮；点击编辑或详情先加载最新详情，详情以居中模态框展示。编辑弹窗可修改名称、环境、有效期、权限、密钥白名单、来源白名单、设备 ID 与速率限制，保存后立即生效并使编辑前建立的会话绑定失效，凭据 token 保持不变；已吊销凭据不提供编辑。删除前弹出确认对话框，确认后永久移除该凭据记录并立即使对应客户端失效，取消不提交；删除成功后刷新列表。告警试发会实际发送通知。写入结果不确定时先刷新核对，若提示操作已生效但审计未确认，请勿重复提交。独立模式登录使用 WebCrypto 计算约定的双重摘要并验证服务端证明，缺少 `crypto.subtle` 时拒绝提交；刷新只使用登录时固定的公钥验签，失败即清空会话重新登录。托管密钥页或密钥详情、生成、删除、备份、恢复以及客户端授权“从托管密钥添加”遇到密钥库锁定或未初始化时，在页面或共享弹窗中提示输入解锁口令或设置并确认新口令，通过内层 TLS 安全通道提交，成功后重新加载当前页面数据，写操作不自动重放。口令只存在于当前表单和必要的加解密内存，关闭弹窗、切页、退出或会话失效即清空，不进入 URL、浏览器存储、日志或提示。

默认项目回归包含原型静态 smoke（`dv`）。独立密钥库另外有 Rust 模块级测试与 Linux ext4 虚拟机断电恢复验证，不覆盖浏览器交互、实际 SSH 联通性或其他平台的写入语义。

`skv-server` 的 crate 内密钥管理由 `key_management` 持有。库加载成功后才能签名或变更，变更成功前自动原子保存。加密备份按字节返回，不写导出文件。口令强度和远端授权归产品与服务层。持久库支持 Linux ext4、Windows 本地 NTFS 和 macOS 本地 APFS。建议让服务创建专用目录。Windows 要求当前用户所有、禁止继承且仅当前用户拥有完全控制权，拒绝重解析点。macOS 要求当前用户独占权限、无扩展 ACL，路径不能经过符号链接。Windows 使用文件刷新和写穿透重命名，两个新增平台均未验证真实断电恢复。条目保存创建时间、用途和可选有效期；签名在解封前拒绝已到期密钥。管理创建支持 Ed25519、ECDSA P-256 和 RSA 3072，内部别名由密钥 ID 派生。删除是不可逆的吊销墓碑，不是保留材料的卸载。当前磁盘格式为 v3、导出包为 v2，旧格式按无效格式拒绝，不迁移或覆盖。该模块通过 `admin_api` 注册管理端点，并由 `agent_api` 在逐请求凭据认证与授权后调用 `VaultSession` 完成 Agent 签名。

`skv-server` 的 `logging` 模块负责脱敏诊断记录、查询、CSV 和签名指标。调用方提供 `sqlx::SqlitePool` 并管理其生命周期，诊断保留期默认 30 天、可配置，不单独长期归档。它不持有鉴权状态，也不替代审计日志。管理端只读查询由 `admin_api` 提供，尚未接入真实签名事件采集。

`audit` 接收调用方提供的 `sqlx::SqlitePool`，向 `skv_audit_events` 顺序追加时间、操作人、动作、对象和脱敏来源网段。SQLite 分配用于分页的内部序号，`AuditLog` 按操作人和动作查询。管理查询权限及写入失败后的业务处理由调用入口负责。现阶段由服务装配接入各事件入口。

`client_credentials` 是 crate 内的客户端登录凭据管理模块。服务启动时先用共享池初始化凭据表（schema v2，含环境字段；作用域位图范围 0..31，包含 `sign`、`list_keys`、`read_pubkey` 与 `sign_unbound`；通知设置占用同表新增的 `notify_on_sign` 和 `notify_channels` 两列，表版本标记仍保持 v2，不迁移、不改写既有不含新列的 v2 库，此类旧库因结构不符被拒绝加载，需删除或重建本地数据库；新库按含新列的 v2 定义创建），无需额外配置即可构造凭据管理器并加载授权缓存。每个库由一个管理器写入。默认有效期 90 天，可显式签发永不过期凭据。已过期但未吊销的凭据可通过编辑有效期恢复；已吊销凭据不可恢复、轮换、编辑参数或重新启用，但可被删除清理。任意状态凭据均可永久删除，删除在事务内移除记录并使授权缓存与已建立会话绑定立即失效。参数编辑在单次写事务与 revision 递增中持久化并刷新授权缓存。签发与轮换成功时才交付 secret，库中只保留带域分隔的 SHA-256 摘要与元数据；旧 HMAC(pepper, secret) 摘要不迁移、不改写，对应凭据校验失败，可通过吊销并重签恢复。签名前凭据检查只读内存，并校验当前状态、作用域、来源和签名密钥白名单；`sign_unbound` 必须与 `sign` 同时存在才生效，默认签发凭据仍仅含 `sign`。每份凭据还保存 `notify_on_sign` 与 `notify_channels`（默认关闭与空列表），随身份认证结果提供给 Agent 签名通知流程；`POST /api/agent/v1/sign` 的认证快照包含凭据 label 与通知设置。此模块已接入 Agent HTTP 路由的逐请求认证与签名前授权检查，并继续独立承担管理端鉴权；管理写操作接入共享审计。

`alarm` 提供统一异步发送接口、飞书/Lark、企业微信和 SMTP 适配器，以及基于可信设备上下文的独立规则决策；签名与管理员登录通知复用其通道管理与 `AlarmTargets::Selected` 分发。内置加载器随管理器启动注册，扩展通道在启动前通过各自的静态 `register()` 注册。装配方为一个逻辑数据库打开一个管理器，SQLite 恢复多实例配置与启停状态。通道以唯一名称为标识（去除首尾空白后非空、不超过 128 字节、无控制字符、不含 `/` 或 `\`、不为 `.` 或 `..`）；`skv_alarm_service_v1` 使用名称主键，旧 `id` 表结构和旧环境变量引用配置不迁移、不兼容并拒绝加载；旧记录需删除或重建告警通道数据后按新格式创建，混合版本下旧版本无法加载新直填配置，回滚需清理旧/新告警通道记录或恢复数据库备份；既有仅含 `webhook` 的飞书/Lark 直填配置继续有效、无需迁移。Webhook 通道在 `config.webhook` 明文保存完整 HTTPS URL 并按对应平台端点规则校验；飞书/Lark 额外支持在 `config.secret` 明文保存可选签名密钥（去除首尾空白后非空、不超过 256 字节、无控制字符），存在时每次发送/试发使用当前 Unix 秒级时间戳 `timestamp` 计算 `sign = Base64(HMAC-SHA256(key = "{timestamp}\n{secret}", message = ""))` 并写入请求体（文本消息字段不变），省略 `secret` 时请求体与既有实现一致，既有仅含 `webhook` 的飞书/Lark 配置无需迁移；企业微信 Webhook 仅以 URL 中的 `key` 作为凭据，不支持额外签名密钥。邮件通道在 `config` 明文保存 `host`、`port`、`from`、`recipients`、`username`、`password`，直接用于 SMTP 认证。飞书/Lark 使用与该适配器兼容的自定义文本机器人配置，邮件使用隐式 TLS 465 或强制 STARTTLS。管理端通过 `admin_api` 提供通道创建、摘要列表、启停和试发；签名通知与管理员登录通知已接入。通知设置存储规则：密钥侧设置按 `key_id` 保存在服务 SQLite 的 `skv_key_notification_v1`（`notify_on_sign`、`notify_channels` JSON 数组）；管理员登录通知为 `skv_admin_login_notification_v1` 单例（`notify_on_login`、`notify_channels`）；缺少记录时按关闭/空列表读取。通道名称按 `ChannelName` 规则校验并去重，最多 128 个；开启通知时至少选择一个当前存在的通道，未知通道返回 400；仅向所选且当前启用的通道发送，暂停通道跳过。

独立模式下，`skv_server` 导出 `HyperHttpServer` 和 `HttpServerConfig`。服务入口在共享实例上调用 `account::register_with_login_listener`，无监听需求的调用方仍可使用 `account::register`；两种入口都执行同一套摘要登录、服务端证明和验签刷新契约。`POST /account/login` 使用 `user_name`、`timestamp`、`password`、`login_nonce`：`login_nonce` 为 32 字节安全随机数的无填充 Base64url；`password` 为 64 位小写十六进制最终摘要 `hex_lower(SHA-256(D || ASCII(decimal(timestamp))))`，其中内层 `D = SHA-256(UTF8(管理员密码))` 由服务端启动时从配置口令生成并只保存在零化内存。服务端用自身 Unix 整秒先拒绝未来时间戳，再要求 `0 <= now - timestamp <= 30`（恰好 30 秒有效）；同一进程内同一管理员和时间戳只允许一次正确验证通过，错误摘要不占位，容量不足拒绝新登录，重启清空记录。旧客户端、缺失或非法随机数、明文密码、毫秒时间戳以及过期或重复请求均不签发令牌。成功响应 `result` 仍含 `session` 和 `refresh_session`，并增加 `proof_public_key` 和 `server_proof`：证明以 `D` 为 IKM、`login_nonce` 原始字节为 salt、`ASCII("skv-login-v1/server-proof")` 为 info 经 HKDF-SHA-256 得到 32 字节密钥 `K`，再对 `F("skv-login-v1", user_name, timestamp, login_nonce, SHA-256(session), SHA-256(refresh_session), proof_public_key)` 做 HMAC-SHA-256；所有二进制字段统一使用无填充规范 Base64url，`F` 为各字段加 2 字节大端长度前缀后按顺序拼接（字符串取 UTF-8，整数取规范十进制 ASCII，密钥、摘要和随机数取解码后的原始字节）。`proof_public_key` 是当前进程独立随机生成的 ECDSA P-256 未压缩公钥（65 字节），独立于管理员 JWT Ed25519 密钥和 SSH 密钥，重启换钥。`POST /account/refresh_session` 保留原 Bearer 刷新令牌，必须额外携带 `X-SKV-Refresh-Nonce`（新的 32 字节随机数 Base64url）；成功响应增加 `result.refresh_signature`，为同一证明私钥对 `F("skv-refresh-v1", refresh_nonce, SHA-256(old_refresh), SHA-256(new_session), SHA-256(returned_refresh))` 的 ECDSA P-256/SHA-256 签名（64 字节大端 `r||s`）。管理台验证登录证明后才采用令牌并固定公钥，刷新只用该公钥验签，失败即清空会话要求重新登录。个人库初始化或升级失败时登录返回 HTTP 503。其余登录与刷新响应使用 HTTP 200 的 `err`/`msg`/`result` 信封，业务错误码沿用库约定且不返回令牌。账号查询要求有效业务 JWT。登录与按请求体查询账号的 JSON 上限为 64 KiB，登录限流优先采用 `X-Real-IP`，并在读请求体前检查限额。

独立模式的登录接口在个人存储可用时使用库的原生响应，成功和账号错误均为 HTTP 200。客户端读取 `err` 字段，值为 0 表示成功，超额时返回 `TooManyRequests` 对应的错误码。登录和按请求体查询账号的 JSON 上限为 64 KiB。

### 独立模式的服务端启动配置

以 `--config` 启动时，服务端通过 `sfo-log` 将带 UTC 时间和级别的运行日志写到标准错误流，不创建日志文件。`INFO` 显示启动和组件状态、绑定成功后的监听地址、登录成功及已写入审计的管理动作类别。`WARN` 提示登录失败、密钥库不可用或数据库重试。`ERROR` 提示启动失败、审计异常或高优先级告警投递失败。审计异常时，相关业务操作可能已经生效。

终端日志仅接收指定事件，`RUST_LOG` 不会开启第三方请求明细。队列满时会丢弃新的运行提示，Ctrl+C 也可能中断尚未写出的消息。审计和 SQLite 诊断记录仍按各自的规则保存。升级 `sfo-http` 时需核对绑定成功通知的来源和格式，见 [运行日志输出](../../src/skv-server/src/runtime_log.rs)。

将 [YAML 示例](../../src/skv-server/config.example.yaml) 复制到只有服务账号可读写的目录，例如 `config.yaml`。替换管理员密码占位符。用 `skv-server --config config.yaml` 启动。示例中的密钥库保留可选路径与可选的 KDF 内存配置，口令不写入配置。

配置文件上限为 64 KiB。建议使用 UTF-8 YAML，口令、路径和十六进制字符串建议加引号。按内容读取，原 JSON 文件可继续使用，管理接口仍使用 JSON。**已有部署可保留原配置文件路径**，即使将内容改成 YAML 也可沿用原数据库。每个实例使用独立的配置目录。`users/` 绑定首次启动的配置文件名，改名或换用同目录其他配置会被拒绝。旧单用户库仍按原配置文件名追加 `.sqlite3` 查找。

单账号启动配置的 `account` 对象需要 `username`、`password`，`login_rate_limit` 对象需要正数 `window_seconds`、`max_attempts`。`port` 缺省为 `8080`。顶层可选 `environment`、`region` 字符串仅用于概览展示：去除首尾空白后空串视为缺失，非空时最长 64 字符且不得含控制字符，否则启动失败。可选 `vault` 对象包含可选 `path` 与可选 `kdf`。`path` 仅用于定位旧版 Vault，缺省为当前工作目录下的 `data/vault.skv`，相对路径按进程工作目录解释。`kdf.memory_mib` 控制新建密钥库与新导出备份的 Argon2id 内存成本，缺省 62 MiB（`m_cost = 63,488` KiB），允许 1..1024 MiB，`t=4`、`p=4` 固定；非法值按 `invalid server configuration` 启动失败，发生在创建数据库与密钥库之前。打开既有密钥库或导入既有备份时按文件头记录的 `salt/m_cost/p_cost/t_cost` 参数派生，并在分配派生内存前完成规范格式、1..1024 MiB 范围与固定 `t/p` 校验，因此兼容旧 1 GiB 文件且不改写文件、不要求迁移。启动阶段会打开个人数据根目录，不读取 Vault 口令，不创建 Vault 文件，口令通过管理员安全通道提交解锁，且只保存在进程内存中，服务重启后重新锁定。已移除 `vault.passphrase`、`vault.mode` 与 `client_credentials` 配置项，仍包含这些字段的旧配置按未知字段启动失败，不自动迁移。配置及账号初始化成功后，程序默认绑定 `127.0.0.1`，容器中设置 `SKV_CONTAINER=1` 时绑定 `0.0.0.0`。密钥库未解锁或未初始化时管理认证与其他管理页面仍可用，密钥与备份恢复接口返回 HTTP 423 及当前状态；在支持的文件系统上首次真正保存（创建密钥或恢复导入）时才创建父目录与密钥库文件。配置错误不会创建、重置或覆盖密钥库。部署侧 HTTPS、Vault 和 SSH 签名属于各自的服务边界。

#### 管理员 JWT 签名密钥

- 省略 `account.signing_key` 时，服务首次启动在配置文件同目录生成 `admin-signing.der`，重启复用。已有文件损坏、不可读或不是普通文件时启动失败，不会覆盖。首次创建要求目录可写且文件系统支持硬链接。请限制目录和备份访问权限，Windows 新文件继承目录 ACL，Unix 新文件权限最多为 0600。
- 同一目录中的配置默认共用一把密钥。需要隔离管理员会话的实例请使用不同目录或分别指定不同的内联密钥。备份时请保留密钥，丢失后重新生成会使旧令牌失效。
- 若指定 `account.signing_key`，服务只用这个值，不读写默认文件。可复制 `openssl genpkey -algorithm ED25519` 输出中间的 Base64 正文，去掉首尾标记和换行后作为单行字符串填写。格式为未加密 Ed25519 PKCS#8 DER 的标准 Base64。空值或格式错误会导致启动失败。配置及备份包含明文私钥，请勿提交到仓库。
- 升级时，旧 `account.signing_key_path` 按未知字段忽略，不自动导入或删除旧文件。若要保留原密钥，可将原 DER 文件的单行 Base64 写入 `signing_key`，或在首次启动前将原 DER 置于默认位置。切换到不同密钥会使旧令牌失效。该密钥仅用于管理会话，不能用于 SSH 签名授权。
- 直接调用 Rust 账号注册接口时，请提供内联密钥或用 `AdminAccountConfig::with_config_path` 绑定服务配置路径。两者都未提供时，注册返回配置错误。

### 服务存储与管理员登录审计

`main` 为每个用户创建一个 `ServiceStorage`，数据库文件为个人目录中的 `service.sqlite3`。配置和数据库应置于仅服务用户可读写的目录中。旧的 `.audit.sqlite3` 和其他独立库不自动迁移或删除。先由凭据模块检查空库及全库版本（当前凭据 schema 为 v2；v1 及未知版本按不支持拒绝，不迁移、不覆盖），再用同一个 `SqlitePool` 依次初始化审计、诊断和告警存储。数据库不兼容时禁止重置。其他模块通过装配层获取已初始化的 `Arc<AuditLog>`，无需自己打开审计库。写审计前应先结束自身写事务并释放连接。

`account` 通过 `LoginEventListener` 通知一次登录结果。监听器实现须使用 `#[async_trait::async_trait]` 和 `async fn on_login`。成功操作人为已验证的管理员主体，无法验证身份的登录失败仅记入实例诊断，不写入任一用户的个人库。审计来源只取直连对端，持久化时脱敏为网段。刷新和账号查询不发登录通知。

登录监听器直接等待共享审计对象的 `record`，上限为 500 毫秒。正常写入在登录响应之前完成。个人库初始化失败时拒绝该用户登录，修复后重新登录。审计未就绪、写入失败或超时会产生脱敏诊断，不改变登录结果，不缓存或重放事件。超时并不能确定 SQLite 是否已经提交。

`GET /api/admin/v1/audit-events` 要求唯一的管理员 Bearer 访问令牌。必填 `limit`（1 至 200），可选 `actor` 和 `action` 精确匹配审计编码（如 `admin:admin`、`admin_login_failed`），可选 `before_seq` 为正整数。JSON 返回按写入序号倒序排列的 `entries`，每项含 `recorded_at_ms`、`actor`、`action`、`object`、`source`。下一页使用返回的 `next_before_seq`，末页为 null。参数无效返回 400，认证无效返回 401，审计不可用返回 503。

签名日志的两个 GET 接口也要求唯一的管理员 Bearer 访问令牌，响应禁用缓存。参数错误返回 400，未授权返回 401，存储不可用返回 503。

- `/api/admin/v1/sign-logs` 必填毫秒时间范围 `from_ms`（含）和 `to_ms`（不含）。可选精确筛选项为 `outcome`（success、denied、error）、`client_id` 和 `key_id`（32 位十六进制）、`source_ip`、`reason_code`（access_denied、vault_locked、vault_uninitialized、service_failure；旧 key_unavailable 已移除，筛选返回 400）。`limit` 默认 100，范围 1 至 500。返回 `entries`，按时间和日志 ID 倒序。保持筛选条件，把 `next_cursor` 作为下页的 `cursor`，末页为 null。
- `/api/admin/v1/sign-logs/{log_id}` 使用列表中的正整数日志 ID。未找到或非签名事件返回 404。详情和列表行均只含 `log_id`、`occurred_at_ms`、`event_kind`（sign_request）、`outcome`、`client_id`、`key_id`、`source_ip`、`duration_ms`、`reason_code` 和 `signing_mode`（`bound`/`unbound`；`/keys` 未解锁失败记录为 null；非签名事件为 null），缺失值为 null。CSV 导出在原有列末尾追加 `signing_mode` 列，空模式输出空字符串；既有审计表与审计动作不变。管理台签名日志列表“结果”列在 denied/error 时同时显示对应原因文案，原因筛选与详情使用新原因码。项目未正式发布，不迁移或兼容旧本地诊断表（旧原因码或签名模式约束），如有需要由使用方重建诊断数据库。

托管密钥管理接口也要求唯一的管理员 Bearer 访问令牌，响应禁用缓存，失败只返回标准错误。参数错误、无效密钥标识或未支持的算法返回 400，未知密钥返回 404，状态冲突返回 409，密钥库未解锁或未初始化返回 423 及 `state`（`uninitialized`/`locked`），其他密钥库不可用或提交结果不确定返回 503。创建和删除成功后在 500 毫秒内同步写审计；审计失败时返回 503，并以 `operation_completed` 和 `key_id` 说明密钥库变更已生效。通知设置保存在服务 SQLite，不改密钥库或导出包格式，也不随密钥库备份恢复迁移。

- `/api/admin/v1/keys` 的 `GET` 支持 `comment` 不区分大小写子串、`algorithm`、`purpose` 精确匹配和 `expired` 布尔筛选。`limit` 默认 50、范围 1 至 200，`cursor` 为 `created.key_id`。返回 `keys`、`next_cursor`、全量汇总 `summary` 和 `stats_available`。密钥项含 `key_id`、`alias`、`algorithm`、`comment`、`purpose`、`fingerprint`、OpenSSH 公钥、`created_at`、`expires_at`、`expired`、`today_signatures`、`notify_on_sign` 和 `notify_channels`（未设置时分别为 false 与空数组）。今日签名量为 UTC 当日已记录的签名成功事件数；日志不可用时为 null。
- `/api/admin/v1/keys/{key_id}` 的 `GET` 返回同一形状的单条，未知 ID 为 404。
- `/api/admin/v1/keys/{key_id}` 的 `PATCH` 编辑该密钥的通知设置，请求体只接受 `notify_on_sign`（布尔）与 `notify_channels`（通道名称数组）的任意非空子集：缺省字段保持原值，显式 null、未知字段、非法/未知通道名返回 400；有效设置开启通知时必须至少有一个通道（否则 400）。需要管理员 Bearer 与已解锁密钥库：未知密钥 404，未解锁或未初始化 423 及 `state`，其他存储失败 503。成功返回与详情相同形状的最新密钥并持久化，实际变化时在 500 毫秒内写 `key_notification_changed` 审计（对象为对应密钥，审计失败返回 503、`operation_completed: true` 和 `key_id`）；删除密钥时清理对应通知设置记录，清理失败仅记录诊断，不影响已完成的删除结果。
- `/api/admin/v1/keys` 的 `POST` 接受 `algorithm`、可选 `comment`、`purpose` 和 Unix 秒 `expires_at`；期限必须晚于当前时间，null 或缺失表示不过期。`ssh-rsa` 固定生成 3072 位 RSA。硬件密钥或未知算法仍不支持。
- `/api/admin/v1/keys/{key_id}` 的 `DELETE` 永久移除密钥并写吊销墓碑，之后签名失败且同 ID 或指纹不能重新导入。不提供锁定、解锁或保留式卸载。

### 单把托管密钥导入和查看

托管密钥页可粘贴私钥或选择本地文件，并填写注释、用途和将来的到期时间。仅接受单把 OpenSSH Ed25519、ECDSA P-256 或 RSA（2048、3072、4096 位）私钥，不接受 DSA、其他曲线、硬件密钥、公钥或 SKVX 整库包。遇到加密私钥时，另行输入私钥解密密码，密钥库解锁口令仍需填写。支持 AES-256-CTR 和 bcrypt（最多 256 轮）。浏览器在本地解密后通过原安全通道提交未加密的 OpenSSH 私钥，源密码不发送给服务端。请在可信设备上操作。提交会清空表单，解密失败时请重新选择文件或粘贴私钥并核对密码。元数据使用表单值。导入生成新 ID 和内部别名，以原有格式加密追加，既有数据无需迁移。重复公钥或命中吊销记录返回 409。整库追加恢复仍按 053 跳过已有公钥。

导入单把托管密钥成功后，可在“发布到客户端”中勾选一个或多个客户端凭据，也可直接跳过。跳过不改授权，稍后可从密钥详情补充。发布只将密钥 ID 加入所选凭据的白名单，私钥仍由服务端保管。已授权、已覆盖全部密钥、非启用或缺少签名权限的凭据不能勾选。没有列钥权限的客户端不能通过 Agent 自动列出这把密钥。每项独立提交，部分失败保留已完成项。如结果未知，请先在客户端授权和审计中核对，无需再次导入。

管理员可向 `/api/admin/v1/client-credentials/{ak_id}/allowed-keys` 提交 POST，请求体只含 `key_id`。成功返回 `ak_id`、`key_id` 和布尔值 `added`。重复或全量授权返回 false。仅实际追加才使旧绑定失效并记录 `client_policy_changed`，凭据 token 与其他设置不变。密钥库须已解锁，密钥须可用，凭据须有效且具备签名权限。审计未确认时返回 503 和 `operation_completed: true`。不迁移已有数据，不自动授予历史密钥，旧服务端可通过现有客户端编辑功能手动添加。

RSA 的公钥和筛选类型为 `ssh-rsa`。导入仅接受 OpenSSH 单密钥文件，不支持传统 PEM 或 PKCS#8。RSA 仅用于托管用户密钥，主机绑定算法范围不变。SKV2 与 SKVX 新增可变长度 RSA 密钥条目。升级不迁移、不重置已有数据。写入 RSA 前保留独立旧版备份，先升级 shim 再授权 RSA，旧 shim 可能拒绝整个混合列表。旧服务可能无法读取含 RSA 的库和备份。降级前另行保存新增数据，使用兼容快照恢复，避免覆盖原库。

在密钥详情选择“查看私钥”后，管理员可在弹窗中查看并手动复制未加密的 OpenSSH 私钥，包括过期但未删除的密钥。此操作会将明文交给浏览器，必须信任管理台和运行环境。关闭、切页、退出或会话失效会清除显示，不自动复制或下载。浏览器字符串无法保证物理擦除，复制后请自行清理剪贴板。Agent 客户端无法取回私钥，签名授权不变。

两项操作复用 050 的内层 TLS、052 和 053 使用的分块传输。每次都需管理员会话、已解锁的密钥库及重新输入的解锁口令。通过安全通道调用 `transfer`，文本段为 1 至 32768 字节的 UTF-8 JSON，必填 `passphrase`（1 至 1024 UTF-8 字节）。通道在上传前后和交付私钥时复核授权，不提供普通 HTTP 回退。

- `key.import` 可选 `comment`、`purpose`、`expires_at`（Unix 秒），二进制段为 1 至 16384 字节的 OpenSSH 私钥。成功返回新密钥公开信息，记录 `key_imported`。若提交后审计未确认，返回 503、`operation_completed=true` 和 `key_id`，请刷新列表核对。
- `key.private_view` 还需 `key_id`，不上传二进制数据。未知或已删除返回 404。确认 `key_private_viewed` 审计后才返回私钥原始字节，审计失败或超时返回 503 且不交付私钥。两种审计对象均为 `key:<key_id>`。
- 输入或口令错误返回 400，超限 413，未初始化或锁定返回 423 和 `state`，完成初始化或解锁后需重新操作。导入、查看和备份共享原口令失败计数，60 秒内错 5 次后限流并返回 429，验证成功清零。断线后不重试，结果不明时先核对列表和审计。

### 管理台安全通道

状态查询 `GET /api/admin/v1/vault/state` 仍要求管理员 Bearer 令牌，返回 `uninitialized`、`locked` 或 `unlocked`，无副作用。旧版挑战签发和解锁 POST 路由已经移除。旧客户端必须升级，已打开的管理台请重新加载。服务端和客户端一起回滚或升级，密钥库数据无需迁移。

浏览器按需加载 `/console/wasm/secure-channel.js`。独立的 `tls-wasm` 包通过同源 WebSocket 与独立的 `tls-server` Rust 库交换标准 TLS 1.3 数据。两端用 rustls 和 ring，采用原始 P-256 公钥与传统密钥交换，禁用 0-RTT 和会话恢复。服务端将通道库、管理台和 WASM 内嵌在同一可执行文件中，部署时无需额外的服务、前端目录、构建工具或 CDN。

生产管理台使用 HTTPS，网关在外层终止 WSS。为 `/api/admin/v1/secure-channel` 新建 HTTP/1.1 上游连接，保留原始 Host（包括非默认端口）、Origin、Upgrade 和 Connection 升级头。允许同源 WASM 加载及 CSP 的 `script-src 'self' 'wasm-unsafe-eval'`，保留 `application/wasm` 类型。页面与网关的同源策略须允许连接对应 WSS 地址。只在本机开发时允许回环页面使用 HTTP/WS。原生客户端可以不发 Origin，仍须完成 TLS 和管理员认证。升级或资源加载失败时无降级路径。

客户端先按登录契约验证 `proof_public_key`，内层握手校验固定公钥及握手签名，协商 ALPN `tls-channel/1`。TLS 字节通过二进制 WebSocket 消息传输，记录边界独立于消息边界。内层每帧以四字节大端长度开头，后跟最多 65536 字节的帧体。控制帧使用 UTF-8 JSON。请求字段为递增正整数 `id`、操作名 `op` 和 `payload`。首帧操作 `auth` 载荷为管理员访问令牌字符串，成功后才接受业务。响应为同一 `id`、数字 `status` 和 `data`。连接最多 64 条，全局最多 8 个同时处理的操作，每条连接按序处理。握手与认证各限 10 秒，空闲 120 秒后断开。管理台在刷新令牌、退出或失效时废弃旧通道，换钥需重新登录。每次操作均重新认证并检查权限。断线后不重放，结果未知时先查询状态。

内层 TLS 防止只转发流量的网关读取通道内的口令和响应。外层登录与刷新令牌仍对终止网关可见。管理台和 WASM 的分发必须可信，替换脚本或持有被盗令牌的攻击者超出这层保护。通道认证不会授予 SSH 签名权限。通道支持初始化、解锁、备份、恢复以及需要独立确认口令的单把导入和查看私钥。

新建密钥库和设置新备份口令均要求至少 10 个 Unicode 码点，同时包含 ASCII 大写字母、小写字母、数字和可见标点。空白不算标点，口令不裁剪也不做归一化。页面和服务端都执行校验。解锁旧库、复核原口令和恢复既有备份仍按原始字节验证，不额外要求强度。建议备份单独使用随机长口令。

密钥库保持解锁直到服务进程结束。进程为常驻主密钥分配独占内存页，在 Windows 使用 VirtualLock，在 Linux 和 macOS 使用 mlock。Linux 同时排除该映射的常规核心转储。释放时先清零再解锁。初始化或解锁时无法建立内存保护会返回 503 和 `data.code = "MEMORY_PROTECTION_FAILED"`，密钥库不会打开。检查进程锁页配额或工作集限制后可重试。此保护不覆盖所有临时副本、系统休眠镜像或特权内存读取。

操作 `vault.initialize` 和 `vault.unlock` 的载荷为 1 至 1024 个 UTF-8 字节的口令字符串，对应未初始化和锁定状态。成功返回 200 和 `data.state = "unlocked"`。实际状态冲突返回 409 和当前状态，不运行密钥派生或记录成功审计。并发初始化仅一方生效。口令错误或密钥库损坏返回 400 并保持锁定。进程内 60 秒窗口失败 5 次后返回 429，不再执行 KDF。成功清零计数。成功记录 `VaultUnlocked`，口令验证失败或节流记录 `VaultUnlockFailed`。操作完成但审计未确认时返回 503，`data` 中包含 `operation_completed: true` 和 `state: "unlocked"`，切勿重复提交。口令不进入配置、数据库、日志、审计或响应。重启后密钥库重新锁定。

旧版 `POST /api/admin/v1/vault/backups` 和 `POST /api/admin/v1/vault/restores` 已移除，调用方须与服务端一起升级。通过已认证的同一安全通道调用 `transfer(op, metadata, bytes, {signal})`。元数据非空，按 UTF-8 字节计，和原始文件合计最多 48 MiB，单个文件最多 32 MiB。服务端同时最多两次传输，上传和返回各限 120 秒。传输开始、上传结束、交付文件时复核授权。

控制请求为 `{id,op:"$transfer",payload:{op,meta,bytes}}`，后两项为元数据和文件字节数。收到 100 才依次发送元数据和文件组成的连续字节流。每块仍带四字节大端帧长，帧体为末块标志（0 或 1）、大端 u64 请求 ID、大端 u32 起始偏移及 1 至 32768 字节数据。偏移从零递增，非末块必须满长，末块必须恰好达到声明长度。服务端可直接返回普通 JSON，或以 206 和 `data={kind,length,status}` 指明分块响应，按相同规则发送原始 bytes 或 UTF-8 json，内层 status 为业务结果。传输期间不能交错其他操作。取消或断线不续传，提交后结果未知时应核对密钥列表和审计。

- `vault.backup.v2` 不上传文件。元数据为 JSON 对象字符串，仅含 `passphrase`（当前解锁口令）和 `backup_passphrase`（新备份口令）。每次都要复核原口令，之后再次确认管理员会话。旧单口令操作已停用，调用方须同步升级，不得向旧服务回退。只有新备份口令用于加密包，按当前 KDF 配置导出整库，不受页面筛选影响。为确保可恢复，加密包与新备份口令的 UTF-8 字节数合计超过 48 MiB 时返回 413，不记录备份成功或交付文件。`VaultBackup` 审计在 500 毫秒内确认后才返回加密包，完整接收后下载 `vault-backup.skvx`。
- `vault.restore` 的元数据仍是原始备份口令，在确认追加后上传完整加密包，按包内 KDF 参数校验。恢复串行执行，跳过公钥相同的已有密钥并保留本地配置，只追加缺失项。`restored` 和 `key_ids` 仅包含新增数量和 ID。全部已存在时成功返回 0 和空数组，不重写密钥库或守卫文件，仍记录恢复审计。ID 或别名与其他密钥冲突、命中吊销记录时整包拒绝并返回 409。错误口令、损坏或明文包返回 400，过大返回 413，未初始化或锁定返回 423，服务异常返回 503。`VaultRestore` 审计在 500 毫秒内未确认时返回 503，`operation_completed=true`、数量及 ID 表示已生效，不要重复提交。

客户端授权管理接口同样要求唯一的管理员 Bearer 访问令牌，响应禁用缓存。参数错误返回 400，未知 `ak_id` 返回 404，状态冲突返回 409，存储不可用或提交结果不确定返回 503。写操作成功后在 500 毫秒内同步写审计；审计失败时返回 503，并以 `operation_completed` 和 `ak_id` 说明持久变更已生效，不重试审计。

- `/api/admin/v1/client-credentials` 的 `GET` 支持 `label` 不区分大小写子串、`ak_id` 精确匹配、`environment`（production、staging、development）、`status`（active、disabled、expired、revoked）和 `source`（规范化 IP 或 CIDR 精确匹配白名单）筛选。`limit` 默认 50、范围 1 至 200，`cursor` 为 `issued_at.ak_id`。返回 `credentials`、`next_cursor`、全量 `summary` 和 `stats_available`。每项含 `ak_id`、`client_id`、`label`、`environment`、生命周期时间、状态、作用域、密钥白名单、来源白名单、`device_id`、`rate_limit`、`notify_on_sign`、`notify_channels`、`last_used_at_ms`、`signatures` 和 `denied`。使用统计按 `client_id` 从诊断日志聚合；日志不可用时统计为 null。
- `/api/admin/v1/client-credentials/{ak_id}` 的 `GET` 返回同一形状的单条，未知 ID 为 404。
- `/api/admin/v1/client-credentials` 的 `POST` 签发时按指定的绝对 Unix 秒保存到期时间。取得写锁时若已到期则返回 400，不签发凭据。请求接受 `label`、`environment`、可选 `expires_at`、`scopes`、`allowed_keys`、`allowed_cidrs`、`device_id`、`rate_limit`、可选 `notify_on_sign`（缺省 false）和 `notify_channels`（缺省空数组；显式 null、非法/未知通道或开启但无通道返回 400）。`expires_at` 缺失表示 90 天，null 表示不过期，数值必须晚于当前时间。`scopes` 缺省为 `sign`，不接受 `admin`；可包含 `sign_unbound`（未绑定签名），且必须同时包含 `sign`，否则返回 400。`allowed_keys` 为显式密钥 ID 列表，缺省或空表示不允许任何密钥，不解释为全部密钥。`client_id` 和 `ak_id` 由服务端生成；成功仅本次返回完整 `token`。
- `/api/admin/v1/client-credentials/{ak_id}` 的 `PATCH` 部分更新未吊销凭据，接受 `label`、`environment`、`expires_at`、`scopes`、`allowed_keys`、`allowed_cidrs`、`device_id`、`rate_limit`、`notify_on_sign`、`notify_channels` 的任意非空子集：未提供字段保持原值，`expires_at`、`device_id`、`rate_limit` 显式 `null` 清除，`allowed_keys`/`allowed_cidrs` 空数组清空白名单，非可空字段显式 `null`、空请求体、未知字段与非法值返回 400；校验同签发（`label` 非空且不超过 200 字节、不含控制字符，`environment` 仅 production/staging/development，`scopes` 不接受 `admin` 且 `sign_unbound` 必须同时包含 `sign`，`allowed_keys` 为 32 位十六进制密钥 ID，`allowed_cidrs` 为合法 IP/CIDR，`rate_limit` 为 1..=4294967295 或 `null`，`expires_at` 为晚于当前时间的 Unix 秒或 `null`，`notify_on_sign` 为布尔、`notify_channels` 为规范化去重且当前存在的通道名称数组，开启时不得为空）。未知 `ak_id` 返回 404，已吊销返回 409；停用与已过期凭据可编辑且启停状态保持不变，启用中已过期凭据以未来 `expires_at` 编辑后恢复可用。成功后 revision 递增，后续 Agent API 请求按新策略判定，编辑前授权缓存与已建立会话绑定失效；凭据 secret/token 不变，响应为详情形状且不含 token，并在 500 毫秒内写入管理员操作、审计动作 `client_policy_changed`、对象 `credential:<ak_id>` 的审计，审计失败返回 503 且带 `operation_completed: true` 与 `ak_id`。旧 `/api/admin/v1/client-credentials/{ak_id}/expiry` 接口已移除，历史 `client_expiry_changed` 审计记录仍可读取。
- `/api/admin/v1/client-credentials/{ak_id}/enable` 与 `disable` 的 `POST` 只改变启停状态。启用要求未过期且当前为停用；已吊销或已过期返回 409。
- `/api/admin/v1/client-credentials/{ak_id}/rotate` 的 `POST` 生成新 secret 并以原 ID、环境、有效期和策略继续使用，成功仅本次返回完整 `token`；已吊销或已过期返回 409。
- `/api/admin/v1/client-credentials/{ak_id}/revoke` 的 `POST` 设置吊销并删除摘要，不可重新启用、轮换或编辑参数，但可继续删除清理；重复吊销返回 409。
- `/api/admin/v1/client-credentials/{ak_id}` 的 `DELETE` 永久删除任意状态的凭据记录并返回 `{"deleted": true, "ak_id": "<ak_id>"}`；成功移除该行后，原 token 认证、授权缓存与已建立会话绑定立即失效，响应不含 token；不删除审计、诊断或告警历史记录。未知或重复删除返回 404；成功后在 500 毫秒内写入管理员操作、审计动作 `credential_deleted`、对象 `credential:<ak_id>` 的审计，审计失败返回 503 且带 `operation_completed: true` 与 `ak_id`。删除与吊销不同：吊销保留记录且不可重新启用，删除移除记录且不可恢复。

告警通道管理接口要求唯一的管理员 Bearer 访问令牌，响应禁用缓存。参数错误或非内置通道类型返回 400，未知通道返回 404，重复通道名称返回 409，alarm 模块未初始化或存储不可用返回 503。创建和实际启停变更成功后在 500 毫秒内同步写 `alarm_channel_changed` 审计，对象为 `alarm_channel:<name>`；审计失败时返回 503，并以 `operation_completed` 和通道名称 `name` 说明持久变更已生效。列表与试发不写审计。响应、错误体、日志和审计不返回配置、Webhook URL、飞书/Lark 签名密钥、SMTP 用户名、密码或令牌内容。

- `/api/admin/v1/alarms/channels` 的 `GET` 支持 `state`（enabled、paused）和 `kind`（wecom、feishu_lark、email）筛选。`limit` 默认 50、范围 1 至 200，`cursor` 为上一页最后一个通道名称。按名称排序，返回 `channels`（name、kind、state，不含 `id`）、`next_cursor`（最后通道名称）和全量 `summary`（total、enabled、paused），不返回配置或凭据内容。
- `/api/admin/v1/alarms/channels` 的 `POST` 创建通道，只接受 `name`、`type` 和 `config`（不再接受 `id` 字段，传入未知字段返回 400）。通道名称去除首尾空白后非空、不超过 128 字节、无控制字符、不含 `/` 或 `\`、不为 `.` 或 `..`，且必须唯一；非法名称返回 400，重名返回 409。`type` 只接受企业微信 `wecom`、飞书/Lark `feishu_lark` 和邮件 `email`。`wecom` 的 `config` 只含 `webhook`，值为完整 HTTPS Webhook URL（不支持 `SKV_ALARM_` 环境变量引用或任意 URL）；`feishu_lark` 的 `config` 含 `webhook` 并可含可选 `secret`（去除首尾空白后非空、不超过 256 字节、无控制字符，非法返回 400；`wecom` 携带 `secret` 按未知字段返回 400）；两者均按对应平台端点规则校验主机、路径、查询、443 端口且不含用户信息或片段。邮件 `config` 直接含 `host`、`port`、`from`、`recipients`、`username` 和 `password`（明文保存，不再接受 `credentials` 引用字段），用户名和密码须非空且有界。无效配置返回 400 且不创建通道或写审计；Syslog 与通用 Webhook 没有内置适配器，直接拒绝。新通道默认启用，成功响应为 `name`、`kind`、`state`，不返回配置或密钥。
- `/api/admin/v1/alarms/channels/{name}` 的 `PATCH` 使用 URL 编码的通道名称定位，只接受布尔 `enabled`，用于启停，不提供配置编辑、重命名或删除。重复设置当前状态返回原状态且不写审计。并发设置同一状态时，每次实际切换只追加一条变更审计。
- `/api/admin/v1/alarms/channels/{name}/test` 的 `POST` 使用 URL 编码的通道名称对单个通道试发。启用通道返回 `name`、`outcome`（sent、skipped_paused、failed），失败附固定 `reason`（invalid_configuration、timeout、rejected、transport、transient）；停用通道返回 skipped_paused 且不外发。
- `/api/admin/v1/alarms/test` 的 `POST` 只对所有已启用通道试发，返回逐通道结果（以 `name` 标识）和 sent、failed、skipped_paused 计数；停用通道不参与发送，单通道失败不影响其他通道。

管理员登录通知设置接口要求唯一的管理员 Bearer 访问令牌，响应禁用缓存，参数错误返回 400，存储不可用返回 503。

- `GET /api/admin/v1/alarms/admin-login-notification` 返回 `notify_on_login` 布尔与 `notify_channels` 通道名称数组；未配置时为 `false`/`[]`。
- `PATCH /api/admin/v1/alarms/admin-login-notification` 接受 `notify_on_login` 与 `notify_channels` 的任意非空子集；显式 null、未知字段、非法/未知通道名、开启时无通道返回 400；开启时需至少选择一个当前存在的通道（可为暂停状态）。实际变化时在 500 毫秒内写 `admin_login_notification_changed` 审计（对象 `management_account`），审计失败返回 503 且 `operation_completed: true`；成功返回更新后的设置。
- 本地管理员登录与 BuckyOS App 登录的成功和失败都会在既有登录审计后异步触发登录通知，不阻塞也不改变登录结果；发送失败或告警存储不可用仅沿用告警失败记录与运行日志。通知内容包含结果、成功主体（失败不提供主体）、来源地址与 UTC 毫秒时间，不含口令、令牌或登录随机数。
- 管理台在“报警端”页面提供管理员登录通知设置区（启用开关、通道多选和保存）。

系统概览接口同样要求唯一的管理员 Bearer 访问令牌，响应禁用缓存，只读聚合现有内存状态与表，不新增持久数据。`GET /api/admin/v1/overview` 返回 `generated_at_ms`、`runtime`、`keys`、`credentials`、`signing`、`alarms` 和 `pending`。今日与昨日按 UTC 自然日划分；24 小时窗口覆盖今日与昨日，近 100 分钟的 20 个完整五分钟桶是 24 小时窗口的子集，各窗口在自身范围内不重复计数、不遗漏边界；P99 按有效耗时升序取第 `ceil(0.99 × n)` 个值，无有效耗时返回 null，昨日成功数为 0 时变化百分比为 null。日志库可读与签名事件采集独立判断。当前管理进程未接入采集，即使日志库已打开，`signing.available` 也为 false，原因是 `signing_events_unavailable`，不生成签名待办。日志库本身未就绪时优先报告 `diagnostic_log_unavailable`。各段独立带 `available` 与 `reason`：诊断日志、密钥库（未解锁或未初始化同样视为不可用）、凭据存储或告警存储缺失时只影响对应段，其他数据继续返回；本地监听为回环 HTTP，外部 TLS 与 Unix socket 恒标不可用，不从端口推断。密钥锁定/卸载、告警规则、下发设置与已知问题没有读取能力，明确标注不可用。待处理事项按固定等级列出非零来源，并用现有列表筛选参数给出跳转提示；除审计计数外的查询或存储失败返回 503，审计计数失败降级为待处理来源不可用。响应不含私钥、凭据、Webhook 地址或签名原文。

### Agent HTTP 接口

`skv-server` 启动时随管理服务默认注册三个 Agent 路由，不需要新增配置段。旧版配置可直接启动；路由可用不代表密钥库已解锁或密钥已授权。三个接口均要求唯一 `Authorization: Bearer <客户端授权 key>` 请求头：方案名大小写不敏感，授权 key 原样区分大小写，缺失、重复、逗号合并、错误方案、裸 key 或重复前缀统一返回 401 `AUTH_FAILED` 和 `WWW-Authenticate: Bearer`。认证逐请求调用客户端凭据模块，来源只取直连对端地址，不信任 `X-Forwarded-For`、设备标识或客户端自报地址。响应均禁用缓存，成功为 `{"result":{...}}`，失败为 `{"error":{"code":"..."}}`，请求与响应体上限各 1 MiB。

- `GET /api/agent/v1/keys`：需要 `list_keys` 与 `sign`。返回当前凭据允许使用且未过期的托管密钥数组 `keys`，每项含 `key_id`（32 位小写十六进制）、`algorithm`、`public_key_blob`（无填充 Base64url）和 `comment`，不返回内部别名。无查询参数和请求体。
- `POST /api/agent/v1/bindings`：需要 `sign`，使用 `application/json`。字段为 `host_key_blob`、`ssh_session_id`、`host_signature`（无填充 Base64url 二进制）和 `is_forwarding`（布尔）。仅支持 Ed25519 与 ECDSA P-256 主机公钥；校验主机对原始 SSH 会话标识的签名并拒绝转发。返回 `binding_id` 与 Unix 秒 `expires_at`，绑定最长 300 秒且不超过凭据有效期，仅驻留服务端内存，重启全部失效。同一凭据版本重复绑定同一会话返回 409。
- `POST /api/agent/v1/sign`：使用 `application/json`。`binding_id` 可选，其余字段为 `public_key_blob`、`data`（原始 SSH 待签登录数据的无填充 Base64url）和 `flags`（Ed25519 和 P-256 为 0，RSA 仅接受 2 或 4）。提供 `binding_id` 时需要 `sign`，绑定须属于当前凭据 ID、客户端与凭据 revision 且未过期；`data` 须为普通 `publickey` 或 `publickey-hostbound-v00@openssh.com` 用户认证请求原文，包含匹配绑定的会话标识 SSH string、消息类型、用户名、`ssh-connection`、签名标志、算法、公钥及 hostbound 内嵌主机公钥，且无尾随数据；按公钥 blob 唯一匹配托管密钥并复核当前授权与有效期；成功返回 `signature_blob`；同一绑定同一数据的并发或重复请求返回 409 `REPLAY`，且签名一旦生成不会自动重签。省略 `binding_id` 时需要 `sign` 且 `sign_unbound`，走未绑定签名路径：不复用绑定与 409 重放检查，无法校验会话绑定与 hostbound 内嵌 host key 属于当前会话，但仍校验 `data` 为结构合法的普通/hostbound 登录认证请求（会话标识非空、消息类型、用户名、`ssh-connection`、签名标志 1、算法/公钥匹配托管密钥、无尾随数据），按托管密钥授权与有效期签名；未绑定模式不提供反中继保证。
- 两种签名模式的签名日志 `signing_mode` 分别为 `bound` 与 `unbound`；密钥库已锁定或未初始化导致 `POST /api/agent/v1/sign` 返回 423 时，签名日志记录 `error` 与 `vault_locked`/`vault_uninitialized`（保留原签名模式），不新增审计记录；`GET /api/agent/v1/keys` 同类失败也写一条 `error`/对应原因码签名日志，`signing_mode` 为空、不区分绑定模式，同样不新增审计记录。其余拒绝或错误沿用现有 `AuthorizationDenied` 与签名日志行为；审计表与动作不变。

- 签名通知：`POST /api/agent/v1/sign` 在凭据认证通过后对成功与失败结果（包括授权拒绝、重放与错误/异常，含未写签名日志的请求错误）评估通知，未通过凭据认证的 401 不触发，`/keys` 与 `/bindings` 不触发。密钥侧 `notify_on_sign` 与客户端凭据侧 `notify_on_sign` 任一开启即命中（OR），两侧所选择的通道取并集去重；仅向其中当前启用的通道各发送一条，暂停或不存在通道跳过，每次事件同一通道最多一条。通知在成功签名日志与审计确认后或失败原路径之后异步发送，不阻塞、不改变签名响应；发送失败或告警/通知存储不可用仅由告警管理器记录失败与日志，不重试签名。通知内容包含结果（`sign_succeeded`/`sign_denied`/`sign_error`）、失败原因码（如有）、`key_id`、密钥注释、客户端 `client_id`、`ak_id`、客户端 label、签名模式、来源地址与 UTC 毫秒时间；不包含私钥、口令、完整 token、签名原文、签名结果或登录请求体。
错误码映射：400 `INVALID_REQUEST`、401 `AUTH_FAILED`、403 `DENIED`、409 `REPLAY`、413 `TOO_LARGE`、415 `UNSUPPORTED_MEDIA_TYPE`、423 `VAULT_LOCKED`、503 `UNAVAILABLE`。JSON 解析拒绝未知字段、重复字段、截断、尾随数据和非规范 Base64url。认证产生既有 `credential_use` 审计，授权拒绝写入既有 `AuthorizationDenied` 审计，签名成功写入既有 `SignSucceeded` 审计，签名日志写入失败时写入既有 `SignFailed` 审计；`/sign` 与 `/keys` 的密钥库未解锁失败只写签名日志、不新增审计记录。成功审计完成前不返回签名，审计或日志写入失败返回 503 且不交付签名，已生成的签名不会重签。

### skv-shim 配置与使用

安装后执行一次连接命令即可配置并启用当前用户的后台 Agent。将示例中的地址和令牌占位符换成服务端签发的值。

```sh
skv-shim connect --server-url https://skv.example.invalid --auth-key "<token>"
```

直接传入的令牌可能出现在命令历史和进程参数中。也可用 `--auth-key-env SKV_AUTH_KEY` 从已设置的环境变量读取，或用 `--auth-key-stdin` 从管道读取。三种方式只能选一种。只需服务地址和原始令牌，其他参数可选，包括 `--socket-path`、`--connect-timeout-ms`（默认 5000）、`--request-timeout-ms`（默认 15000）。详见 `skv-shim connect --help`。

`connect` 先向指定服务器列钥，通过后将连接参数和明文令牌以分行 YAML 原子写入当前用户的私有 `config.yaml`，保留 `pageant.enabled` 开关，不修改 SSH 文件。配置写回时会规范化格式，手写注释可能丢失。配置改变时重启当前用户的无参数实例，未运行则启动。相同配置且服务可用时复用原进程。重启可能中断现有连接。命令通过本地 Agent 确认列钥成功后输出端点并退出，后台服务继续运行。空列表也表示列钥成功，签名仍需 Vault 授权。连接失败时查看命令错误；若激活失败会尝试恢复原配置与服务。

无参数启动立即读取配置，只在缺失、不完整或校验失败时每 2 秒重试一次。读到第一份有效配置就停止轮询，之后手工编辑文件需重启才会生效。运行时断网或认证失败不会触发配置轮询。手工配置建议完整写入后再原子替换。管理命令默认使用同一个文件。显式 `--config` 独立运行，文件错误立即报错，不参加自动重启。

`skv-shim --version` 不读取配置。各平台的默认配置文件只有 `config.yaml`。旧的 `connection.yaml` 和独立的 `pageant.enabled` 标记不再自动读取，也不会迁移或删除。升级前请先停止旧版后台实例。确认 `config.yaml` 中的连接参数正确后即可启动新版。只有旧文件时，请用新版 `connect` 重新配置，按需再次启用 Pageant。旧文件中可能仍有明文令牌，请妥善保管。

- Windows：`%APPDATA%\skv-shim\config.yaml`
- Linux：`$XDG_CONFIG_HOME/skv-shim/config.yaml`（未设置、为空或非绝对路径时回退 `$HOME/.config/skv-shim/config.yaml`）
- macOS：`~/Library/Application Support/skv-shim/config.yaml`

`skv-shim --config <路径>` 只读取指定文件。配置为 YAML 映射，仅接受 `server_url`、`auth_key`、可选 `socket_path`、`connect_timeout_ms`（默认 5000）、`request_timeout_ms`（默认 15000）和 `pageant` 映射（`enabled` 必须是布尔值，缺省为 `false`）。`auth_key` 直接填写管理台签发或轮换返回的完整 `token`（不包含 `Bearer `），格式非法、含空白换行、预加前缀或为空时校验失败；错误只输出字段名、固定原因与配置文件路径，不回显配置内容。`server_url` 必须使用 HTTPS；为便于本机联调仅对 `localhost`、`127.0.0.1`、`::1` 允许 HTTP。Unix 配置文件和目录必须归当前用户所有、权限为 0600 或 0400 且目录不被其他用户写入；Windows 配置文件必须归当前用户所有，所在目录须为真实目录且非符号链接。默认配置仅允许当前用户访问，拒绝硬链接；显式 `--config` 不额外限制 DACL 主体。

启动后 shim 创建仅当前用户可访问的本地端点：Windows 默认 `\\.\pipe\skv-<用户SID>`，使用仅当前用户 ACL、首实例标志并拒绝远程客户端；Linux/macOS 默认位于当前用户 0700 私有运行目录中的 `agent.sock`（`XDG_RUNTIME_DIR/skv-shim/agent.sock` 或临时目录 `skv-shim-<uid>/agent.sock`），并校验目录、socket 权限和连接对端 UID。端点已存在或占用时启动失败，不覆盖其他 Agent 管道或已有 socket；正常退出只清理设备号与 inode 匹配的自有 socket。stderr 会打印实际端点及 `SSH_AUTH_SOCK` 或 `IdentityAgent` 设置提示。Windows 默认管道前缀已由 `skv-agent-` 改为 `skv-`；已有托管 SSH 配置需执行 `skv-shim refresh` 或重新 `skv-shim add <host>` 更新 `IdentityAgent`，显式 `socket_path` 不受影响。

Agent 运行通过 `sfo-log` 将固定 INFO 级别日志写入平台默认配置目录下的 `logs` 子目录（Windows `%APPDATA%\skv-shim\logs`、Linux `$XDG_CONFIG_HOME/skv-shim/logs` 或 `~/.config/skv-shim/logs`、macOS `~/Library/Application Support/skv-shim/logs`），不采用 `RUST_LOG` 覆盖，仅写文件，不改变现有 stdout/stderr 提示，也不新增配置字段。日志目录在 Unix 要求归当前用户所有且权限为 0700，在 Windows 要求归当前用户所有并位于用户配置目录下；当前文件为 `skv-shim_rCURRENT.log`，按 10 MiB 轮转为 `skv-shim_rNNNNN.log`，最多保留 10 个轮转文件。记录启动等待/监听端点、密钥列表、会话绑定以及签名结果：签名日志包含目标公钥的算法、`SHA256:` 指纹、已缓存时的转义截断 `key_id`/`comment`、flags、绑定或未绑定模式和失败原因（非法 flags、无有效绑定、绑定过期、服务端拒绝的 HTTP 状态码与错误码、传输/响应异常、返回签名校验失败等）。日志不记录 `auth_key`、被签名数据、签名结果、host key、会话 ID 或完整配置；日志目录不可用或初始化失败时仅禁用日志，运行中写入失败也不会阻止 Agent 监听和签名。

本地协议支持 `REQUEST_IDENTITIES`、`SIGN_REQUEST` 和 `EXTENSION session-bind@openssh.com`，按连接隔离绑定；未知、转发、增删密钥和锁定/解锁请求返回 `SSH_AGENT_FAILURE` 且无副作用。帧长度为 1..=262144 字节，越界或截断断开该连接。`SIGN_REQUEST` 要求 Ed25519 和 P-256 的标志为 0，`ssh-rsa` 用户公钥的标志 2 和 4 分别对应 `rsa-sha2-256` 和 `rsa-sha2-512`，须与登录原文和返回签名一致，禁止 SHA-1：本连接已有未过期绑定时向服务端提交带 `binding_id` 的请求；从未尝试 `session-bind` 的连接改为提交不带 `binding_id` 的未绑定签名请求（是否允许完全由服务端凭据 `sign_unbound` 作用域决定）；一旦尝试过 `session-bind`（无论成功或失败）或绑定过期，本连接不再走未绑定签名，后续成功重新绑定后恢复绑定路径。两种模式都在交付前按请求公钥验证返回的 SSH 签名。HTTP 客户端禁用代理和重定向、不自动重试、限制响应体 1 MiB；响应丢失或无法验证时向 ssh 返回失败。shim 运行时不缓存密钥或凭据，不修改配置文件，不调用管理员接口降级。

#### Windows Pageant 兼容模式

Windows 默认后台实例可以同时为 OpenSSH 和 Pageant 客户端提供远程签名。Pageant 初始关闭，使用 `skv-shim pageant enable` 开启，`skv-shim pageant disable` 关闭，`skv-shim pageant status` 查看已保存的偏好与当前实例的实际监听状态。Linux 和 macOS 不提供这组命令。

开关只适用于当前用户的默认实例。开启或关闭会把 `config.yaml` 中 `pageant` 下的 `enabled` 设为 `true` 或 `false`，保留连接设置。`status` 不改写配置。命令无需再次提供令牌或访问远端。可以先启用 Pageant，此时文件中可以只有开关，后台会等到 `connect` 补齐连接设置后再开始监听。重启和重新执行 `connect` 保留开关，两个入口都使用当前连接的凭据。显式 `--config` 实例不参与。

变更开关时，命令使用与 `connect` 共用的流程停止已就绪的后台实例，保存偏好并等待新实例就绪。重启会断开本地 Agent 连接并清除相应的会话绑定。正在进行的登录可能需要重试，已经提交的远程签名仍可能完成。查询状态或重复设置已经生效的值不会重启。后台实例在现有的 `instance.state` 中记录两个入口的状态。

即使磁盘配置与运行中的 Agent 不一致，也可直接执行命令。`connect` 使用命令指定的连接，Pageant 开关需要重启时使用磁盘上的连接。若已删除连接配置，开关偏好仍会保存，Agent 等待重新配置。`connect` 或 `pageant enable` 激活失败时，命令会尝试按操作前的磁盘配置恢复，使用的服务器或凭据可能与旧进程不同。`pageant disable` 停止旧进程后若保存或启动失败，为避免重新开启 Pageant，命令不会自动重启旧配置。执行期间若配置或实例被其他操作替换，命令仍可能要求重试。

启用后可在 PuTTY、Plink 等客户端选择 Pageant 认证。shim 同时监听 PuTTY 约定的当前用户命名管道和传统 `WM_COPYDATA` 隐藏窗口。任一入口被占用时，本实例放弃两个入口，OpenSSH 继续工作。此时偏好仍为开启，命令以非零状态报告未生效。退出冲突的代理后再次执行 `skv-shim pageant enable` 即可重试。

列举密钥需 `list_keys` 和 `sign`，且凭据须获准使用目标密钥。PuTTY 等未发送会话绑定的客户端还需显式授予 `sign_unbound` 才能登录，开关不会修改权限。未绑定签名缺少基于会话绑定的反中继和重放保护。传统窗口每次仅处理一条 SSH2 密钥列表或签名请求，不接受会话绑定或密钥管理操作。

#### SSH 配置管理命令

`skv-shim` 提供本地 SSH 配置管理子命令；它们只读写配置与托管片段，不连接服务端、不绑定或创建 Agent 端点、不输出 `auth_key`，也不修改 shim 的 `config.yaml`；主 `ssh_config` 仅由 `add` 自动在首行写入专门 Include、`remove` 删除最后一个托管块时清理该专门行，不改写其他配置：

- `skv-shim add <host> [--config <path>]`：解析与运行时一致的端点（显式 `socket_path` 或平台默认端点；Windows 命名管道按 `ssh_config` 规则将反斜杠写成 `\\`），在 `~/.ssh/config.d/skv-shim.conf`（Windows 为 `%USERPROFILE%\.ssh\config.d\skv-shim.conf`）中写入或更新该主机的托管块，包含 `Host <host>`、`IdentityAgent <端点>` 与 `IdentityFile none`。重复添加同一主机不产生重复块并更新端点；多个主机块按添加顺序保存。`<host>` 为单个 `Host` 模式（主机名、IP 或 `*`/`?` 通配），拒绝空串、空白、换行/控制字符、`#`、`user@host` 与多余参数。写入托管块后检查主配置 `~/.ssh/config`（Windows 为 `%USERPROFILE%\.ssh\config`）：已有等效顶层 Include（精确路径、`~`、相对 `~/.ssh` 或简单通配）时主配置逐字节不变并输出 `already includes`；缺少等效顶层 Include 时在首行插入 `Include ~/.ssh/config.d/skv-shim.conf`（主配置不存在时创建），原内容、换行与 Unix 权限保持不变，位于 `Host`/`Match` 块内的条件 Include 不视为满足并保留原行。主配置为符号链接、非普通文件、非当前用户所有、Unix 组/其他可写、超限、非法 UTF-8 或写入失败时 `add` 返回非零，托管文件与主配置均保持调用前内容。
- `skv-shim remove <host> [--config <path>]`：只删除目标主机的托管块，其他块保留；移除最后一个托管块后删除托管文件，并仅移除主配置中顶层专门 `Include ~/.ssh/config.d/skv-shim.conf` 行（允许首尾空白与 `Include` 大小写差异），其他内容、顺序与用户自定义/通配/相对 Include 保留；清理后主配置为空时保留空文件不删除。删除非最后主机、主配置不存在或无专门行时不修改主配置（其他等效 Include 不删除）；主机不存在、目标文件非托管或主配置符号链接/不安全/写入失败时失败且保持主配置与托管文件不变（不删除托管文件）。
- `skv-shim refresh [--config <path>]`：按当前配置与环境重新解析端点，仅刷新托管文件中所有块的 `IdentityAgent` 值，保留 `Host` 行、`IdentityFile none`、块顺序与其他内容；所有块已是当前端点时幂等成功且不改写文件。端点路径随 `XDG_RUNTIME_DIR`/临时目录等变化后用它同步片段；命令不会写回 `config.yaml`，跨会话需要固定端点时请在该配置中显式设置 `socket_path`；`refresh` 只读检测主配置并打印 `already includes` 或提示，不修改主配置。
- `skv-shim --help`：输出 clap 生成的根帮助，列出默认启动、`--config <path>`/`--version` 用法及带描述的 `connect`、`add`、`remove`、`refresh` 子命令；`skv-shim add --help`、`remove --help`、`refresh --help` 分别显示对应子命令描述与 `--config <path>` 参数说明，`add`/`remove` 另含 `host` 参数说明。未知命令、选项或缺少参数时以非零状态失败并在 stderr 给出 clap 错误与用法。

托管文件带 `# managed by skv-shim - do not edit` 标记与每主机块的起止标记，仅由 `skv-shim` 读写；写入采用原子替换，Unix 新建目录权限 0700、文件权限 0600，Windows 拒绝符号链接与非常规文件。目标已存在但不含合法托管标记、标记或内容被改动、或目标为符号链接/目录时，`add`/`remove`/`refresh` 返回失败且保持原内容不变；托管文件不存在时 `remove`/`refresh` 失败且不创建。主配置同样原子替换：已有文件保留原 Unix 权限位，新建主配置文件为 0600（新建 `.ssh` 目录 0700）；主配置安全校验拒绝符号链接（包括 dotfiles 链接）、非普通文件、非当前用户所有、Unix 组/其他可写、超限与非法 UTF-8，失败时两个文件均保持调用前内容且不留下临时文件。OpenSSH 对每个参数取最先出现的值，因此专门 Include 写在主配置首行，放在其后的配置不会覆盖片段，需要按主机例外时应写在 `Include` 之前；`add` 已自动维护该行，`remove` 删除最后一个块时按上述规则清理，不需要额外迁移步骤。

示例（域名和授权 key 均为占位符）见 [config.example.yaml](../../src/skv-shim/config.example.yaml)。复制后需替换占位符并设置为仅当前用户可读写的权限。

### 标签构建和下载

推送 Git 标签（包括含 `/` 的名称）会触发 [Build tag artifacts](../../.github/workflows/build.yml)。工作流检出事件提交，先由 `validate` 任务校验标签严格等于 `v` 加 `src/Cargo.toml` 的 `[workspace.package]` 版本（例如 workspace 版本为 `0.1.0` 时只接受 `v0.1.0`）；不一致、缺少 `v` 前缀、含前导零或后缀，以及非版本标签（如 `daily`、`releases/v1.0.0`）都会使校验失败并输出实际 tag 与期望版本，后续 `server`、`shim`、`publish`、`release` 任务不运行。分支推送、PR 和删除标签不构建。[GitHub 对 push 事件的限制](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#push)包括一次推送超过三个标签时不生成标签事件。建议一次推送一个标签。

在 `wugren/skv` 推送与 workspace 版本一致的 `v主.次.补丁` 格式的正式版本标签（各段为无多余前导零的十进制数）时，校验通过后，服务端校验和归档成功，独立的 `publish` 任务下载同一次构建的归档。只有该任务获得 `packages: write`，使用 `GITHUB_TOKEN` 登录 GHCR 并发布去掉 `v` 的版本标签，例如 `v0.1.0` 发布为 `ghcr.io/wugren/skv-server:0.1.0`，同时推送 `ghcr.io/wugren/skv-server:latest` 指向最近一次成功推送的正式版本镜像。三平台客户端安装包构建完成后，`release` 任务下载同一次运行的三个 `skv-shim-*` Artifacts，为该标签创建 GitHub Release 并上传 Windows、macOS、Ubuntu 三个安装包附件；只有该任务获得 `contents: write`，服务端发布或任一平台构建失败时不创建 Release。`latest` 为可变标签，重跑或补发旧版本标签会覆盖它，生产部署建议固定 `<version>` 或 digest。

发版前同步更新 `src/Cargo.toml` 的 workspace 版本、`dapp_meta/app.json` 的版本和 `dapp_meta/pikg.json` 的镜像标签、包文件名，并用与 workspace 版本一致的 `v主.次.补丁` 标签触发构建。重跑同一版本可能覆盖镜像标签和 Release 附件，请为新版本使用新标签。需要回退时使用保留的旧版本镜像或 SHA 归档和匹配的配置及数据备份。

正式版本标签的客户端安装包可从对应 GitHub Release 下载；也可以在同一次 GitHub Actions 运行的 Artifacts 中分别下载并解压。Artifacts 保留期按仓库设置。安装包的 `VERSION` 取自 `skv-shim` 的 Cargo 版本（继承 workspace 版本），并与触发构建的标签版本一致（`validate` 已校验），因此安装脚本按标签解析的资产名与安装包一致。安装包未做证书签名或 Apple 公证，系统可能提示或限制安装。

| Artifact | 解压后文件 | 目标 |
|---|---|---|
| `skv-server-linux-amd64` | `skv-server-linux-amd64.tar.gz` | 内嵌管理台、WASM 和 BuckyOS 浏览器 SDK 的 Docker 镜像 |
| `skv-shim-windows-amd64` | `skv-shim_VERSION_amd64_Setup.exe` | Windows x64 |
| `skv-shim-macos-universal` | `skv-shim-VERSION.pkg` | macOS Intel 和 Apple Silicon |
| `skv-shim-ubuntu-amd64` | `skv-shim_VERSION_amd64.deb` | Ubuntu amd64，使用 musl |

#### 命令行安装

`install.sh`（macOS 与 Ubuntu 共用）与 `install.ps1`（Windows）保存在仓库源码路径，直接从源码路径获取并执行。用最新正式版本的一行命令安装对应平台的 `skv-shim`：

```sh
curl -fsSL https://raw.githubusercontent.com/wugren/skv/main/packaging/install.sh | sh
```

```powershell
irm https://raw.githubusercontent.com/wugren/skv/main/packaging/windows/install.ps1 | iex
```

默认解析 GitHub 最新正式 Release 版本。需要安装指定版本时使用命令行参数，不读取环境变量：

```sh
curl -fsSL https://raw.githubusercontent.com/wugren/skv/main/packaging/install.sh | sh -s -- --version 0.1.0
```

```powershell
iex "& { $(irm https://raw.githubusercontent.com/wugren/skv/main/packaging/windows/install.ps1) } -Version 0.1.0"
```

`install.sh` 按 `uname` 选择安装方式：macOS（arm64/x86_64）下载 `skv-shim-VERSION.pkg` 并以 `sudo installer -pkg <file> -target /` 安装；Linux（x86_64，带 `apt-get`）下载 `skv-shim_VERSION_amd64.deb` 并以 `sudo apt-get install -y <file>` 安装。`install.ps1` 要求 Windows x64，下载 `skv-shim_VERSION_amd64_Setup.exe` 后以管理员权限静默安装。版本参数必须符合 `主.次.补丁`（各段无多余前导零）；非法参数、平台或架构不支持、缺少必要系统工具、下载失败或安装失败时脚本以非零状态结束并清理临时文件。`install.ps1` 不调用 `exit`：出错时以终止错误输出带 `skv-shim install:` 前缀的原因并清理临时文件，在 `irm https://raw.githubusercontent.com/wugren/skv/main/packaging/windows/install.ps1 | iex` 中不会关闭当前 PowerShell 窗口或会话；以独立脚本或 `powershell -File` 运行时返回非零退出码。

安装脚本只负责安装和尝试启动服务，不配置服务器地址或授权 key，不写用户配置、SSH 文件或 `SSH_AUTH_SOCK`。安装时需要输入管理员授权；安装包未签名，系统可能提示或限制安装。安装后重新登录，在新终端执行 `skv-shim --version` 检查命令是否可用，再执行 `skv-shim connect --server-url https://skv.example.invalid --auth-key-stdin` 完成配置并启动。

#### 在 Linux 上运行镜像

见[同一个镜像的两种部署方式](#同一个镜像的两种部署方式)。升级独立实例时请同步修改端口映射和配置参数。BuckyOS 使用同一份镜像封装 PIKG。

#### 安装与登录自启

用管理员权限运行安装包。安装完成时尝试以当前交互用户身份启动无参数的 `skv-shim`。没有合适会话时延至下次登录或用户管理器启动，已禁用的启动项不主动启用。启动后读取[各平台的默认配置](#skv-shim-配置与使用)。安装包不含凭据，不写用户配置、SSH 文件或 `SSH_AUTH_SOCK`。缺少有效配置时等待，可运行 `skv-shim connect` 完成配置并启动。已有端点不会被抢占，Unix 在正常收到 SIGTERM 或 Ctrl+C 后清理自有 socket，强杀或断电留下的端点需先确认已无进程使用再手动处理。

安装后重新登录，在新终端执行 `skv-shim --version` 检查命令是否可用。已经打开的终端可能仍使用原来的 PATH。安装包不修改个人 shell 配置，若个人启动脚本自行覆盖 PATH，请保留以下目录。

- Windows 在系统 PATH 缺少 `%ProgramFiles%\skv-shim` 时追加安装目录。升级不重复追加，卸载只撤销安装包添加的项。
- macOS 在 `/etc/paths.d/skv-shim` 登记 `/Library/Application Support/com.buckyos.skv-shim`，由登录 shell 的 `path_helper` 加载。
- Ubuntu 在 `/etc/profile.d/skv-shim.sh` 中检查 PATH。读取 `/etc/profile` 的登录 shell 仅在缺少 `/usr/bin` 时追加该目录。卸载会移除该脚本，系统原有的 `/usr/bin` 保持不变。

- **Windows** 运行 `Setup.exe`，默认目录为 `%ProgramFiles%\skv-shim`。机器级 `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` 的 `skv-shim` 项在交互登录时调用无窗口启动器。可在任务管理器的“启动应用”中禁用或启用该启动器。手动运行目录中的 `skv-shim.exe`。在“已安装的应用”中卸载，文件占用时升级或卸载可能需要重启。
- **macOS** 运行 PKG，`/Library/LaunchAgents/com.buckyos.skv-shim.plist` 直接启动受管理员权限保护的 `/Library/Application Support/com.buckyos.skv-shim/skv-shim`。命令行入口 `/usr/local/bin/skv-shim` 是指向该程序的符号链接。在当前图形会话运行 `launchctl disable "gui/$(id -u)/com.buckyos.skv-shim"` 禁用，改用 `launchctl enable` 加同一参数恢复，下次登录生效。卸载时若当前用户已加载代理，先执行 `launchctl bootout "gui/$(id -u)/com.buckyos.skv-shim"`，再移除下列文件及安装收据。
- **Ubuntu** 执行 `sudo apt install ./skv-shim_VERSION_amd64.deb`，安装 `/usr/bin/skv-shim`。包内的 `default.target.wants` 链接使 `skv-shim.service` 随 systemd 用户管理器启动，适用于启动用户管理器的桌面和 SSH 会话。一键脚本在 /tmp 下下载公开安装包，下载完成后允许 _apt 读取，退出时清理临时目录。安装成功后脚本会以调用它的普通用户身份检查并尝试启动已启用的服务，不会解除屏蔽。可在该用户的终端用 `systemctl --user status skv-shim.service` 查看状态。安装不会启用 linger，重启后通常在首次登录时自启，已有 linger 或并行会话可能使管理器跨登录持续运行。安装或修改配置后可用 `systemctl --user daemon-reload` 和 `systemctl --user start skv-shim.service` 启动。执行 `systemctl --user mask --now skv-shim.service` 停用，执行 `systemctl --user unmask skv-shim.service` 恢复，卸载用 `sudo apt remove skv-shim`。

macOS 卸载时先检查命令行链接是否仍指向本包。

```sh
app="/Library/Application Support/com.buckyos.skv-shim"
if [ "$(readlink /usr/local/bin/skv-shim)" = "$app/skv-shim" ]; then
  sudo rm /usr/local/bin/skv-shim
fi
sudo rm /Library/LaunchAgents/com.buckyos.skv-shim.plist "$app/skv-shim"
sudo rmdir "$app"
sudo rm /etc/paths.d/skv-shim
sudo pkgutil --forget com.buckyos.skv-shim
```

升级时使用同平台的新包，复用同一启动项。卸载保留用户配置并移除系统启动项，不强制结束其他会话的进程。已有实例可由各用户自行退出或重启。重新安装后，先前设置的用户级禁用状态可能仍生效。

工作流在 Windows 使用 MSVC 和 Inno Setup 6，macOS 使用 Xcode 命令行工具和两个 Rust 目标，Ubuntu 使用 musl-tools、dpkg-deb 和 musl 目标。各平台的 Rust 目标见工作流。

### 发布说明：已验证的原生 OpenSSH 版本与配置

- Windows：已在 Windows x64 使用 `OpenSSH_for_Windows_9.5p2`（`C:\Windows\System32\OpenSSH\ssh.exe`、`ssh-add.exe`、`sshd.exe`）验证。`ssh-add -L` 通过 `SSH_AUTH_SOCK` 连接 `skv-shim` 命名管道；`ssh.exe` 在 `ssh_config` 中用 `IdentityAgent` 指向显式命名管道（验证时使用 `\\.\pipe\skv-agent-...`，当前默认前缀为 `\\.\pipe\skv-...`，配置文件中的反斜杠需写成 `\\`），并用 `IdentityFile none` 禁止本地私钥、`PubkeyAcceptedAlgorithms` 分别限定为 `ssh-ed25519` 或 `ecdsa-sha2-nistp256`、`BatchMode yes` 关闭其他认证回退；本地 `sshd.exe` 仅监听回环地址并使用 Ed25519 主机密钥。两种用户密钥的直连会话绑定与登录命令均通过。
- Linux 与 macOS：原生 `ssh`、`ssh-add` 和 `sshd` 版本及验证配置需在对应平台验证后补充；在补足真实平台结果前不声称三平台原生验收完成。
