# SKV

SSH Key Vault：远程签名 SSH Agent。`skv-server` 是服务端，提供管理台、密钥库与远程签名接口；`skv-shim` 是本地 OpenSSH Agent 客户端，把 SSH 登录签名请求转发到 `skv-server`。

完整配置、安全边界、卸载与故障说明见 [模块文档](docs/modules/ssh-agent.md)。

## 服务端安装

服务端以 Docker 镜像发布，正式版本从 GHCR 拉取 `ghcr.io/wugren/skv-server:<version>`（以下以 `0.1.0` 为例）；正式发布同时更新 `ghcr.io/wugren/skv-server:latest` 指向最近一次成功推送的正式版本镜像，生产部署建议固定 `<version>` 或 digest。私有包需先使用有读取权限的账号登录 `ghcr.io`。

```sh
image=ghcr.io/wugren/skv-server:0.1.0
docker pull "$image"
docker run --rm "$image" --version
```

独立部署时，将 `SKV_DATA` 设为宿主机上的私有目录绝对路径，并准备配置文件：

```sh
export SKV_DATA="$HOME/skv-server"
mkdir -p "$SKV_DATA"
cp src/skv-server/config.example.yaml "$SKV_DATA/config.yaml"
```

按 [配置示例](src/skv-server/config.example.yaml) 修改 `$SKV_DATA/config.yaml` 中的管理员账号和密码。镜像以非 root 用户 `10001:10001` 运行，需确保该用户可读写 `SKV_DATA` 目录。只向宿主机回环地址发布端口，跨机访问请在前面部署 HTTPS 网关；禁止使用主机网络。

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  --mount "type=bind,src=$SKV_DATA,dst=/var/lib/skv-server" \
  "ghcr.io/wugren/skv-server:0.1.0" --config /var/lib/skv-server/config.yaml
```

启动后访问 `http://127.0.0.1:8080/` 登录管理台，签发客户端凭据并解锁密钥库。

BuckyOS 部署使用同一镜像封装 PIKG，在仓库根目录执行（需 Python 3、Node.js 24 和 npm）。每次打包前总是拉取并核对 [PIKG 配置](dapp_meta/pikg.json) 指定的远端 tag 镜像（linux/amd64），不复用本地已有 tag；私有镜像需先执行 `docker login ghcr.io`；拉取或核对失败时停止打包并保留已有离线包：

```sh
python scripts/package.py --pikg --output skv-0.1.0.pikg
```

也可以使用专用脚本（读取同一套 `dapp_meta` 配置，不区分开发或正式渠道）。打包会生成 `dist/skv-0.1.0.pikg`；AppDoc 通过 `presentation` 提供 BuckyOS 10 种语言的显示名与描述“一个支持远程签名的SSH密钥库”，并通过 `presentation.links.app_icon_url` 指向服务端内嵌的 `icon.svg`（相对应用 web host，解析为 `/icon.svg`，蓝底白色钥匙应用图标）：

```sh
python scripts/pack_app.py
```

发布需要本机已安装支持 `app publish <pikg>` 的 BuckyOS CLI，默认使用 CLI 当前生效配置中的 HTTPS Zone，也可显式指定域名。脚本在隔离临时目录重新打包，不改动 `dist/` 已有离线包，并在提交前核对包、公开 Zone DID 与已登录用户：

```sh
python scripts/publish_app.py
python scripts/publish_app.py --zone zone.example.com
```

发布成功会输出版本、摘要和应用 DID；`app publish` 会独立登录，提交前会提示再次输入用户名和密码。失败时只输出固定错误码和安全提示，不自动重试、升版或签名：登录失败、上传前失败或同版本内容冲突说明未发布或未变更；已上架但 App DID 发布失败或结果未确认时，请先核对目标 Zone 货架与应用服务再决定是否重试。完整前提、边界和手动导入方式见[模块文档](docs/modules/ssh-agent.md)。

部署步骤、App 权限、网关与持久目录要求见[同一个镜像的两种部署方式](docs/modules/ssh-agent.md#同一个镜像的两种部署方式)。

## 客户端安装

`skv-shim` 安装包发布在 [GitHub Releases](https://github.com/wugren/skv/releases)，安装脚本位于仓库 `packaging/` 源码路径。正式版本提供 Windows x64、macOS（Intel/Apple Silicon）与 Ubuntu amd64 安装包。

安装脚本默认安装 GitHub 最新正式 Release 版本，也可用命令行参数指定版本（不读取环境变量）。脚本只负责安装和尝试启动服务，不配置服务器地址或授权 key；安装时需要管理员授权，安装包未做证书签名或 Apple 公证，系统可能提示或限制安装。

### macOS 与 Ubuntu

macOS 与 Ubuntu 共用 `install.sh`：

```sh
curl -fsSL https://raw.githubusercontent.com/wugren/skv/main/packaging/install.sh | sh
```

安装指定版本：

```sh
curl -fsSL https://raw.githubusercontent.com/wugren/skv/main/packaging/install.sh | sh -s -- --version 0.1.0
```

`install.sh` 在 macOS（arm64/x86_64）下载 `skv-shim-VERSION.pkg` 并用 `sudo installer` 安装；在 Ubuntu/Linux（x86_64）下载 `skv-shim_VERSION_amd64.deb` 并用 `sudo apt-get install` 安装。

Ubuntu 安装包已注册 systemd 用户服务。一键安装后会尝试以当前普通用户身份启动，可用 `systemctl --user status skv-shim.service` 查看。重启后服务随用户管理器启动，通常在首次登录时启动。安装脚本不启用 linger，也不会解除服务屏蔽。

### Windows

在 PowerShell 中执行：

```powershell
irm https://raw.githubusercontent.com/wugren/skv/main/packaging/windows/install.ps1 | iex
```

安装指定版本：

```powershell
iex "& { $(irm https://raw.githubusercontent.com/wugren/skv/main/packaging/windows/install.ps1) } -Version 0.1.0"
```

`install.ps1` 要求 Windows x64，下载 `skv-shim_VERSION_amd64_Setup.exe` 后请求管理员权限静默安装。

### 安装后接入

重新登录并打开新终端，确认 `skv-shim` 命令可用：

```sh
skv-shim --version
```

使用管理台签发的客户端授权 key 连接服务器并启动后台 Agent：

```sh
skv-shim connect --server-url https://skv.example.invalid --auth-key-stdin
```

为需要远程签名的 SSH 主机写入托管配置：

```sh
skv-shim add <host>
```

也可以直接从 GitHub Release 手工下载对应平台安装包，按 [安装与登录自启](docs/modules/ssh-agent.md#安装与登录自启) 手动安装。`skv-shim` 的配置示例见 [config.example.yaml](src/skv-shim/config.example.yaml)。

### Windows Pageant 兼容模式

使用 PuTTY、Plink 等客户端时，可在 PowerShell 中启用 Pageant 兼容模式，与 OpenSSH 共用远程签名服务。该模式默认关闭，仅适用于当前用户的默认后台 Agent。

| 命令 | 作用 |
| --- | --- |
| `skv-shim pageant enable` | 启用 Pageant。若尚未配置连接，先保存设置，待 `skv-shim connect` 成功后开始监听。 |
| `skv-shim pageant status` | 查看已保存的开关和实际监听状态。命名管道（`Named pipe`）和窗口（`Window IPC`）均显示 `listening` 表示已开始监听。 |
| `skv-shim pageant disable` | 关闭 Pageant，保留 OpenSSH 支持和服务器连接配置。 |

切换开关可能会重启后台 Agent，正在进行的登录可能需要重试。若 `status` 显示 `Pageant: enabled` 但两个入口均为 `stopped`，请检查是否有其他代理占用 Pageant。退出冲突的代理后，再次执行 `skv-shim pageant enable`。

启用 Pageant 不会更改密钥权限。客户端凭据需具备 `list_keys`、`sign` 和目标密钥的使用权限。对于未发送会话绑定的客户端，还需显式授予 `sign_unbound`。授权前请阅读 [Windows Pageant 兼容模式](docs/modules/ssh-agent.md#windows-pageant-兼容模式) 中的安全说明。
