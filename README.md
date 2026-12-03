# Mac 应用密码盘点

在自己的 Mac 上设定观察时长，生成《应用密码使用统计》Excel 工作簿。报告按应用和密码用途列出实际观测到的 RSA、椭圆曲线、后量子及混合算法，并标明每条记录来自握手、软件签名、配置、依赖清单还是应用调用事件。

## 下载与运行

1. 在 [GitHub Releases](https://github.com/raoliaoyuan/mac-crypto-inventory/releases/latest) 下载以 `.zip` 结尾的 macOS 分发包。v1.1.0 集成包包含 Wireshark 5.0.0 的 TShark，支持 macOS 14.4 及以上的 Apple 芯片和 Intel Mac，使用本机的 Python 3.11 或以上版本。若尚未安装，请使用 [Python 官方 macOS 安装包](https://www.python.org/downloads/macos/)。
2. 解压整个文件夹，双击 `启动应用密码盘点.command`，输入观察时长，例如 `30m` 或 `2h`。
3. 在观察窗口内使用要盘点的应用。完成后，在个人主目录的「应用密码使用统计」文件夹中查看工作簿。

盘点启动器尚未签名公证。随附的 Wireshark.app 保留上游 Developer ID 签名。如果旧版显示“未打开 Python3.12”，请将新版解压到新的文件夹，再双击新版启动器。使用完整 ZIP 时，启动器自动调用包内的 TShark。需要实时握手时，若启动器询问权限，输入 y，再按系统提示输入本机管理员密码；已有 BPF 权限时可直接采集。直接回车跳过授权时，其余盘点照常进行。各模块的可用性会记录在工作簿的「范围与缺口」中。

## 按业务采集

```sh
./启动应用密码盘点.command --duration 30m --interval 10s --open
./启动应用密码盘点.command --duration 2h --project "$HOME/Work/MyApp" --observe-app OneDrive
```

要区分网页或 API 的密钥建立与服务器签名，可用 `--url` 对选定的匿名 HTTPS 入口单独测量。自有应用可用 `--event-log` 接入脱敏后的签名、加解密与密钥包装事件。长连接、静态链接 SDK 和云端密钥操作可能需要应用或服务端提供证据。采集范围、权限、事件格式和更多示例见[中文使用说明](./应用密码盘点说明.md)。

扫描结果保存在运行者本机，可能含应用路径、域名和套接字。项目没有集中上传端点。
