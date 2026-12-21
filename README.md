# WinPrism

> **看清谁动了你的电脑。** 开源、免安装的 Windows 系统透明体检工具，专治流氓软件、全家桶和各种赖着不走的后台：把开机自启、后台服务、计划任务、Ring 0 内核驱动一项项揪出来，告诉你是哪个软件干的。想关就关，改之前自动备份，随时回滚。
>
> **See what changed your Windows.** An open-source, portable Windows auditor built to fight bloatware and background junk that will not leave. It digs out startup entries, services, scheduled tasks and Ring 0 kernel drivers, and tells you which software put them there. Read-only by default; every change is backed up first and can be rolled back.

**[⬇ 下载 / Download](https://github.com/Chim1394/WinPrism/releases/latest)** · [国内镜像下载页](https://ashhub.cn/winprism/) · [English](#english) · [中文说明](#中文说明) · [开发规范](docs/DEVELOPMENT.md)

| 欢迎页 | 体检结果（浅色） | 体检结果（深色） |
|---|---|---|
| ![Welcome](docs/screenshots/01_welcome_light.png) | ![Results Light](docs/screenshots/02_results_light.png) | ![Results Dark](docs/screenshots/03_results_dark.png) |

<sub>截图为 v0.1.2 正式发行包在测试虚拟机（Windows 11）中的实际运行画面，列表内容是该测试机上安装的软件。</sub>

---

## 中文说明

### 下载与校验

1. 到 [GitHub Releases](https://github.com/Chim1394/WinPrism/releases/latest) 下载 `WinPrism-vX.Y.Z-portable.zip`（国内访问慢可用[镜像下载页](https://ashhub.cn/winprism/)，两边是同一个文件）。
2. 校验文件没被改过。在下载目录打开 PowerShell：
   ```powershell
   Get-FileHash .\WinPrism-vX.Y.Z-portable.zip -Algorithm SHA256
   ```
   结果应与 Release 页 `SHA256SUMS.txt` 里的值完全一致。
3. 解压到任意文件夹，双击 `winprism-gui.exe`。无需安装；需要 Windows 10/11 自带的 WebView2（Win11 已内置）。

> 发行包目前**没有代码签名**，首次运行时 Windows SmartScreen 可能提示“未知发布者”。这是事实，请以上面的 SHA-256 校验为准；不放心可以自己[从源码构建](#从源码构建--build-from-source)。

### 它能做什么

- **按来源归类**：自启、服务、计划任务、右键菜单、第三方内核驱动（`.sys`）归到对应软件名下，并显示版本号与签名者。签名由 Windows 本机接口验证（不联网、不查吊销）。
- **大白话说明**：每一组配一两句话，说清“这是什么、关掉会怎样”，是否保留由你决定。说明来自可审阅的纯文本规则库 [`rules/knowledge.tsv`](rules/knowledge.tsv)。
- **区分真实状态**：运行中 / 已启用 / 已禁用 / 目标文件已不存在的残留项。
- **10 项系统核心检查**：音频与媒体控制服务、Windows 更新、Defender 策略、桌面登录入口、IFEO、浏览器管理策略、屏保与全局代理等是否处于系统默认状态。
- **默认保护**：声卡显卡等硬件驱动、网银控件、你自己写的 hosts 与防火墙规则默认折叠且不提供停用。
- **改之前先备份**：停用服务、自启、计划任务前自动导出备份到 `%LOCALAPPDATA%\WinPrism\backups`，可在“备份回滚”里恢复。关键系统服务与内核驱动不允许停用。
- **摄像头 / 麦克风使用记录**：读取 Windows 自己的授权与使用记录，可导出带哈希与时间戳的 JSON。
- **单文件静态透视**：对 `.exe / .dll / .msi` 计算 SHA-256、验证签名、列出导入的 API 名称线索。不运行该文件；结果是静态参考，不是杀毒结论。
- **安装提醒守卫（默认关闭）**：开启后，下载目录或桌面出现“下载器式”安装程序，或文件名命中你自己在 `rules\guard.tsv` 里写的关键词时弹出提醒。只提醒，不拦截、不删除。

### 它不做什么（请如实了解）

| 事项 | 实际情况 |
| :--- | :--- |
| 联网 | 体检全程不联网、无遥测。**唯一**的联网动作是“关于 → 检查更新”，你点了才会请求一次版本号。命令行 `repair-os` 调用微软 DISM，DISM 自身可能访问 Windows Update。 |
| 后台驻留 | 不注册自启、不装服务、不装驱动。未开守卫时关窗即退出；**开启守卫后**关窗会缩到托盘继续运行，关掉守卫即恢复。 |
| 打分与“一键优化” | 没有。所有修改都需要你逐项勾选。 |
| 评价软件 | 不评价任何软件的好坏，也不建议你卸载或换用什么。 |
| 杀毒 | 不是安全软件，不能替代杀毒与防火墙。 |
| 删除文件 | 不删除你的文件。卸载只是打开该软件自己注册的官方卸载程序。 |

### 命令行

```powershell
# 双击 winprism.exe：只读体检并打开本机网页报告
.\winprism.exe scan --html report.html --json report.json   # 只读体检 + 10 项系统核心检查
.\winprism.exe disable-service <服务名>      # 管理员：先备份，再停用该服务
.\winprism.exe restore-service <服务名>      # 管理员：恢复为 Windows 默认启动方式
.\winprism.exe repair-core                   # 管理员：恢复被停用的音频/媒体/更新等核心服务
.\winprism.exe repair-os                     # 管理员：调用微软 DISM + SFC 修复系统文件（可能联网）
.\winprism.exe rollback <备份目录>           # 管理员：按某次备份恢复
.\winprism.exe --transparency                # 打印 WinPrism 读什么、改什么、何时联网
```

### 实测记录

[`docs/audits/`](docs/audits/README.md) 里是在干净虚拟机中、对若干常见软件做的“安装前后差异”记录。每份都写明软件版本、安装包 SHA-256、测试系统与日期，只列读到的变化，不作评价，可按文中方法自行复现。如记录有误，欢迎提 Issue 更正。

另有一份[系统自带功能速查](docs/alternatives.md)，供需要时参考。

---

## English

### Download & verify

1. Get `WinPrism-vX.Y.Z-portable.zip` from [GitHub Releases](https://github.com/Chim1394/WinPrism/releases/latest).
2. Verify it: `Get-FileHash .\WinPrism-vX.Y.Z-portable.zip -Algorithm SHA256` must match `SHA256SUMS.txt` on the release page.
3. Unzip anywhere and run `winprism-gui.exe`. No installer. Requires the WebView2 runtime (built into Windows 11).

> Release binaries are **not code-signed** yet, so Windows SmartScreen may warn about an unknown publisher. Rely on the SHA-256 above, or [build from source](#从源码构建--build-from-source).

### What it does

- **Attribution-first view**: startup entries, services, scheduled tasks, shell menus and third-party kernel drivers are grouped under the software they belong to, with version and signer. Signatures are verified locally by Windows (`WinVerifyTrust`, no network, no revocation lookups).
- **Plain-language notes** for each group (what it is, what happens if you turn it off). The notes live in a reviewable text file: [`rules/knowledge.tsv`](rules/knowledge.tsv).
- **Real state**: running / enabled / disabled / leftover entries whose target file no longer exists.
- **10 core Windows checks**: audio & media services, Windows Update, Defender policy, Winlogon entries, IFEO, browser management policies, screensaver and system proxy.
- **Protected by default**: hardware drivers, banking components, and your own `hosts` / firewall rules are collapsed and cannot be disabled from the app.
- **Backup first**: every change exports a backup to `%LOCALAPPDATA%\WinPrism\backups` and can be rolled back. Critical Windows services and kernel drivers cannot be disabled.
- **Camera / microphone usage records**, read from Windows' own consent store, exportable as JSON.
- **Static single-file inspector** for `.exe / .dll / .msi` (hash, signature, imported API names). The file is not run; results are a static reference, not an antivirus verdict.
- **Optional install reminder ("Guard", off by default)**: reminds you when a downloader-style installer, or a file matching a keyword you added to `rules\guard.tsv`, appears. It does not block or delete anything.

### What it does not do

- **Network**: audits are offline with no telemetry. The only network request is the manual "Check for updates" button. `repair-os` runs Microsoft DISM, which may contact Windows Update.
- **Background**: no autostart, service or driver. Closing the window exits, unless you turned Guard on (then it stays in the tray until you turn Guard off).
- **No scores, no "optimize all" button, no opinions** about any software, and no recommendations to uninstall or switch products.
- **Not a security product**; it does not replace antivirus software.

---

## 从源码构建 / Build from source

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
# 产物 / outputs: target\release\winprism-gui.exe, target\release\winprism.exe
```

贡献代码、规则或实测记录前，请先读 [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) 与 [`CONTRIBUTING.md`](CONTRIBUTING.md)。安全问题请按 [`SECURITY.md`](SECURITY.md) 私下报告。

## 声明 / Disclaimer

- WinPrism 只读取并展示本机系统状态，所有修改都由用户明确操作后才执行。软件按“现状”提供，不附带任何担保；修改系统设置前请自行判断，后果由使用者承担（详见 GPLv3 第 15、16 条）。
- 文中及软件界面出现的第三方软件名称与商标归各自权利人所有，仅用于指明系统中读到的对象。WinPrism 与这些厂商没有任何关联，也未获其背书。
- 如果你认为某条说明或实测记录不准确（包括软件厂商），请在 [Issues](https://github.com/Chim1394/WinPrism/issues) 提出并附上依据，核实后会更正或撤下。
- WinPrism reports local system state and changes nothing without explicit user action. It is provided "as is" without warranty (GPLv3 §15–16). Third-party names and trademarks belong to their owners and are used only to identify what was found on the system; WinPrism is not affiliated with or endorsed by them. Corrections are welcome via Issues.

## 开发说明 / How this was built

本项目由作者主导设计与维护，开发过程中曾借助 AI 编码助手（包括 Google Gemini 与 Anthropic Claude）辅助编写与校对；需求、架构取舍、审查、测试与发布均由作者完成并对项目内容负责。

Designed and maintained by the author, with AI coding assistants (including Google Gemini and Anthropic Claude) used to assist with coding and review during development. All requirements, design decisions, reviews, testing and releases are handled by the author, who takes full responsibility for the project.

## 支持这个项目 / Support

WinPrism 免费、开源，没有广告和推广。如果它帮到了你，可以自愿请作者喝杯水；不赞赏也完全不影响任何功能，赞赏不对应任何回报或服务承诺。

<img src="docs/site/donate-wechat.png" alt="微信赞赏码 / WeChat tip code" width="240">

WinPrism is free and open source with no ads. Tips are entirely voluntary, unlock nothing and come with no obligations. The code above is a WeChat tip code (mainland China).

## 许可 / License

[GNU General Public License v3.0](LICENSE)（`GPL-3.0-or-later`）· Copyright © 2026 Ming Qi (Chim1394)
