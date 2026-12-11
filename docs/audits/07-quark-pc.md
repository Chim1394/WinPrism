# WinPrism 实测记录 07 · 夸克电脑版 / Quark PC `7.6.0.1089`

| 项目 / Field | 记录 / Observed |
| :--- | :--- |
| **受测软件 / Software** | 夸克电脑版 `7.6.0.1089`（Build 3331454-1000-x64） |
| **安装包 / Installer** | `QuarkPC_V7.6.0.1089_pc_pf30002_(zh-cn)_release_(Build3331454-1000-x64).exe`（经 `winget: Alibaba.Quark` 获取），367.82 MB |
| **安装包 SHA-256 / Installer SHA-256** | `BAE6E3E10BFA9DBA038BC69DC8E58E677BC956FBA5E51515468E7810A0E892C0` |
| **发布者签名 / Signer** | `ALIBABA (CHINA) NETWORK TECHNOLOGY CO.,LTD.` |
| **测试环境 / Environment** | Windows 10 22H2，VirtualBox 干净快照 `01_Clean`，默认选项安装 |
| **测试日期 / Date** | 2026-12 |
| **内核驱动 / Kernel drivers** | **0** |
| **后台服务 / Services** | **0** |
| **开机自启 + 计划任务 / Startup + scheduled task** | **1 + 1**（均指向 `QuarkUpdater` 的 `updater.exe`） |

## 观察到的变化（中文）

默认安装后没有新增内核驱动和后台服务；新增 1 个注册表开机自启项和 1 个计划任务，二者都指向 `%LOCALAPPDATA%\QuarkUpdater\...\updater.exe`，命令行带 `--wake` 参数。WinPrism 的 10 项系统核心检查在安装前后均为正常。

## Observed changes (EN)

No kernel drivers or services were added. One registry startup entry and one scheduled task were added, both pointing to `%LOCALAPPDATA%\QuarkUpdater\...\updater.exe` with a `--wake` argument. All 10 WinPrism core health checks stayed healthy.

## 差异明细 / Diff (`before.json` → `after.json`)

| 类型 / Category | 名称 / Name | 状态 / State | 目标 / Target |
|---|---|---|---|
| `Startup` | `QuarkUpdaterTaskUser1.0.0.23` | `EnabledIdle` | `"C:\Users\<user>\AppData\Local\QuarkUpdater\QuarkUpdater\1.0.0.23\updater.exe" --wake --enable-logging ...` |
| `ScheduledTask` | `QuarkUpdaterUser\QuarkUpdater\QuarkUpdaterTaskUser1.0.0.23{82E6B79C-0A49-48B3-9249-F898ECCA1923}` | `EnabledIdle` | `C:\Users\<user>\AppData\Local\QuarkUpdater\QuarkUpdater\1.0.0.23\updater.exe --wake ...` |

## 说明与更正渠道 / Scope & Corrections

- 本报告只记录**上述版本的安装包、在上述测试环境、按默认选项安装后**，WinPrism 读到的系统变化，不代表该软件的其他版本、其他安装选项或其他系统上的情况，也不对软件的质量、安全性或合规性作任何评价。
- 报告中的软件名称与商标归各自权利人所有。WinPrism 与这些厂商没有任何关联，也未获其背书。
- 复现方法见 [README.md](README.md)。如果你（包括软件厂商）发现记录有误或已过时，请在本仓库提 Issue 并附上复现信息，我们核实后会更正或撤下。
- This report records only what WinPrism observed after a default install of the stated installer version in the stated test environment. It makes no statement about other versions, options or systems, nor any judgement of the product's quality, safety or compliance. Product names and trademarks belong to their owners; WinPrism is not affiliated with or endorsed by them. Corrections are welcome via GitHub Issues.
