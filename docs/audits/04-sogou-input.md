# WinPrism 实测记录 04 · 搜狗输入法 / Sogou Input `16.11.0.6387`

| 项目 / Field | 记录 / Observed |
| :--- | :--- |
| **受测软件 / Software** | 搜狗输入法 `16.11.0.6387` |
| **安装包 SHA-256 / Installer SHA-256** | `5005766151D4173AFD7FFB54A43C76601C2D4AFA788D56A088ACA21AAE1C30A4` |
| **发布者签名 / Signer** | `Beijing Sogou Technology Development Co., Ltd.` |
| **测试环境 / Environment** | Windows 11 专业版，VirtualBox 干净快照 `01_Clean`，默认选项安装 |
| **测试日期 / Date** | 2026-12 |
| **内核驱动 / Kernel drivers** | **0** |
| **后台服务 / Services** | **1**（`搜狗输入法基础服务`） |
| **开机自启 / Startup entries** | **1**（`ctfmon`，指向 Windows 自带的 `ctfmon.exe`） |
| **安装后进程与内存（测量时刻）** | `SGTool.exe`，约 44 MB |

## 观察到的变化（中文）

默认安装后没有新增内核驱动；新增 1 个后台服务（`SogouSvc.exe`），并读到常驻进程 `SGTool.exe`（约 44 MB，测量时刻读数）。新增的自启项 `ctfmon` 指向 Windows 自带的文本输入框架程序。

## Observed changes (EN)

No kernel drivers were added. One service (`SogouSvc.exe`) was added and a resident process `SGTool.exe` (about 44 MB at the time of reading) was observed. The added startup entry `ctfmon` points to the Windows text-input framework binary.

## 差异明细 / Diff

* `[Service]` `搜狗输入法基础服务` → `C:\Program Files (x86)\SogouInput\SogouExe\SogouSvc.exe`
* `[Startup]` `ctfmon` → `C:\WINDOWS\system32\ctfmon.exe`

## 说明与更正渠道 / Scope & Corrections

- 本报告只记录**上述版本的安装包、在上述测试环境、按默认选项安装后**，WinPrism 读到的系统变化，不代表该软件的其他版本、其他安装选项或其他系统上的情况，也不对软件的质量、安全性或合规性作任何评价。
- 报告中的软件名称与商标归各自权利人所有。WinPrism 与这些厂商没有任何关联，也未获其背书。
- 复现方法见 [README.md](README.md)。如果你（包括软件厂商）发现记录有误或已过时，请在本仓库提 Issue 并附上复现信息，我们核实后会更正或撤下。
- This report records only what WinPrism observed after a default install of the stated installer version in the stated test environment. It makes no statement about other versions, options or systems, nor any judgement of the product's quality, safety or compliance. Product names and trademarks belong to their owners; WinPrism is not affiliated with or endorsed by them. Corrections are welcome via GitHub Issues.
