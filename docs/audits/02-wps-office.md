# WinPrism 实测记录 02 · WPS Office `12.1.0.29690`

| 项目 / Field | 记录 / Observed |
| :--- | :--- |
| **受测软件 / Software** | WPS Office `12.1.0.29690` |
| **安装包 SHA-256 / Installer SHA-256** | `E3A12702BA1196654C6454D2881ABBE903EF71019D0342127845D76A12F8C120` |
| **发布者签名 / Signer** | `Zhuhai Kingsoft Office Software Co., Ltd.` |
| **测试环境 / Environment** | Windows 11 专业版与 Windows 10 22H2，VirtualBox 干净快照 `01_Clean`，默认选项安装 |
| **测试日期 / Date** | 2026-12-10 |
| **内核驱动 / Kernel drivers** | **0** |
| **后台服务 / Services** | **1**（`WPS Office Cloud Service`） |
| **计划任务 / Scheduled tasks** | **2** |
| **默认打开方式变化 / Default-app changes** | Windows 10 上 `.pdf` → `KWPS.PDF.9` |
| **安装后进程与内存（测量时刻）** | 6 个进程（`wps.exe` ×5 + `wpscloudsvr.exe`），约 638 MB（Win11）/ 521 MB（Win10） |

## 观察到的变化（中文）

默认安装后没有新增内核驱动；新增 1 个后台服务（`wpscloudsvr.exe`）和 2 个计划任务（登录时触发与定时触发，命令行均为 `ksolaunch.exe /wpsupdate`）。在 Windows 10 测试机上，`.pdf` 的默认打开方式变为 WPS。内存数字是安装完成后某一时刻的读数，会随使用情况变化。

## Observed changes (EN)

No kernel drivers were added. One service (`wpscloudsvr.exe`) and two scheduled tasks (logon-triggered and periodic, both running `ksolaunch.exe /wpsupdate`) were added. On the Windows 10 VM the default handler for `.pdf` changed to WPS. Memory figures are a point-in-time reading.

## 差异明细 / Diff

* `[Service]` `WPS Office Cloud Service` → `C:\Program Files (x86)\Kingsoft\office6\wpscloudsvr.exe LocalService`
* `[ScheduledTask]` `WpsUpdateLogonTask_<user>` → `C:\Users\<user>\AppData\Local\Kingsoft\WPS Office\ksolaunch.exe /wpsupdate -from=task -source=task`
* `[ScheduledTask]` `WpsUpdateTask_<user>` → `C:\Users\<user>\AppData\Local\Kingsoft\WPS Office\ksolaunch.exe /wpsupdate -from=task -source=task`

## 说明与更正渠道 / Scope & Corrections

- 本报告只记录**上述版本的安装包、在上述测试环境、按默认选项安装后**，WinPrism 读到的系统变化，不代表该软件的其他版本、其他安装选项或其他系统上的情况，也不对软件的质量、安全性或合规性作任何评价。
- 报告中的软件名称与商标归各自权利人所有。WinPrism 与这些厂商没有任何关联，也未获其背书。
- 复现方法见 [README.md](README.md)。如果你（包括软件厂商）发现记录有误或已过时，请在本仓库提 Issue 并附上复现信息，我们核实后会更正或撤下。
- This report records only what WinPrism observed after a default install of the stated installer version in the stated test environment. It makes no statement about other versions, options or systems, nor any judgement of the product's quality, safety or compliance. Product names and trademarks belong to their owners; WinPrism is not affiliated with or endorsed by them. Corrections are welcome via GitHub Issues.
