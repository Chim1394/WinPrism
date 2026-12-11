# WinPrism 实测记录 05 · IObit Driver Booster `14.1.0.572`

| 项目 / Field | 记录 / Observed |
| :--- | :--- |
| **受测软件 / Software** | IObit Driver Booster `14.1.0.572` |
| **安装包 SHA-256 / Installer SHA-256** | `1E467ECFDC585C746A322AAE5600EABCA76CD1B1B87C2F546C98C01293F1B5E4` |
| **发布者签名 / Signer** | `lObit Co., Ltd`（按证书原样抄录，首字母为小写 L） |
| **测试环境 / Environment** | Windows 11 专业版，VirtualBox 干净快照 `01_Clean`，默认选项安装 |
| **测试日期 / Date** | 2026-12 |
| **内核驱动 / Kernel drivers** | **0** |
| **后台服务 / Services** | **0** |
| **计划任务 / Scheduled tasks** | **3** |

## 观察到的变化（中文）

默认安装后没有新增内核驱动和后台服务；新增 3 个计划任务，任务名与命令行见下方明细（任务名均为安装程序自己注册的名称）。

## Observed changes (EN)

No kernel drivers or services were added. Three scheduled tasks were added; names and command lines are listed below (task names are as registered by the installer).

## 差异明细 / Diff

* `[ScheduledTask]` `Driver Booster Scheduler` → `C:\Program Files (x86)\IObit\Driver Booster\14.1.0\Scheduler.exe /scheduler`
* `[ScheduledTask]` `Driver Booster Update` → `C:\Program Files (x86)\IObit\Driver Booster\14.1.0\AutoUpdate.exe /auto`
* `[ScheduledTask]` `Driver Booster SkipUAC (<user>)` → `C:\Program Files (x86)\IObit\Driver Booster\14.1.0\DriverBooster.exe /skipuac`

## 说明与更正渠道 / Scope & Corrections

- 本报告只记录**上述版本的安装包、在上述测试环境、按默认选项安装后**，WinPrism 读到的系统变化，不代表该软件的其他版本、其他安装选项或其他系统上的情况，也不对软件的质量、安全性或合规性作任何评价。
- 报告中的软件名称与商标归各自权利人所有。WinPrism 与这些厂商没有任何关联，也未获其背书。
- 复现方法见 [README.md](README.md)。如果你（包括软件厂商）发现记录有误或已过时，请在本仓库提 Issue 并附上复现信息，我们核实后会更正或撤下。
- This report records only what WinPrism observed after a default install of the stated installer version in the stated test environment. It makes no statement about other versions, options or systems, nor any judgement of the product's quality, safety or compliance. Product names and trademarks belong to their owners; WinPrism is not affiliated with or endorsed by them. Corrections are welcome via GitHub Issues.
