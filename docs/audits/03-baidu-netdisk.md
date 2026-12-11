# WinPrism 实测记录 03 · 百度网盘 / Baidu Netdisk `8.11.2.101`

| 项目 / Field | 记录 / Observed |
| :--- | :--- |
| **受测软件 / Software** | 百度网盘 `8.11.2.101` |
| **安装包 SHA-256 / Installer SHA-256** | `A887E6DF70F79A17A8AFAA66775D6F9E4B7DDD09C5FD99BB70900A5C075F1B68` |
| **发布者签名 / Signer** | `Beijing Duyou Science and Technology Co., Ltd.` |
| **测试环境 / Environment** | Windows 11 专业版，VirtualBox 干净快照 `01_Clean`，默认选项安装 |
| **测试日期 / Date** | 2026-12-10 |
| **内核驱动 / Kernel drivers** | **0** |
| **后台服务 / Services** | **1**（`BaiduNetdiskUtility`） |
| **开机自启 / Startup entries** | **1**（`BaiduYunGuanjia`） |
| **安装后进程与内存（测量时刻）** | 9 个进程，约 650 MB |

## 观察到的变化（中文）

默认安装后没有新增内核驱动；新增 1 个后台服务（`YunUtilityService.exe`）和 1 个开机自启项。安装完成后的某一时刻读到 9 个相关进程、合计约 650 MB 内存，该数字会随使用情况变化。在测试机上用 `winprism disable-service BaiduNetdiskUtility` 停用该服务并回滚，均按预期工作。

## Observed changes (EN)

No kernel drivers were added. One service (`YunUtilityService.exe`) and one startup entry were added. A point-in-time reading after install showed 9 related processes using about 650 MB. Disabling the service with `winprism disable-service BaiduNetdiskUtility` and rolling it back both worked as expected in the VM.

## 差异明细 / Diff

* `[Service]` `BaiduNetdiskUtility` → `C:\Users\<user>\AppData\Roaming\baidu\BaiduNetdisk\YunUtilityService.exe`
* `[Startup]` `BaiduYunGuanjia` → `C:\Users\<user>\AppData\Roaming\baidu\BaiduNetdisk\BaiduNetdisk.exe AutoRun`

## 说明与更正渠道 / Scope & Corrections

- 本报告只记录**上述版本的安装包、在上述测试环境、按默认选项安装后**，WinPrism 读到的系统变化，不代表该软件的其他版本、其他安装选项或其他系统上的情况，也不对软件的质量、安全性或合规性作任何评价。
- 报告中的软件名称与商标归各自权利人所有。WinPrism 与这些厂商没有任何关联，也未获其背书。
- 复现方法见 [README.md](README.md)。如果你（包括软件厂商）发现记录有误或已过时，请在本仓库提 Issue 并附上复现信息，我们核实后会更正或撤下。
- This report records only what WinPrism observed after a default install of the stated installer version in the stated test environment. It makes no statement about other versions, options or systems, nor any judgement of the product's quality, safety or compliance. Product names and trademarks belong to their owners; WinPrism is not affiliated with or endorsed by them. Corrections are welcome via GitHub Issues.
