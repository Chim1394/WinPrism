# WinPrism 实测记录 / Install-Diff Records

这里的每份记录都是同一种做法：在**干净的 Windows 虚拟机快照**里，用 `winprism.exe scan --json` 在安装前后各扫描一次，把两次结果的差异原样列出来。记录只陈述“装完以后系统里多了什么”，不评价软件好坏，也不给出装或不装的建议。

Each record is produced the same way: on a **clean Windows VM snapshot**, run `winprism.exe scan --json` before and after a default install, and list the difference. Records state what changed; they do not rate the software or tell you what to install.

| # | 软件 / Software | 版本 / Version | 系统 / OS | 内核驱动 | 服务 | 自启 / 计划任务 | 默认打开方式变化 | 记录 |
|---|---|---|---|---:|---:|---|---|---|
| 01 | 360 安全卫士 / 360 Safe | `13.0.1.2006` | Win11 | 8 | 2 | 1 自启 | — | [01-360-safe.md](01-360-safe.md) |
| 02 | WPS Office | `12.1.0.29690` | Win10 + Win11 | 0 | 1 | 2 任务 | `.pdf`（Win10） | [02-wps-office.md](02-wps-office.md) |
| 03 | 百度网盘 / Baidu Netdisk | `8.11.2.101` | Win11 | 0 | 1 | 1 自启 | — | [03-baidu-netdisk.md](03-baidu-netdisk.md) |
| 04 | 搜狗输入法 / Sogou Input | `16.11.0.6387` | Win11 | 0 | 1 | 1 自启 | — | [04-sogou-input.md](04-sogou-input.md) |
| 05 | IObit Driver Booster | `14.1.0.572` | Win11 | 0 | 0 | 3 任务 | — | [05-iobit-driver-booster.md](05-iobit-driver-booster.md) |
| 06 | 360 压缩 / 360 Zip | `1.0.0.1041` | Win10 + Win11 | 0 | 0 | 1 任务 | `.zip`（Win10）、`.rar`、`.7z` | [06-360-zip.md](06-360-zip.md) |
| 07 | 夸克电脑版 / Quark PC | `7.6.0.1089` | Win10 | 0 | 0 | 1 自启 + 1 任务 | — | [07-quark-pc.md](07-quark-pc.md) |

## 怎么复现 / How to reproduce

1. 准备一台干净的 Windows 10/11 虚拟机并拍快照（脚本见 [`vm/`](../../vm/README.md)）。
2. `winprism.exe scan --json before.json`
3. 用记录里写明的那个版本的官方安装包，按默认选项安装。
4. `winprism.exe scan --json after.json`，对比两份 JSON。

## 写记录的规矩 / Rules for a record

- 必须写明：软件版本、安装包来源与 SHA-256（在线安装程序无法固定时要明说）、签名者、测试系统、测试日期。
- 只写读到的事实（路径、服务名、任务名、数量、测量时刻的内存读数）。不写推测的动机，不用贬义词，不写“建议卸载 / 改用某某”。
- 每份记录末尾保留统一的「说明与更正渠道」一节。完整规范见 [`docs/DEVELOPMENT.md`](../DEVELOPMENT.md)。

## 更正渠道 / Corrections

记录有误或已过时？请提 Issue 并附复现信息（软件厂商同样欢迎），核实后会更正或撤下。
