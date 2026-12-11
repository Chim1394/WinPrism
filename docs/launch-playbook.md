# WinPrism 推广手册

> 所有对外文字都受 [`DEVELOPMENT.md`](DEVELOPMENT.md) 第 1、2、7 节约束。发之前对照那两张表过一遍。

## 一、对外只说这些（都能在代码里找到依据）

- 开源（GPLv3）、便携免安装；命令行与核心库不依赖第三方 crate。
- 按“来自哪个软件”归类自启、服务、计划任务、内核驱动，并配大白话说明。
- 默认只读；任何修改先备份、可回滚；关键系统服务与驱动不提供停用。
- 体检不联网、无遥测；唯一联网是手动“检查更新”。
- 没有打分、没有“一键优化”，不评价任何软件。

**不说**：100% 离线、零驻留、秒开或任何具体秒数、“比某某强”、对任何厂商或软件的评价、劝卸载或劝换用。**标题和正文都不点名任何第三方软件。**

## 二、发布前检查

1. Release 页、国内镜像、`latest.json`、两个官网的版本号与 SHA-256 完全一致（流程见 `DEVELOPMENT.md` 第 6 节）。
2. README 第一屏有下载入口与校验方法，并如实写明“未代码签名”。
3. 截图里没有“默认勾选停用某厂商组件”“提醒点名某厂商安装包”的画面。

## 三、文案模板

### V2EX「分享创造」

**标题**：做了个开源小工具 WinPrism：把 Windows 的自启、服务、驱动按来源归类，用大白话解释

**正文**：

帮家里人看电脑时，常见的麻烦是：系统里有一堆自启、服务和计划任务，但看不出它们各自属于哪个软件、能不能关。现有的专业工具信息很全，不过对普通用户来说门槛比较高。

所以用 Rust 写了 WinPrism（GPLv3）：

1. 按来源归类：自启、服务、计划任务、第三方内核驱动归到对应软件名下，显示版本与签名者（签名由 Windows 本机验证）。
2. 每组配一两句大白话：这是什么，关掉会怎样。关不关由你决定，工具不打分、不替你做决定。
3. 默认只读。要改的话逐项勾选，改之前自动备份，可以回滚；关键系统服务和驱动不让关。
4. 体检过程不联网、无遥测。只有手动点“检查更新”时会请求一次版本号。

还不完善的地方也说在前面：发行包目前没有代码签名（首次运行 SmartScreen 会提示，可按 README 用 SHA-256 校验）；说明规则库还在补充，没收录的会如实标为“未收录”。

仓库：https://github.com/Chim1394/WinPrism

欢迎提 Issue，尤其是规则库里说明不准确的地方。

### Show HN（正文为纯文本，不用 Markdown 粗体）

Title: Show HN: WinPrism – an open-source Windows auditor that groups startup items by the software they belong to

Body:

I kept helping relatives with Windows PCs where the hard part was not removing things, but understanding which startup entries, services, scheduled tasks and kernel drivers belonged to which program.

WinPrism is a small GPLv3 tool written in Rust. It reads those locations, groups each entry under the software it belongs to (using install paths and Authenticode signatures verified locally via WinVerifyTrust), and shows a short plain-language note for each group.

It is read-only by default. If you choose to disable something, it backs up first and can roll back; critical Windows services and kernel drivers cannot be disabled from it. There is no score and no "optimize all" button. Audits make no network requests; the only one is a manual update check.

Limitations: binaries are not code-signed yet, signature checks do not look up revocation (to stay offline), and the description database is still small.

Repo: https://github.com/Chim1394/WinPrism

Feedback on the attribution logic and on the safety limits is very welcome.

### Reddit（r/opensource、r/Windows11 等，先读各版规则）

用 Show HN 正文，开头加一句自我介绍（I'm the author）。不同版块不要同一天连发。

## 四、互动守则

- 有人指出问题：道谢 → 核实 → 修或说明原因。不争辩。
- 有人问“某某软件是不是有问题”：只回答 WinPrism 读到的事实，或请对方看实测记录；不给评价。
- 有人问为什么 SmartScreen 报警：如实说明未签名，给出校验方法。
- 不买量、不刷星、不用小号自问自答。
