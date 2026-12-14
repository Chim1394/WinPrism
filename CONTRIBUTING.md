# 参与贡献 / Contributing to WinPrism

感谢你愿意帮忙。开始之前请先读 **[`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md)**，那是本仓库的硬规矩；这里只讲怎么上手。

Thanks for helping. **Read [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) first** — it is the binding rulebook. This page only covers how to get started.

## 可以贡献什么

1. **补充规则库 `rules/knowledge.tsv`**：为常见软件组件写一条中性的说明。5 列、Tab 分隔：`pattern`、`section`、`advice`、`friendly_name`、`plain_summary`（格式见 [`rules/README.md`](rules/README.md)）。
   说明文字固定句式：**这是什么 → 关掉/保留会怎样 → 是否保留由你决定**。不评价、不劝卸载、不推荐替代品。
2. **提交实测记录 `docs/audits/`**：必须在干净虚拟机快照里做，写明软件版本、安装包来源与 SHA-256、签名者、系统、日期，只列读到的变化。规矩见 [`docs/audits/README.md`](docs/audits/README.md)。
3. **改进代码与界面**：先开 Issue 说想法，避免白做。

## 本地开发

```powershell
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
```

- 需要 Windows 10/11、Rust（MSVC 工具链，版本由 `rust-toolchain.toml` 固定）、WebView2。
- 改了界面脚本，提取 `<script>` 用 `node --check` 检查语法。
- 涉及修改系统的功能，在虚拟机快照里实测“执行 → 回滚 → 复查”（脚本见 [`vm/`](vm/README.md)）。

## 提交 PR 之前

把 [`docs/DEVELOPMENT.md` 第 8 节的自查清单](docs/DEVELOPMENT.md#8-改动自查清单复制到-pr-描述里逐项打勾)贴进 PR 描述并逐项确认。最容易被打回的三件事：

- 用了 `Command::new("某系统工具")` 而不是 `winprism_core::sys::system_command(...)`；
- 文案里带评价（贬义词、劝卸载、劝换用），或者逻辑里按品牌区别对待；
- 提交了本机路径、密钥或任何服务器相关信息。

## 行为准则

就事论事，互相尊重。讨论软件时只谈可核对的事实，不攻击任何人、公司或产品。维护者可以删除不符合这一条的内容。

## 许可

提交即表示你同意以 **GPL-3.0-or-later** 授权你的贡献，并确认你有权这样做。
