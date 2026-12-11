# 给 AI 编码助手的说明 / Notes for AI coding agents

动手之前**必须先读** [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md)，它对代码、文案、发布和推广都有约束力。最容易踩的几条：

1. 启动系统工具只用 `winprism_core::sys::system_command("...")`，不写 `Command::new("reg")`。
2. 信任判断只认 Windows 验证过的签名（`pe_sig::inspect_signature().verified`）。
3. 文案只陈述事实：不点名评价任何公司或软件，不劝卸载、不推荐替代品，不按品牌区别对待，不默认勾选。
4. 宣传用语必须与实现一致，对照 `docs/DEVELOPMENT.md` 第 1 节的事实表；不用“100%”“零风险”“绝不”这类无法核对的绝对化说法。
5. 仓库里不得出现密钥、服务器或部署细节、本机路径。
6. 合并前：`cargo test --workspace` 与 `cargo clippy --workspace --all-targets -- -D warnings` 必须通过。
7. 官方发行包只用 CI 构建的那一份；发布步骤见 `docs/DEVELOPMENT.md` 第 6 节。

Read [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) before making any change. It is binding for code, wording, releases and promotion.
