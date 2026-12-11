## 这个 PR 做了什么

<!-- 一两句话说明改动与原因 -->

## 自查清单（规矩见 docs/DEVELOPMENT.md）

- [ ] `cargo test --workspace` 与 `cargo clippy --workspace --all-targets -- -D warnings` 通过
- [ ] 没有新增裸名字的 `Command::new(...)`
- [ ] 没有新增联网、自启、驻留、删除用户文件的行为（如有：已更新事实表、SECURITY.md、README）
- [ ] 文案只陈述事实：没有点名评价、劝卸载、劝换用
- [ ] 没有按品牌区别对待的逻辑或默认勾选
- [ ] 没有提交密钥、服务器细节、本机路径
- [ ] 涉及系统修改的功能已在虚拟机里做过“执行 → 回滚 → 复查”
- [ ] 宣传性文字（README / 官网 / 界面）与实现一致
