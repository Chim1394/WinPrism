# WinPrism Community Knowledge Base (`rules/knowledge.tsv`)

WinPrism ships with an embedded copy of `rules/knowledge.tsv` and also loads an optional external `rules\knowledge.tsv` located next to the executable (higher priority).

## Format (5 Tab-Separated Columns)
```tsv
match_pattern	section	advice	friendly_name	plain_summary
```

- **`section`**: `CustomNetworkPolicy` | `BackgroundApps` | `DriversAndSecurity` | `NeedsReview`
- **`advice`**: `PreserveByDefault` | `OptionalDisable` | `KeepRecommended` | `InspectCarefully`
- Matching is case-insensitive, top-to-bottom. All rules are validated by `cargo test` (`builtin_knowledge_tsv_is_well_formed`).

## 写说明文字的规矩

每条 `plain_summary` 按固定句式写：**这是什么 → 关掉/保留会怎样 → 是否保留由你决定**。
只写可核对的事实；不使用贬义词，不推测动机，不写“建议卸载”或“推荐改用某某”。完整规范见 [`docs/DEVELOPMENT.md`](../docs/DEVELOPMENT.md) 第 2 节。

## 安装提醒守卫的自定义规则（`rules\guard.tsv`）

守卫内置规则只识别“下载器式安装程序”这一通用形态，不包含任何公司或产品名。想对特定文件名获得提醒，可把 [`guard.example.tsv`](guard.example.tsv) 复制为 `guard.tsv` 放在可执行文件旁的 `rules\` 目录并自行编辑。该文件只存在于你的电脑上。
