# rust-crates-api-audit

离线 Rust 库与命令行工具，用于审计代码中可能受 `crates.io` API `2027-02-01` 破坏性变更影响的调用点，并在本地离线模拟“朴素消费端”与“分页消费端”的行为差异。

## 项目定位与背景

依据 `2026-12-18` Rust 官方博客公告（[crates.io: API changes for crate versions](https://blog.rust-lang.org/2026/12/18/crates-io-api-crate-versions/)）：

- 自 **`2027-02-01`** 起，`GET /api/v1/crates/{name}` 默认不再返回 `versions`、`keywords` 与 `categories` 字段。
- 同日起，`GET /api/v1/crates/{name}/versions` 将始终分页，每页固定返回 **10** 个版本。

本项目提供完全离线的两项能力：

1. **静态风险扫描（`scan`）**：递归扫描源码、脚本与 CI/配置文件，按可配置行窗口（默认 12 行）识别以下 4 类风险模式：
   - `CRA001`（`high`）：`api/v1/crates/{name}` 详情接口引用与窗口内 `versions`、`keywords`、`categories` 字段访问同时出现。
   - `CRA002`（`high`）：`api/v1/crates/{name}/versions` 接口引用在窗口内缺少分页关键字（`next_page`、`per_page`、`page`、`seek`、`paginate`）。
   - `CRA003`（`medium`）：裸 `api/v1/crates/{name}` 引用在窗口内未见显式 opt-in、配套 `/versions` 调用或迁移标记（如 `migrated-for-2027-02-01`）。
   - `CRA004`（`medium`）：在 `crates.io` 响应解析上下文附近出现未加可选字段保护的直接访问（如 `["versions"]`、`["keywords"]`、`["categories"]`、`.versions`、`.keywords`、`.categories` 或 JS 解构）。
2. **离线分页仿真（`simulate`）**：内置 25 个合成版本、3 页（`10/10/5`）的夹具（亦支持通过 `--crate-json`、`--versions-pages-json` 加载自定义 JSON 并做严格校验与游标循环检测），对比：
   - **朴素消费端（`naive`）**：期望详情响应包含 `versions`/`keywords`/`categories` 且只读取第 1 页（缺失 3 个字段，截断为 `10/25`）。
   - **分页消费端（`paginated`）**：安全处理缺失可选字段并沿分页游标拉取全部 3 页（收集 `25/25`，无截断）。

## 复用清单（不重复造轮子）

`Cargo.lock` 共锁定 **20** 个包，仅引入 4 个轻量直接依赖（无 `tokio`、`reqwest` 或任何运行时网络库）：

| 依赖 / 模块 | 锁定版本 | 职责 | 本项目薄封装位置 |
| --- | --- | --- | --- |
| `regex` | `1.13.2` | URL、字段访问、分页关键字与保护标记正则匹配 | `src/scanner.rs` |
| `serde` | `1.0.230` | 报告结构体序列化 derive（`features = ["derive"]`） | `src/scanner.rs`, `src/simulator.rs`, `src/report.rs` |
| `serde_json` | `1.0.157` | JSON 夹具解析、严格结构校验与格式化输出 | `src/simulator.rs`, `src/report.rs` |
| `walkdir` | `2.5.1` | 递归目录遍历与默认忽略目录剪枝 | `src/scanner.rs` |
| Rust 标准库 (`std`) | `1.93.0` | 参数解析（`std::env`）、文件读写（`std::fs`）、路径处理与退出码 | `src/main.rs`, `src/scanner.rs`, `src/simulator.rs` |

## 退出码

- `0`：`scan` 未发现风险、`simulate` 执行成功，或 `--help` / `--version`。
- `1`：参数错误、路径不存在、IO 错误、JSON 格式错误、Schema 校验失败或游标循环。
- `2`：`scan` 发现 1 条及以上风险（`high` / `medium`）。

## 快速开始与实测输出

以下命令均在 `rustc 1.93.0` / `cargo 1.93.0`（`stable-x86_64-pc-windows-msvc`）环境下实测通过：

```powershell
# 1. 锁定依赖运行测试套件
cargo test --locked
# 实测：running 9 tests -> 9 passed; 0 failed; 0 ignored（tests/integration.rs，1.03s）

# 2. 对自身 src/ 执行扫描（验证无误报）
.\target\debug\crates-api-audit.exe scan src --format json
# 实测：EXIT=0，files_scanned=5，total_findings=0

# 3. 扫描合规样本目录
.\target\debug\crates-api-audit.exe scan fixtures/clean_samples --format json
# 实测：EXIT=0，files_scanned=2，total_findings=0

# 4. 扫描风险样本目录
.\target\debug\crates-api-audit.exe scan fixtures/vulnerable_samples --format json
# 实测：EXIT=2，files_scanned=4，total_findings=5
# counts_by_rule: CRA001=1, CRA002=1, CRA003=1, CRA004=2
# counts_by_severity: high=2, medium=3

# 5. 运行内置离线分页仿真
.\target\debug\crates-api-audit.exe simulate --format text
# 实测：EXIT=0
# crates-api-audit simulate: crate=example-crate synthetic=true pages=3 (10/10/5) total_versions=25 per_page=10
# naive consumer: failed=true truncated=true versions=10/25 pages_fetched=1 missing_fields=[versions, keywords, categories]
# paginated consumer: failed=false truncated=false versions=25/25 pages_fetched=3 optional_absent_handled=[versions, keywords, categories]
```

查看完整参数与 JSON 示例：

```powershell
crates-api-audit --help
crates-api-audit scan <path> [--format text|json] [--window <lines>] [--exclude <name>]
crates-api-audit simulate [--format text|json] [--crate-json <path>] [--versions-pages-json <path>]
```

默认跳过目录：`.git`、`target`、`node_modules`、`.venv`、`dist`、`build`；同时跳过包含 NUL 字节或非 UTF-8 的二进制文件，以及超过 `1 MiB` 的文件。支持扫描的扩展名：`.rs`、`.py`、`.js`、`.mjs`、`.cjs`、`.ts`、`.sh`、`.bash`、`.ps1`、`.yml`、`.yaml`、`.toml`、`.json`。

## 目录结构

- `src/lib.rs`：库导出入口。
- `src/scanner.rs`：目录遍历、`CRA001`-`CRA004` 正则/窗口检测引擎。
- `src/simulator.rs`：离线 JSON 校验、游标循环检测与朴素/分页对比仿真。
- `src/report.rs`：文本/JSON 报告格式化与退出码辅助函数。
- `src/main.rs`：纯标准库 CLI 入口。
- `fixtures/vulnerable_samples/`：覆盖 `CRA001`-`CRA004` 的合成风险样本。
- `fixtures/clean_samples/`：分页拉取与可选字段安全读取的合成合规样本。
- `fixtures/sim_crate_post2027.json`、`fixtures/sim_versions_pages.json`：内置合成仿真夹具。
- `tests/integration.rs`：9 项端到端与边界集成测试。

## 限制与声明

- **启发式扫描限制**：`scan` 基于静态正则与行窗口匹配，而非完整多语言 AST 或数据流分析，在复杂封装、跨文件调用或字符串拼接场景下可能存在误报或漏报，结果应结合人工复核。
- **合成数据与未核验参数声明**：本项目未在线抓取上述博客全文与新版官方文档；除博客摘要已核验的事实（`2027-02-01` 生效、默认省略 `versions`/`keywords`/`categories`、`/versions` 固定每页 10 条）外，夹具中的 `meta.next_page` 游标键名、`?per_page=10&page=N` 查询字符串以及规则中的 `include=` 提示均属**合成/示意占位**，请以 `crates.io` 官方最终文档为准。
- **纯离线运行**：CLI 与测试不发起任何网络请求，不读写线上凭证。
- **本地校验工具说明**：构建环境未预装 `rustfmt` 与 `clippy`，代码按常规 Rust 格式手工核对；GitHub Actions CI 工作流（`.github/workflows/ci.yml`）在 `ubuntu-latest` 上执行 `cargo test --locked` 与 `src` 自扫描烟雾检查。

## 许可证

[MIT](LICENSE)
