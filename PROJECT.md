# Project status

2026-12-07：完成多轮红队对抗加固、`ascg mcp` 只读 stdio MCP Server 与 GitHub Action（`action.yml`），并根治对抗审计暴露的 4 类根因缺陷：① 全扫描 JSON 统一执行 256 层嵌套深度 fail-closed 护栏（`ASCG205 HIGH`，含 `inventory._has_mcp_servers` 前置深度检查，杜绝填充 JSON fail-open 或原始 `json.loads` 递归风险）；② Python AST 补全单键敏感环境变量（`os.getenv`/`os.environ[...]`/`os.environ.get`）、凭据文件路径、`for k in os.environ` / `.keys()` / `.values()` / `.items()` 循环迭代，以及下标/属性赋值、OOP `self.<attr>` 与 `append`/`extend`/`update` 容器污点传播，并收紧 `_is_benign_static_subprocess` 拦截 LOLBin/包装器（`uv`/`timeout`/`nice`/`env`/`find`/`docker`/`busybox`/`git -c`/`--upload-pack` 等）及参数内代码执行标志；③ `.vsix` 扫描不再静默跳过 `package.json` 的 `main`/`browser`/`module`/`bin` 指向的 `node_modules/` 入口，`summary_dict()` 将含命中的 `skipped` 条目（如 Zip-Slip `CRITICAL ASCG204`）准确计入 `flagged_files`；④ MCP `ASCG101` 改为结构化检查 `env`/`headers`/凭据参数与秘密格式，消除 `--max-tokens 4096` 等 CLI 参数误报。124 项测试与 `scripts/check.py` 全绿。

2026-12-04：落地 SARIF 2.1.0 输出（`--format sarif`，含安全相对 URI 百分号编码、脱敏 snippet、诊断通知与 Windows GBK 控制台回退）、Python 跨函数双向污点追踪（返回污点 + sink-in-helper + `async`/`await` + 分支序控制流 + 作用域化别名与类方法限定名）、大小写不敏感 `.mjs`/`.cjs`/`.py` 发现、JS `child_process` 绑定追踪与 `Buffer.from(..., 'base64')` / 单行下载执行检测、`PermissionError` 与 `KeyboardInterrupt` (130) 鲁棒性，以及 6 仓库 537 文件真实语料审计（`docs/measurements-2026-12-04.md`，消除 `task-specific` / `<task-slug>` 的 `ASCG001` 误报）。经独立对抗评审 `interrogate` 实锤复现并根治 11 项问题，93 项测试与 ruff/mypy/build 全绿。

2026-11-15：新增编码 Agent trace/凭据目录访问（ASCG009）与网络外泄链（ASCG010）、扩展自启复合风险（ASCG201 覆盖 `onStartupFinished`，ASCG203 关联同包网络/Trace 行为）以及 `ascg audit-agents` 白名单只读命令，73 项测试通过。

2026-10-31：首个可运行版本完成。公开接口、模块边界、Skill/MCP/VS Code 清单扫描、JSON/HTML/terminal 输出、CI 工作流均已落地。

## 已验证
- 124 项测试通过（含跨函数双向污点、SARIF 2.1.0、16 组红队对抗回归、`ascg mcp` 规则目录一致性、权限/中断鲁棒性与模块边界负向测试）。Python AST 支持作用域化别名、类方法限定名、`async`/`await`、分支序返回采集、sink-in-helper、容器/属性/OOP 与 `os.environ` 循环污点传播，以及 Agent trace 或凭据/环境变量向出站网络调用的外泄检测（`CRITICAL ASCG010`）。
- 门禁分层：`--fail-on HIGH` 定位为预审能力盘点（良性开发仓库因合法 `subprocess`/环境变量访问常触发 `HIGH`），`--fail-on CRITICAL` 面向高置信度外泄链、下载执行链与归档篡改/Zip-Slip 阻断。
- `discover` 接受目录或 `.vsix` 文件。VSIX 在内存读取，对 `..`/绝对路径/盘符及 LFH/CD 头差异报 `CRITICAL ASCG204` 并计入 `flagged_files`；对 `package.json` 的 `main`/`browser`/`module`/`bin` 指向的 `node_modules/` 入口按既有字节/成员预算纳入扫描；坏压缩包报 `ValueError` 并以退出码 2 结束。
- 所有扫描 JSON（`mcp.json`、`package.json`、`settings.json` 及普通 `.json`）强制 256 层跨平台嵌套深度检查，超限 fail-closed 报 `HIGH ASCG205` 并记录诊断；MCP `ASCG101` 结构化检查凭据字段与参数，避免 `--max-tokens` 等良性 CLI 标志误报。
- JavaScript/TypeScript 先剥离注释与字符串再做调用级匹配，支持 fetch/axios 网络调用、`child_process` 绑定追踪、eval/new Function 进程调用、`Buffer.from(..., 'base64')` 解混淆与单行/跨行下载执行链。
- 依赖目录（`.venv*`、`site-packages`、`node_modules` 等）默认跳过，避免把 pip 与三方库算进被审计项目。
- `sk-` 占位符（全重复字符、无数字）与 `task-specific`/`<task-slug>` 不算凭据，压缩产物与 UI 提示文案不再误报；单行 PEM 私钥正文、`ghp_`、`AKIA`、`Bearer` 令牌全部脱敏。
- ASCG103 沿限定类方法与顶层辅助函数传播，带访问集合防递归死循环，函数局部 import 不跨函数污染。
- 代码类规则按资产类型归属，Markdown 等文本文件不再产生代码规则命中，计入 `foreign_rule_hits`。
- Python 的 ASCG001 只认高强度秘密字面量、敏感环境变量与凭据文件路径，不再把规则描述和注释文本当成凭据访问。
- 真实语料测量见 `docs/measurements-2026-10-31.md`（历史基线）与 `docs/measurements-2026-12-04.md`（6 仓库共 537 文件、0 diagnostics；自身 `src` 5 文件中 2 文件触发 4 条 `ASCG009`，源于 `cli.py` 白名单目录与 `analysis.py` 规则正则自身对 `.claude`/`.cursor` 字面量的声明）。
- 10 个合成风险样本与 10 个良性样本组成最小语料；不作为真实世界检出率证明。
- MCP 密钥值不进入报告。
- 大文件、二进制、非法 UTF-8、确定性排序与深导入拒绝有测试。

## 避坑
- 本机 `python` 启动器未实际创建 venv，使用 `py -3.12`。
- 清华 PyPI 镜像本次缺少 hatchling，改用已配置阿里云镜像成功。
- Bash 调 pwsh 时 `$LASTEXITCODE` 会被外层展开，避免在双引号命令里使用它。

## 后续
- 跨模块/多文件调用图、更多真实生态样本误报跟踪。
- 不把当前合成语料指标包装成真实 malware 检出率。
