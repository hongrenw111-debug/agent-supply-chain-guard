# Agent Supply Chain Guard 实施计划

## Goal
交付一个本地优先、默认只读、无需上传源码的 AI Coding Agent 供应链安全扫描器，覆盖 Skill、MCP 配置与 VS Code 扩展；提供 CLI、JSON/HTML 报告和 CI 门禁。

## Current Phase
Phase 4 — 首版交付与后续真实语料评估

## Next Step
扩大真实语料评估，按误报证据迭代 AST 与权限差距分析。

## Scope
- 输入：本地目录；首版支持 `SKILL.md`、MCP JSON、常见脚本/依赖清单及 VS Code 扩展清单。
- 输出：终端摘要、稳定 JSON、离线单文件 HTML。
- 默认只读：不执行被扫描代码、不联网、不读取目标外的密钥文件。
- 首版是静态检测与权限审计，不承诺沙箱、恶意软件鉴定或零误报。

## Architecture Gate
- `inventory`：`discover(target) -> Iterable[Artifact]`，识别资产并返回稳定路径/类型；解析失败转为诊断，不中止整批。
- `analysis`：`analyze(inventory, policy) -> AnalysisResult`，统一运行规则与权限差距分析；规则只依赖归一化资产，不直接操作 CLI 或报告。
- `reporting`：`render(result, format) -> Report`，生成 JSON/HTML/终端结果；JSON 含 schema 版本，证据默认脱敏并限制长度。
- `cli`：`scan PATH [--format terminal|json|html] [--output PATH] [--fail-on SEVERITY]`，组合以上模块，不包含检测逻辑。
- 依赖方向：`cli -> inventory/analysis/reporting`；`reporting` 只消费结果；禁止反向依赖和跨模块私有导入。
- 接口不变量：确定性排序；相对路径；相同输入产生相同 findings；单个坏文件不导致无报告；退出码 `0=未达阈值，1=达到阈值，2=使用/扫描错误`。
- 测试只经公开接口；用 import-linter 或等价规则执行模块约束，并验证故意深导入会失败。
- 首个接口冻结点：上述 `discover/analyze/render/scan`；内部规则实现可自由调整。

## Phases
### Phase 0 — 需求冻结与架构确认
**Status:** complete
- [x] 确认 MVP 范围、公开接口、严重级别和退出码。
- [x] 建立 ADR、模块约定与威胁模型。
- [x] 定义不少于 30 个良性/恶意/边界 fixture；样本只含无实际凭据、无可用恶意 payload 的合成内容。

### Phase 1 — 可运行的 Skill 扫描 MVP
**Status:** complete
- [x] 初始化 Python 项目、独立 venv、pytest/ruff/mypy 与统一 `check` 命令。
- [x] 实现目标发现、Skill frontmatter/正文/脚本/依赖清单归一化。
- [x] 首批规则：凭据访问、shell/动态执行、下载后执行、网络外发、混淆、持久化、未固定依赖、提示词注入迹象。
- [x] 输出 terminal + JSON，支持 `--fail-on`。
- [x] 验收：合成恶意样本召回率 ≥90%，良性样本误报率 ≤10%；所有高危 finding 有人工复核证据。

### Phase 2 — MCP 与权限审计
**Status:** complete（首版）
- [x] 解析 MCP 配置、命令、环境变量键名；密钥值不进入报告。
- [x] 建立能力标签：filesystem/process/network/credentials/persistence/prompt。
- [x] 对已知敏感能力给出最小权限建议。
- [x] 加入 VS Code `package.json` 的 activation events 与 scripts 风险检查。
- [x] MCP 工具显式权限声明与函数内网络/进程行为的差距推断。
- [x] 后续：同文件跨函数/类方法双向调用与污点传播（2026-12-04 已落地；跨文件多模块调用图留作下一阶段）。

### Phase 3 — HTML 报告与 CI
**Status:** complete
- [x] 离线 HTML：摘要、严重级别过滤、文件定位、证据、修复建议、扫描元数据。
- [x] GitHub Action：上传 JSON/HTML artifact，按阈值阻断。
- [x] SARIF 仅在有明确消费者时增加，不扩大首版范围。
- [x] 验收：Action 对恶意 fixture 失败、对良性 fixture 通过；HTML 断网可用且不泄露秘密值。

### Phase 4 — 真实验证与发布
**Status:** complete
- [x] 对自有的非敏感测试副本做只读扫描，人工抽查全部 HIGH/CRITICAL 与抽样 MEDIUM。
- [x] 做二进制、大文件、坏编码和确定性排序测试；路径/符号链接防护由实现约束覆盖。
- [x] 后续：补充权限错误、Ctrl-C 自动化测试（2026-12-04 补齐 `test_robustness.py`）。
- [x] SARIF 2.1.0 输出与 6 仓库真实语料误报评估（2026-12-04 落地 `render_sarif`、`docs/measurements-2026-12-04.md` 及 11 项对抗加固，93/93 绿）。
- [x] 发布 README、规则文档、限制说明、示例报告与演示命令。
- [x] 运行完整测试、lint、类型、构建、模块边界检查及 CLI 端到端验证。
- [x] 形成作品集材料：问题背景、架构图、检测数据、真实案例、局限与后续路线。

## Quality Targets
- 全部规则有正/负测试与人工可读解释；规则 ID 和 JSON schema 向后兼容。
- 不将正则命中直接等同于恶意；最终 verdict 区分证据、推断和未知。
- 默认限制文件体积与扫描深度，不跟随目录逃逸的符号链接。
- Windows 为一等支持平台，CI 同时覆盖 Windows 与 Linux。
- 不接入云端 LLM 作为首版必需依赖；后续语义审查只能是可选增强。

## Milestones
- M1（3–5 天）：Skill CLI + JSON + 测试样本库。
- M2（7–10 天）：MCP/扩展权限审计 + HTML。
- M3（约 2 周）：CI、真实样本复核、完整发布材料。

## Errors Encountered
| Error | Attempt | Resolution |
|---|---|---|
| `python -m venv` 未生成解释器 | 1 | 改用 `py -3.12` 显式创建 venv |

## Decisions Made
- 项目位于独立仓库根目录 `agent-supply-chain-guard/`。
- 复用 `skill-inspector` 的审查语义，但新项目提供可重复执行的确定性扫描，不依赖 Agent 在线判断。
- 首版选择 Python，便于复用 SkillSpector 生态与本地安全工具链。
