# Agent Supply Chain Guard

本地优先的 AI Agent 资产静态安全扫描器。扫描 Skill、MCP 配置、VS Code 扩展目录和 `.vsix` 安装包，输出可复核的证据、权限风险提示与 CI 门禁结果。

## 安装与使用

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\ascg.exe scan path\to\skill --fail-on HIGH
.venv\Scripts\ascg.exe scan path\to\project --format json --output report.json
.venv\Scripts\ascg.exe scan path\to\project --format html --output report.html
.venv\Scripts\ascg.exe scan path\to\project --format sarif --output report.sarif
.venv\Scripts\ascg.exe scan path\to\extension.vsix --fail-on HIGH
.venv\Scripts\ascg.exe audit-agents --fail-on CRITICAL
```

`.vsix` 在内存中读取，不解压到磁盘。含 `..`、绝对路径或盘符的条目一律跳过；依赖目录、二进制和超过 1 MB 的文件按目录规则处理。

退出码：`0` 未达到阈值，`1` 达到阈值，`2` 使用或扫描错误，`130` 收到中断信号（Ctrl-C）。

JSON 报告带 `summary` 字段，按文件归因结果，包含 `flagged_files`、`clean_files`、`findings_by_file` 和 `foreign_rule_hits`。其中的标记文件数与退出码无关，退出码只看严重级别阈值。

测量本地语料：

```powershell
.venv\Scripts\python.exe scripts\measure_corpus.py src tests path\to\another\repo --markdown report.md
```

## 当前规则

| ID | 检测内容 | 默认级别 |
|---|---|---|
| ASCG001 | 凭据或秘密访问 | HIGH |
| ASCG002 | 动态代码执行 | HIGH |
| ASCG003 | 外部网络访问 | MEDIUM |
| ASCG004 | 下载并执行链 | CRITICAL |
| ASCG005 | 混淆 payload | HIGH |
| ASCG006 | 未固定依赖 | MEDIUM |
| ASCG007 | 提示词边界覆盖 | HIGH |
| ASCG008 | 持久化机制 | HIGH |
| ASCG009 | 编码 Agent trace 或私密配置目录访问 | HIGH |
| ASCG010 | Agent trace 读取后经网络外泄链 | CRITICAL |
| ASCG101/102 | MCP 凭据与进程权限 | HIGH/MEDIUM |
| ASCG103 | MCP 工具行为超出声明权限 | HIGH |
| ASCG201/202 | 扩展泛化激活（`*` / `onStartupFinished`）与安装脚本 | MEDIUM/HIGH |
| ASCG203 | 启动激活扩展同时具备出站网络或 Agent trace 访问 | HIGH |

## 安全边界

- 不执行被扫描代码，不要求联网，不读取目标外文件；`audit-agents` 仅扫描显式白名单目录。
- 默认跳过依赖目录（`.venv*`、`site-packages`、`node_modules`、缓存目录）、二进制文件和超过 1 MB 的文件；单项错误转为诊断。
- JavaScript/TypeScript 先剥离注释与字符串再匹配，因此文档里提到的 `eval` 不算调用。
- 证据脱敏且最长 240 字符。MCP 凭据仅输出键级证据，不复制原始配置。
- 静态命中不等于恶意；网络、shell 等能力可能合理，需要结合用途复核。
- 当前不是跨模块全过程数据流引擎，不承诺检测所有恶意行为。

## 开发

```powershell
.venv\Scripts\python.exe scripts/check.py
```

公开接口与依赖规则见 `docs/architecture.md`。CI 在 Windows 和 Linux 执行完整检查，并上传 JSON/HTML/SARIF 报告。

## License

本项目采用 **PolyForm Noncommercial License 1.0.0**（SPDX: `PolyForm-Noncommercial-1.0.0`）许可，详见 [LICENSE](LICENSE)。

- **免费非商业使用**：个人学习、学术科研与非商业用途免费使用、修改与分发（须保留版权声明与本协议条款）。
- **商业用途须获书面授权**：任何商业化用途（包括但不限于商业产品集成、SaaS 托管、付费应用商店或 Skill 市场上架转售、为商业优势提供服务等）均**必须事先取得作者书面商业许可**。
- 商业授权联系：`hongrenw111@gmail.com`
- Required Notice: `Copyright 2026 hongrenw111-debug (https://github.com/hongrenw111-debug)`
