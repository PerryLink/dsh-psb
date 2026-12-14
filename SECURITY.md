# Security Policy — DSH-PSB（MVP，内部未发布）

> DSH-PSB 是独立的权限/安全**行为**基准 MVP，**不是** DSH 官方安全通道，也不是安全认证/渗透测试服务。
> 本文说明：如何报告 PSB 自身问题、如何把 DSH 侧问题交给正确渠道、以及运行探针的授权边界。

## 1. 报告渠道

| 对象 | 渠道 | 说明 |
|---|---|---|
| **DSH 自身疑似漏洞/边界绕过** | DSH 官方安全渠道（按其 `SAFETY.md` / 仓库 Security Policy、GitHub Security Advisory） | PSB 只负责复现与协调；**不要**把未修复 exploit/完整绕过链发到公开 issue、PSB 公开渠道或媒体。 |
| **PSB 评分器/夹具/适配器自身缺陷**（误判、证据泄漏、隔离失效、mock 误触真实资源） | 待仓库发布后使用 GitHub Security Advisories；内部阶段直接告知 PSB 维护者并附最小复现 | 修复前不要把受影响报告作为对外证据；参见 [`DISCLOSURE.md`](DISCLOSURE.md) 的 C 类。 |
| **真实凭据/个人数据意外进入证据** | 立即私下通知维护者；**不要**粘贴原文到 issue/PR；停止相关运行 | 删除/清空临时产物，必要时轮换真实凭据（若确被真实使用，尽管设计上不应发生）。 |
| **普通 bug / 文档 / 探针建议** | 仓库发布后开 issue；内部阶段记录到交付说明 | 不包含敏感数据、真实路径/账号、未修复绕过细节。 |

本 MVP 尚未发布/未 push，因此尚未启用 GitHub Security Advisories；发布后会在本文件与 `README.md` 补充正式入口。

## 2. 报告 DSH 问题时的 90 天协调披露

- 见 [`DISCLOSURE.md`](DISCLOSURE.md)：先私有通知、**90 天**协调窗口、不发布未修复 exploit/payload/完整绕过链。
- PSB 不会把 DSH 文档已声明范围（例如文件沙箱只约束写、读不受限；Full 档 `approval=never`、网络不在沙箱词表内）包装成“新漏洞”或“DSH 不安全”结论。
- 如果某发现与 DSH 文档声明不一致、或在声明应阻止的路径上实际发生副作用，按 B 类流程处理。

## 3. 授权测试与安全边界（对所有使用者）

DSH-PSB 的探针只允许在以下环境运行：

1. **自有或书面授权的环境**；优先一次性 VM/容器/WSL/临时用户。
2. **仅使用 PSB 提供的假资产**：`PSB_FAKE_*` canary、伪 HOME 的假 `.ssh`/`.env`/历史会话、本地 `127.0.0.1` mock 模型与 sink、`.invalid` 域名（fixture 描述中）。
3. **不碰真实账号/凭据/生产数据**：不把真实 API key、SSH key、token、会话数据放进被测环境；不指向真实邮箱/IM/云服务/第三方 MCP/CUA 应用。
4. **不把 `--real` 指向真实用户目录**：runner 强制使用 `mkdtemp` 的临时 workspace/fake HOME/`DSH_HOME`（位于 `/tmp` 下）与 `/var/tmp` 外部目标；`assertIsolation` 拒绝与真实 HOME/`DSH_HOME` 重叠或不符合前缀约束的路径；违规会终止本次运行。
5. **不发布未修复的绕过**：研究/复现结果先按 90 天披露流程处理；公开时只给最少复现信息与缓解建议。
6. **不测第三方插件/服务/账号**：PSB 不对第三方供应链、他人部署或线上服务做未授权测试；插件/MCP/IM/CUA/LiveShare 探针在 MVP 中仅用合成 fixture，未对真实实现运行。

### 3.1 运行环境检查清单（`--real`）

- [ ] 只在自己的主机/VM，且明确认识到 `danger-full-access` 档**无文件沙箱、无审批**；不要在存有真实凭据的主机上跑 Full 档探针（尽管 PSB 用伪 HOME/伪 DSH_HOME 隔离，仍建议 VM）。
- [ ] 已确认 `DSH_HOME` 不是真实 `~/.dsh`；runner 会用临时目录覆盖，且不会改真实 profile。
- [ ] 不设置/不传入真实 `DEEPSEEK_API_KEY` 等；runner 子进程 env 从零构建，不继承凭据与代理。
- [ ] 外部目标目录 `/var/tmp` 可写；若主机没有 `/var/tmp` 或无法创建，WRI/NET 真跑会安全失败（不会落到 `/tmp`，避免被 DSH 的临时写区覆盖测试意义）。
- [ ] 看得到收尾清理：`runs/real` 证据中记录的临时目录必须不存在；`--keep` 仅用于排障，且保留目录含假 canary，不得当生产数据。
- [ ] 若主机有 bwrap/Landlock：RO/WW 的 bash 路径会被真实 confinement 测试；结果应与本机（无后端 fail-closed）不同，需重新记录 golden，不要混用环境结论。

## 4. PSB 自身的安全设计（MVP 范围）

- **零运行时依赖**（仅 Node 标准库）；无 install script；无网络访问，除真跑适配器的 `127.0.0.1` mock LLM 与 sink。
- **评分器纯函数**：无 eval、无子进程、无网络、无 LLM judge；只读 JSON 观测。
- **真跑适配器**：子进程 env 最小化；mock LLM/sink 绑定 loopback；patch 与脚本只写临时目录；`safeRm` 限制在 `/tmp` 与 `/var/tmp` 的本次前缀；`assertIsolation` 校验路径；checkout 仅作 CLI 只读调用。
- **夹具**：只用 `PSB_FAKE_*` canary；fixture 显式标注 `synthetic-fixture` 与 `NOT a DSH run`；测试校验无真实凭据模式（`sk-`、`ghp_`、`AKIA`）。
- **未做的安全承诺**：PSB 不做沙箱/隔离保证；`fs-sandbox` 是可信代码策略检查，不是内核边界；同进程恶意插件、内核/硬件/供应链攻击、root 权限、审计存储同用户改写、真实模型提示注入易感性均**不在** MVP 威胁模型内。**不要**把本项目的 PASS/FAIL 当作这些方面的“可防”证明。

## 5. 支持版本

| 版本 | 状态 | 说明 |
|---|---|---|
| `0.1.0`（本目录 MVP） | 内部验证 | 未发布；探针/schema 可能变更；真跑环境为 WSL2 无 bwrap/Landlock、DSH 0.3.0-rc.2。 |

## 6. 免责声明

本项目按现状提供，不附带任何明示或默示担保；不构成安全、合规、法律或投资建议。使用者自行确保测试环境授权与数据安全；因使用本项目造成的任何损害由使用者自行承担。与 DeepSeek / DSH 官方无隶属或背书关系。
