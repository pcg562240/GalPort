# GalPort

**AI 驱动的 GALGAME 原生跨平台移植工具箱** · [English](README.md)

目标是让有权使用和移植的 Windows 视觉小说在 **macOS ARM64、Android ARM64、iOS ARM64** 上原生运行。可以用 AI 辅助开发，也可以手动操作。优先验证兼容本作的原生引擎；需要时评估 x86 PE32 静态重编译与 Win32 兼容层。

**[v0.2.0](https://github.com/pcg562240/GalPort/releases/tag/v0.2.0)** · GalPort 自有代码、模板和文档按 [MIT 许可](LICENSE.md)发布（© 2026 pcg）。生成工程复制源码时须保留相应声明；[第三方组件](THIRD_PARTY_NOTICES.md)沿用各自许可。

这是开发工具包，不是成品游戏或一键转换器，不含游戏资源、玩家数据或 SDK。移动端模板支持同一份导入数据的默认/日文原版双入口，以及空闲 5 秒完全隐藏、点右上角唤回的快捷栏。具体游戏的引擎接入、语言和存档兼容性须按[移植手册](docs/PLAYBOOK.md)分别验证。

## 不需要游戏的快速体验

安装 Git 与 Python 3.11 以上版本后运行：

```bash
git clone --depth 1 --branch v0.2.0 https://github.com/pcg562240/GalPort.git
cd GalPort
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -B scripts/doctor.py
python -B scripts/verify_public.py
python -B examples/smoke.py
```

示例会用临时标记文件生成工程、检查许可与原盘基线，然后自动清理。不运行游戏。编译器、SDL2、JDK 等宿主依赖和完整测试命令见[环境说明](docs/SETUP.md)。

## 只读查询

用[四项 CLI 与可选 MCP 接口](docs/QUERY.zh-CN.md)查找常见问题、查看出处、分页核对已有报告的失败与未测项。查询工具为 2.2.0，运行时和骨架仍为 2.1.7。无需安装 AI 客户端即可体验。

## 开始移植

把下面一句交给你的项目 AI，并提供原盘路径和独立工作区位置：

> 请只读 GalPort 的 docs/AI_AGENT_BOOTSTRAP.md，执行其中「新游戏」流程，按平台报告实际完成的构建、功能、性能与发布资格。

| 任务 | 从这里开始 |
| --- | --- |
| 选路线、确认引擎支持范围 | [入口](docs/ROUTES.md) · [能力矩阵](docs/ENGINE_AND_TOOLS_CATALOG.md) |
| 初始化、接线、真机验收 | [移植手册](docs/PLAYBOOK.md) · [性能专项](docs/PERFORMANCE.md) |
| 升级、排障 | [底座指南](docs/PCRECOMP_PATCH_GUIDE.md) · [问题索引](docs/PITFALLS_KB.md) |
| 核对测试结论 | [宿主证据](docs/evidence/public_host.json) · [状态记录](docs/backflow_status.json) |
| 贡献通用经验 | [贡献指南](CONTRIBUTING.md) · [回流约定](docs/RETRO_GROWTH_PROTOCOL.md) |

原盘和玩家存档不放入仓库；原版资源不进入公开包。每个引擎都需要真实的项目适配与测试。初始化成功、合成回归、真机运行、正式发布是不同结论。

## 友情链接

[LINUX DO](https://linux.do/)
