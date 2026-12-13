# 只读查询 2.2.0

[English / 完整命令及客户端配置](QUERY.md) · [公开版问题索引](PITFALLS_KB.md)

GalPort 公开版 **0.2.0** 包含查询工具 **2.2.0**，运行时和骨架仍为 **2.1.7**。查询是可选功能，不替代移植和验收。CLI 不依赖 AI 或 MCP。

在仓库根目录用合成输入体验（Python 3.11+，支持 POSIX 文件访问的系统）：

```bash
OUT=$(mktemp -d)
OUT=$(cd "$OUT" && pwd -P)
P="$OUT/demo"
python3 -B -m query.tests.prepare_sample "$P"
python3 -B -m query.cli "$P" project_get
python3 -B -m query.cli "$P" kb_search '{"query":"转场","limit":3}'
```

1. `project_get` 核对工程、基线和版本，取得 `scope.snapshot` 及报告 `object_id`。
2. `kb_search` 支持关键词和精确编号（如 PIT-008），覆盖 16 条公开问题和 3 张合成案例卡。用命中结果的 `object_id` 调用 `kb_get` 查看段落和出处。
3. `evidence_get` 用报告 ID 查询。默认摘要保留异常，`fold` 逐项列出，`full` 给出允许展示的完整字段。用 `page.next_cursor` 接续同一查询，不能拼接不同工程、快照或视图。
4. 示例的第一份报告故意包含两项 FAIL、三项 NOT_RUN。成功读取不等于通过；反例按预期捕获 MISMATCH 也可能是测试 PASS。原发布声明、当前可用性和工具调用结果是不同的事实。

接入自己的报告时，在仓库外用独立、无符号链接的目录准备 `manifest.json` 和 `reports/<key>.json`。参照示例更新工程身份、基线、精确文件 SHA-256 和历史标志；版别必须是 `public`。不得传入游戏目录、存档、原始日志、签名文件或密钥。输入变化后重新登记、确认快照、更新 ID 并重连。公开知识集不会自动脱敏用户输入。

[四项查询的完整示例、清单字段和 stdio 配置](QUERY.md) 可直接对照运行。MCP 依赖单独安装，不进入游戏包。客户端可能将结果转交模型，请仅使用允许分享的数据。该接口不会自动编译、安装、运行游戏、采集性能或批准发布。
