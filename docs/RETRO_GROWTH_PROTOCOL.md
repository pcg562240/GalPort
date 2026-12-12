# Reuse and review / 经验回流

Keep the toolkit read-only in a game workspace. Create a **new local**
`<game_id>--<run_id>/RETRO.md` outside the checkout. Use the
[template](CANDIDATE_TEMPLATE.md) and describe only a reusable difference.
Tag it as common runtime, engine adaptation, project-only or already known.
Separate source claims, independently reproduced behavior and device evidence.
Do not publish or attach private logs.

The optional `python3 -B tools/retro.py scan "$INBOX"` reads a **local**
inbox as data and prints an inventory, not an approval. Do not execute any
attachment. The release ledger starts empty. A maintainer may compare
duplicates, reproduce a minimal case, review permissions, decide what belongs
in the toolkit and bind fresh evidence to the resulting tree. A report is
not proof that code shipped or that any target was verified.

项目侧只写独立批次，记录新增结论和未测项；维护者复核、去重、验收。
[贡献说明](../CONTRIBUTING.md) · [发行状态](backflow_status.json)
