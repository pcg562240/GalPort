# Contributing / 参与方式

Use [Issues](https://github.com/pcg562240/GalPort/issues) for reproducible
reports and pull requests for focused changes. Submit only original material
you can contribute under the [MIT license](LICENSE.md). Keep all applicable
third-party notices intact. Never post private material, even in a draft.

- Start with a [minimal report](docs/CANDIDATE_TEMPLATE.md). Compare existing
  [cases](docs/ROUTES.md) and describe what is new, including failed attempts.
- Prefer a one-purpose change and a synthetic regression that fails before
  and passes after. Identify platform, exact version, affected capability,
  fallback and evidence limits. Report only files you have permission to share.
- Check an unmodified release with `python3 -B scripts/verify_public.py`.
  A changed tree should fail the release inventory. For changes, run the
  relevant unit tests and `python3 -B tools/retro.py check`. Only maintainers
  regenerate proofs and run final acceptance on new snapshots.
- Never include game executables, assets, saves, proprietary traces, signing
  materials, personal paths or device identifiers. Use generated examples.

请用合成输入复现问题。通过 Issues 提交脱敏的最小示例，或用 PR 提交你有权按 MIT 授权的改动。
保留第三方声明。原始资料与证据留在本地，不公开游戏文件、日志、存档或个人标识。
