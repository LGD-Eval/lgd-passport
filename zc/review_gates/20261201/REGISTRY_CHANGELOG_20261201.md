# registry changelog

| version | date | change |
|---|---|---|
| 1.0.0 | 2026-12-01 | 首次公开：24 件逐门布尔 + A/B/C/D 分级 + missing_self/missing_outside；判据未改，读数取当日判器实跑 |

规则：判据或读数变 → `version` 加一，并在上表追加一行；旧版本文件不覆盖（URL 里带日期）。
分数可被 `verify_registry.py` 独立复算：改任何一格 `gates`、`score`、`tier`、`gate_pass`、`totals`，
复算器立刻判红——不是「看起来对」，是「改了就报」。
