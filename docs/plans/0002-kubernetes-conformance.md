---
title: Kubernetes公式Conformance段階導入 計画書
status: draft
updated: 2026-12-23
sources:
  - docs/plans/0001-coracle-mvp-control-plane.md
  - docs/adr/0002-formal-verification-stack.md
  - docs/adr/0004-node-incarnation-readiness-and-unserved-apis.md
---

# Kubernetes公式Conformance段階導入 計画書

Kubernetes公式のConformanceテストをCoracleへ段階的に導入し、通る項目と落ちる項目を実測で追えるようにするための計画を定める文書。

[toc]

## 段階

| 段階 | 対象 | 状態 |
|---|---|---|
| Phase 1 | 公式`e2e.test`のAPI適合サブセットを`coracle-local`へ実行し、結果をベースラインとして記録する | 着手 |
| Phase 2 | 実kubeletをつないだクラスタでの実行と、CIでの定常実行 | 未着手 |
| Phase 3 | `hydrophone`によるConformance全件の実行 | 未着手 |
