---
title: Standalone隔離ランタイム 実kubelet接続 手順書
status: current
updated: 2026-12-13
sources:
  - docs/plans/0001-coracle-mvp-control-plane.md
  - docs/adr/0001-functional-core-and-dual-adapters.md
---

# Standalone隔離ランタイム 実kubelet接続 手順書

Adapter 2(`coracle-local`)をLinuxまたはWSL2上で起動し、`coracle_wasm.wasm`隔離子Facetと独立SQLiteファイル群に対して実kubeletおよび`kubectl`を接続するための手順を示す文書。

[toc]

## 結論(実行の全体像)

`coracle-local`は、親Supervisor(`cluster.sqlite`)とNamespace別`wasmtime`隔離子Facet(`facets/ns-<name>.sqlite`)を単一コマンドで起動します。本手順書ではビルド、`kubeconfig`生成、実kubelet接続の3段階を順に示します。

```mermaid
flowchart LR
    B["1. coracle_wasm.wasm をビルド"] --> K["2. kubeconfig を生成"]
    K --> S["3. coracle-local を起動"]
    S --> L["4. 実 kubelet / kubectl を接続"]
```

## 前提条件とデータ配置

実kubelet接続にはLinuxカーネル環境(LinuxホストまたはWSL2 Ubuntu)とRustツールチェイン(`wasm32-unknown-unknown`ターゲット導入済み)が必要です。起動後のデータ配置は以下の表のとおりです。

| パス | 役割 | 隔離単位 |
|---|---|---|
| `target/wasm32-unknown-unknown/release/coracle_wasm.wasm` | 子Facet実行バイナリ(ホストインポート0件) | Adapter 1(`workerd`)と共通のWasm成果物 |
| `<data-dir>/cluster.sqlite` | 親Supervisor用SQLite(WAL) | `Nodes`、`Leases`、`Namespaces`、グローバルRV |
| `<data-dir>/facets/ns-<name>.sqlite` | 子Facet用SQLite(WAL) | Namespace単位の`Pods`、`Secrets`、`ConfigMaps`等 |

## 起動とkubeconfig生成の手順

初めに`coracle-wasm`を`wasm32-unknown-unknown`のリリースビルドで生成し、続けて`coracle-local`からノード用と管理者用の`kubeconfig`を書き出します。

```bash
# 1. 共通 wasm32 バイナリをビルドする
cargo build --target wasm32-unknown-unknown -p coracle-wasm --release

# 2. 実 kubelet 用の kubeconfig を生成する
cargo run -p coracle-local -- \
  --bind 127.0.0.1:6443 \
  --print-kubeconfig node:worker-1 > kubelet.kubeconfig

# 3. 管理者用の kubeconfig を生成する
cargo run -p coracle-local -- \
  --bind 127.0.0.1:6443 \
  --print-kubeconfig admin > admin.kubeconfig

# 4. Standalone 隔離ランタイムを起動する
cargo run -p coracle-local -- \
  --bind 127.0.0.1:6443 \
  --data-dir ./coracle-data
```

## 実kubelet接続コマンド(Linux / WSL2)

`kubelet`バイナリが導入されたLinuxまたはWSL2環境では、生成した`kubelet.kubeconfig`を指定してOutbound接続を開始します。認証トークンには`node:<ノード名>`を割り当て、`NodeRestriction`(不変条件P5)で自ノード以外の操作を拒否する構成です。

```bash
sudo kubelet \
  --kubeconfig=./kubelet.kubeconfig \
  --hostname-override=worker-1 \
  --register-node=true \
  --node-status-update-frequency=10s \
  --fail-swap-on=false
```

| 確認項目 | 確認コマンド | 期待結果 |
|---|---|---|
| ヘルスチェック | `curl -s http://127.0.0.1:6443/healthz` | `ok`が返る |
| Node登録確認 | `curl -H "Authorization: Bearer admin" http://127.0.0.1:6443/api/v1/nodes` | `worker-1`が登録されている |
| 子Facet SQLite分離確認 | `ls ./coracle-data/facets/` | Namespaceごとの`ns-*.sqlite`が作成される |

## 参考文献

- [Plan 0001: Coracle MVPコントロールプレーン 計画書](../plans/0001-coracle-mvp-control-plane.md)
- [ADR 0001: Pure Rust Functional Core and Dual-Adapter Architecture](../adr/0001-functional-core-and-dual-adapters.md)
