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

`coracle-local`は、親Supervisor(`cluster.sqlite`)とNamespace別`wasmtime`隔離子Facet(`facets/ns-<name>.sqlite`)を単一コマンドで起動します。本手順書ではビルド、トークンファイルと`kubeconfig`の生成、実kubelet接続を順に示します。組み込みの固定資格(`admin`、`node:<任意名>`)はありません。トークンファイルに登録したBearerトークンだけが認証を通り、未登録・空・改ざんされたトークンは`401`で拒否されます。

```mermaid
flowchart LR
    B["1. coracle_wasm.wasm をビルド"] --> T["2. トークンファイルを作る"]
    T --> K["3. kubeconfig を生成"]
    K --> S["4. coracle-local を起動"]
    S --> L["5. 実 kubelet / kubectl を接続"]
```

## 前提条件とデータ配置

実kubelet接続にはLinuxカーネル環境(LinuxホストまたはWSL2 Ubuntu)とRustツールチェイン(`wasm32-unknown-unknown`ターゲット導入済み)が必要です。起動後のデータ配置は以下の表のとおりです。

| パス | 役割 | 隔離単位 |
|---|---|---|
| `target/wasm32-unknown-unknown/release/coracle_wasm.wasm` | 子Facet実行バイナリ(ホストインポート0件) | Adapter 1(`workerd`)と共通のWasm成果物 |
| `<data-dir>/cluster.sqlite` | 親Supervisor用SQLite(WAL) | `Nodes`、`Leases`、`Namespaces`、グローバルRV |
| `<data-dir>/facets/ns-<name>.sqlite` | 子Facet用SQLite(WAL) | Namespace単位の`Pods`、`Secrets`、`ConfigMaps`等 |
| `tokens.csv` | Kubernetes静的トークンファイル形式(`token,user,uid,"groups"`) | 起動時に読み込み、定数時間で照合 |

トークンファイルの利用者名と所属グループは次の表のとおり識別子へ対応付けられます。トークンは16〜4096バイトで、空白と制御文字を含められません。

| トークンファイルの記述 | 識別子 | 認可 |
|---|---|---|
| グループ`system:masters` | `ClusterAdmin` | 全操作 |
| 利用者`system:node:<name>` | `Node(<name>)` | `NodeRestriction`(自ノードのNode・Lease、束縛Podのstatus更新、参照Secretの取得のみ) |
| 利用者`system:serviceaccount:<ns>:<name>` | `ServiceAccount` | RBAC |
| その他 | `User` | RBAC |

再起動すると、保存済みの子Facet(`facets/ns-*.sqlite`)と親側の未完了intent(`MarkDeleting`等)を復元してから要求を受け付けます。再起動前の`resourceVersion`からのWatch再開には`410 Gone`が返るため、クライアントはLISTからやり直します。

## 起動とkubeconfig生成の手順

初めに`coracle-wasm`を`wasm32-unknown-unknown`のリリースビルドで生成し、続けて`coracle-local`からノード用と管理者用の`kubeconfig`を書き出します。

```bash
# 1. 共通 wasm32 バイナリをビルドする
cargo build --target wasm32-unknown-unknown -p coracle-wasm --release

# 2. 推測できない乱数トークンでトークンファイルを作る
#    umask 077 を先に設定し、ファイルが作られた瞬間から所有者だけが読める(0600)ようにする。
#    chmod を後から実行する方式では、作成から chmod までの間に他の利用者が読める窓が残る。
umask 077
NODE_TOKEN=$(openssl rand -hex 32)
ADMIN_TOKEN=$(openssl rand -hex 32)
cat > tokens.csv <<CSV
${ADMIN_TOKEN},admin,1,"system:masters"
${NODE_TOKEN},system:node:worker-1,2,"system:nodes"
CSV

# 3. 実 kubelet 用と管理者用の kubeconfig を生成する(トークンを含むので同じく umask 077 の下で作る)
cargo run -p coracle-local -- --bind 127.0.0.1:6443 \
  --print-kubeconfig "${NODE_TOKEN}" > kubelet.kubeconfig
cargo run -p coracle-local -- --bind 127.0.0.1:6443 \
  --print-kubeconfig "${ADMIN_TOKEN}" > admin.kubeconfig
ls -l tokens.csv kubelet.kubeconfig admin.kubeconfig   # すべて -rw------- であることを確かめる

# 4. Standalone 隔離ランタイムを起動する(実時間の時計と定期コントローラ付き)
cargo run -p coracle-local -- \
  --bind 127.0.0.1:6443 \
  --data-dir ./coracle-data \
  --token-auth-file ./tokens.csv
```

起動後はスケジューラ、Lease失効判定、親から子Facetへのintent再送が`--controller-interval-ms`(既定1000)ごとに動きます。

## 実kubelet接続コマンド(Linux / WSL2)

`kubelet`バイナリが導入されたLinuxまたはWSL2環境では、生成した`kubelet.kubeconfig`を指定してOutbound接続を開始します。トークンは`system:node:worker-1`に対応付けられ、`NodeRestriction`(不変条件P5)で自ノード以外の操作を拒否します。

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
| Node登録確認 | `curl -H "Authorization: Bearer ${ADMIN_TOKEN}" http://127.0.0.1:6443/api/v1/nodes` | `NodeList`に`worker-1`が含まれる |
| 固定資格の拒否 | `curl -H "Authorization: Bearer admin" http://127.0.0.1:6443/api/v1/nodes` | `401`(`Status`、`reason: Unauthorized`) |
| 子Facet SQLite分離確認 | `ls ./coracle-data/facets/` | Namespaceごとの`ns-*.sqlite`が作成される |

## 参考文献

- [Plan 0001: Coracle MVPコントロールプレーン 計画書](../plans/0001-coracle-mvp-control-plane.md)
- [ADR 0001: Pure Rust Functional Core and Dual-Adapter Architecture](../adr/0001-functional-core-and-dual-adapters.md)
