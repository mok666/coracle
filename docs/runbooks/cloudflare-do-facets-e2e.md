---
title: Cloudflare DO/Facets アダプタ workerd E2E 手順書
status: current
updated: 2026-12-23
sources:
  - docs/plans/0001-coracle-mvp-control-plane.md
  - docs/adr/0001-functional-core-and-dual-adapters.md
  - docs/adr/0003-cloudflare-effect-journal-and-on-demand-alarm.md
  - adapters/cloudflare/wrangler.jsonc
  - crates/coracle-local/tests/dual_adapter.rs
  - .github/workflows/ci.yml
---

# Cloudflare DO/Facets アダプタ workerd E2E 手順書

Adapter 1(`adapters/cloudflare`)を手元の `workerd`(`wrangler dev`)で動かし、alarm の規約テスト、Scenario 1〜5 と Red Team の E2E、Scenario 6(2 アダプタ等価性)を流すための手順を示す文書。

[toc]

## 結論(実行の全体像)

Adapter 1 は、Adapter 2 と同じ `coracle_wasm.wasm` を Worker に同梱し、親 Cluster DO(`ClusterSupervisor`)と Namespace ごとの子 Facet(`ctx.facets` の `NamespaceFacet`)で動きます。CI の `cloudflare` ジョブは次の順で同じことを流します。手元でも同じ順で再現できます。

```mermaid
flowchart LR
    W["1. coracle_wasm.wasm をビルドして build/ へ"] --> C["2. typecheck・lint・単体テスト"]
    C --> A["3. workerd の alarm 規約テスト"]
    A --> D["4. wrangler dev --env e2e を立てる"]
    D --> E["5. dual_adapter: workerd E2E と Scenario 6"]
```

## 前提条件

| 物 | 版 | 用途 |
|---|---|---|
| Node.js | 24 | `wrangler`、`vitest`、`tsc`、Biome |
| Rust stable と `wasm32-unknown-unknown` | `rust-version` 1.89 以上 | `coracle-wasm` と `coracle-local`(Scenario 6 の Adapter 2 側) |
| `wrangler` | `package-lock.json` の版(4.173) | `workerd` の起動。Cloudflare のアカウントは要らない |

Windows では既定の GNU ツールチェインだと `rusqlite` が通りません。wasm のビルドと手順 5 の `cargo test` の両方を MSVC のツールチェインで回します。いちばん簡単なのは、作業ツリーで一度だけ次を打って、この作業ツリーの既定を MSVC にすることです。

```powershell
rustup override set stable-x86_64-pc-windows-msvc
```

override を使わない場合は、`npm run build:wasm` に環境変数 `CORACLE_CARGO_TOOLCHAIN=stable-x86_64-pc-windows-msvc` を渡し、手順 5 では `cargo +stable-x86_64-pc-windows-msvc test …` と打ちます。

## 手順

### 1. 依存の導入と wasm のビルド

```bash
cd adapters/cloudflare
npm ci
npm run build:wasm   # cargo build --target wasm32-unknown-unknown -p coracle-wasm --release
```

`build/coracle_wasm.wasm` は Adapter 2 が `wasmtime` に読ませる物と同じバイナリです。Worker はこれを `import` で同梱し、親の評価(`coracle_parent_eval`)と子の検証(`coracle_eval`)の両方に使います。

### 2. 静的検査と単体テスト

```bash
npm run typecheck
npm run lint
npm test             # Node 上で guest の ABI を確かめる
```

### 3. workerd の alarm 規約テスト

```bash
npm run test:workers  # @cloudflare/vitest-plugin(workerd)で test/workers を流す
```

ここで確かめる規約は次の 4 件です。

| テスト | 確かめること |
|---|---|
| (1) | 何も残っていないクラスタでは alarm を張らない(空の再セットをしない) |
| (2) | Lease を更新するたびに期限が後ろへ動き、更新が止まると alarm が Node を NotReady にして、そのあと解除される。期限切れから alarm までの間に要求が来ても alarm は外れない |
| (3a) | abort 中の Facet への削除の意図が、alarm の再起動と再送で収束し、alarm が解除される |
| (3b) | 分断した Facet への書き込みが outbox に残り、backoff で再送され、分断が解けると届いて alarm が解除される |

### 4. wrangler dev を立てる

```bash
npm run dev:e2e       # wrangler dev --env e2e --ip 127.0.0.1 --port 8787
```

`--env e2e` は試験用の固定トークンと、障害注入の管理 API を開く鍵を `vars` に持ちます。本番の環境には置きません。

| 変数 | 中身 |
|---|---|
| `CORACLE_TOKENS` | Kubernetes の static token file と同じ形。`admin`(`system:masters`)、`system:node:node-1`、`system:node:node-2`、`alice` |
| `CORACLE_ROLE_BINDINGS` | `alice` に `default` の ConfigMap の Get/List/Watch だけを許す |
| `CORACLE_ADMIN_TOKEN` | 管理 API の鍵。無ければ管理 API は閉じる |

### 5. workerd E2E と Scenario 6

```bash
cd ../..
CORACLE_WORKERD_URL=http://127.0.0.1:8787 \
  cargo test -p coracle-local --test dual_adapter -- --nocapture --test-threads 1
```

`wrangler dev` の準備ができたかは、`curl -fsS http://127.0.0.1:8787/healthz` が 200 で `ok` を返すかで見ます。

| テスト | 中身 |
|---|---|
| `workerd_scenarios_1_to_5_red_team_and_facet_faults` | workerd だけで Scenario 1〜5、Red Team、Facet の abort と再起動、親の再起動、Namespace の連鎖削除を流し、各段の期待値を確かめる |
| `scenario_6_dual_adapter_equivalence` | 同じ台本を workerd と Standalone(`wasmtime`)で流し、状態コード、応答の本文、Watch のフレームが一字一句同じであること、書き込みの `resourceVersion` が厳格に増えることを確かめる |

通ると `Scenario 6: 104 steps identical on workerd (Cloudflare DO/Facets) and standalone (wasmtime); 24 writes, final RV 36` が出ます。`CORACLE_WORKERD_URL` が無いと 2 件とも通知を出して飛ばします。

## 試験用の管理 API

`/_coracle/admin/` は `x-coracle-admin` ヘッダが `CORACLE_ADMIN_TOKEN` と合うときだけ開きます(定数時間で比べます)。同じ鍵を示した要求だけが `x-coracle-cluster` ヘッダで DO の名前を選べるので、テストごとに別のクラスタを使えます。

| 口 | 働き |
|---|---|
| `POST config` | `controllers`(`auto` か `manual`)と手動時計 `clock_ms` を決める |
| `POST clock/advance?ms=` | 手動時計を進める。alarm は張り直さない |
| `POST tick` / `POST alarm` / `POST flush` | controllers を回す / alarm の処理を今流す / outbox を今すぐ全部配る |
| `POST restart` | 親のメモリ上のランタイムを捨てる。次の要求で SQLite から復元する |
| `GET state` | RV、outbox と未完了の意図の数、Facet の生死、alarm、次の期限 |
| `POST facets/{ns}/abort`、`recover` | `ctx.facets.abort()` と、そのあとの再起動 |
| `POST facets/{ns}/partition?on=` | 親から Facet への配送を止める・戻す |
| `POST facets/{ns}/stall?on=` | 親から Facet への RPC を、失敗させずに止めたままにする・放す |
| `GET facets/{ns}/stats`、`rows` | Facet の起動時刻と評価の回数、SQLite の行 |

`controllers` が `manual` のときは、親は台本が `tick` を呼ぶまで Lease の失効もスケジューリングも進めません。Scenario 6 はこの形で 2 アダプタを同じ歩調で進めます。

## 既知の差分と残り

| 項目 | 状況 |
|---|---|
| 実エッジでの実 kubelet E2E | 未実施(Phase 2b)。CI は手元の `workerd` までで、実 kubelet の E2E は Adapter 2 の `kubelet-e2e` ジョブで流している |
| Pod の `binding` サブリソース | 両アダプタとも無い。スケジューラが中で bind する |
| Pod 削除の猶予期限による alarm | core に猶予期限の概念が無いので、alarm の期限は Lease、未完了の意図、outbox の 3 つから求める。Phase 2b で足す |
| WebSocket の Watch の定期 bookmark | 購読している種別と Namespace に書き込みがあり、前に RV を送ってから 30 秒以上たっていれば出す(ADR 0003)。範囲外の書き込みだけのときや、書き込みが無い間は出さない。Chunked の Watch は 30 秒ごとに出す |
| 旧版へ戻したときの CSINode の注釈 | Phase 2a より前の版は `metadata.annotations` を保存せず、更新で消す。次の節の手順で控える |

## 旧版へ戻すときの CSINode 注釈の保全

Worker を Phase 2a より前の版へ戻す前に、[Standalone の手順書](standalone-kubelet-e2e.md#旧版へ戻すときのcsinode注釈の保全)と同じスクリプトで注釈を控えます。手順と規則は同じで、違うのは接続先と認証だけです。

```bash
export CORACLE_SERVER=https://<Worker のホスト名>
unset CORACLE_CA_FILE                   # 公開の証明書なので、システムの CA で検証する
export ADMIN_TOKEN                      # CORACLE_TOKENS に登録した system:masters のトークン
BACKUP=csinode-annotations.$(date +%Y%m%d-%H%M%S).json

# kubelet を止めてから控える。「BACKUP OK」が出なければ、旧版をデプロイしない
hack/csinode-annotations.sh backup "$BACKUP" && echo "BACKUP OK"

# 新しい版をデプロイし直した後、kubelet を起動する前に書き戻し、もう一度実行して確かめる
hack/csinode-annotations.sh restore "$BACKUP" && echo "RESTORE OK"
hack/csinode-annotations.sh restore "$BACKUP" && echo "VERIFIED"
```

`ADMIN_TOKEN` に入れるのは Kubernetes API の管理者トークンです。試験用の管理 API の鍵 `CORACLE_ADMIN_TOKEN` とは別の物です。Standalone の `coracle-data/tls/ca.crt` は Cloudflare 側には無いので指定しません。

## トラブルシュート

| 症状 | 見る所 |
|---|---|
| `wrangler dev` が `.wrangler/state` を消せない | 前の `wrangler dev` か `workerd` が残っている。止めてから消す |
| dual_adapter の最初の管理 API が 404 になる | `--env e2e` を付けずに立てた。`CORACLE_ADMIN_TOKEN` が無いので管理 API が閉じている(存在しない口と同じ 404 を返す) |
| Scenario 6 で差が出る | 差のあった段の番号と両方の本文が出る。片方だけに入った振る舞いは、`coracle-api` か `coracle-core` に移す(TS 殻に K8s の振る舞いを書かない) |
