# ADR 0005: vCluster を既定にし、地域ごとにクラスタを作る

- **Status**: Proposed(実装は Phase 2b 以降)
- **Date**: 2026-12-23
- **Deciders**: `@mok666`
- **Related**: [Plan 0001](../plans/0001-coracle-mvp-control-plane.md)、[ADR 0001](0001-functional-core-and-dual-adapters.md)、[ADR 0003](0003-cloudflare-effect-journal-and-on-demand-alarm.md)、[ADR 0004](0004-node-incarnation-readiness-and-unserved-apis.md)

## Context

Durable Object(DO)は 1 つの実体が 1 か所で動き、書き込みを直列に処理します。クラスタを 1 つの DO に収める今の設計では、DO を増やせばクラスタが増え、DO の場所を選べばクラスタの地域が決まります。この性質を使い、Coracle は 1 つの配備に複数のクラスタ(vCluster)を持つことを既定にします。

ここで言う vCluster は、独立した API、`resourceVersion`、認証、Node を持つ論理クラスタです。1 台の kubelet は 1 つの vCluster にだけつなぎます。1 台の Node を複数の vCluster で分け合う仕組み(ホスト側へ Pod を写す syncer)は、この ADR の範囲に含めません。

### Cloudflare の仕様で確かめたこと

2026-12-23 に公式文書を読み、文書に無い点は手元の `workerd`(Wrangler 4.173.1、`compatibility_date` 2026-12-01)で試しました。手元の結果は、本番の動きを保証するものではありません。

| 項目 | 分かったこと | 根拠 |
|---|---|---|
| Facet の数 | 1 つの DO が、名前の違う Facet をいくつでも持てる。それぞれ独立した SQLite を持つ | [Durable Object Facets](https://developers.cloudflare.com/dynamic-workers/usage/durable-object-facets/) |
| Facet の入れ子 | `ctx.facets` は「どの DO クラスの中でも使える」とあるが、Facet が Facet を持つ場合の記述は無い。手元では 2 段(DO → Facet → Facet)が動き、`abort()` は SQLite を残し、上の Facet の `delete()` は下の Facet の SQLite も消した | 文書と手元の試行 |
| Facet の alarm | Facet の中の `setAlarm()` は `Facets currently cannot set alarms.` で失敗した | 手元の試行 |
| 保存量 | SQLite の DO は 1 つにつき 10 GB まで。Facet の SQLite がこの 10 GB に含まれるかは文書に無く、**未確認** | [Limits](https://developers.cloudflare.com/durable-objects/platform/limits/) |
| 処理量 | 1 つの DO の目安は毎秒 1,000 要求(soft limit) | 同上 |
| 場所の変更 | DO は作られた場所から動かない(自動の移動は将来の予定) | [Data location](https://developers.cloudflare.com/durable-objects/reference/data-location/) |

入れ子の深さの上限、入れ子の Facet の課金、本番での動きは**未確認**です。

### `locationHint` と `jurisdiction` の違い

| 観点 | `locationHint` | `jurisdiction` |
|---|---|---|
| 目的 | 遅延を減らす | 実行と保存を法域の中に限る |
| 強さ | 努力目標。指定した場所に作られるとは限らない | 制約。DO は法域の中だけで動き、保存する |
| 選べる値 | `wnam`、`enam`、`sam`、`weur`、`eeur`、`apac`、`apac-ne`、`apac-se`、`oc`、`afr`、`me` | `eu`、`us`、`fedramp` |
| 効く時点 | その DO への最初の `get()` だけ | ID を作るとき。同じ名前でも法域が違えば別の ID になる |
| 残る注意 | `sam`、`afr`、`me` では DO が動かず、近い地域に作られる | Worker はどこからでも呼べる。`DurableObjectId` は課金と調査のために法域の外にも記録される |

日本を指す `jurisdiction` はありません。`apac-ne` を指定しても、データが日本国内に留まる保証にはなりません。国内保存が要件のクラスタには Adapter 2(Standalone)を使います。

## Decision

**1 つの vCluster を 1 つの Cluster DO に割り当てます。** Facet は、今と同じく Namespace の隔離にだけ使います。

```mermaid
flowchart TB
    W["Worker(ホスト名から vcluster_id を得る)"] --> D["Directory DO(vcluster_id → 地域、法域、状態)"]
    W --> A["Cluster DO: default(locationHint なし)"]
    W --> B["Cluster DO: tokyo(locationHint = apac-ne)"]
    W --> C["Cluster DO: eu-prod(jurisdiction = eu)"]
    A --> A1["Facet ns-*"]
    B --> B1["Facet ns-*"]
    C --> C1["Facet ns-*"]
```

| 決めたこと | 中身 |
|---|---|
| 既定の vCluster | 何も設定しなければ `default` が 1 つだけあり、今の使い方がそのまま通る |
| 台帳を先に書く | Directory DO が `vcluster_id`、地域、法域、状態を持つ。`locationHint` は最初の `get()` でしか効かず、法域が違えば ID も変わるため、台帳へ書いてから Cluster DO を初めて呼ぶ。Worker は台帳の値を短時間キャッシュしてよい |
| 地域は後から変えない | 変えるときは新しい vCluster を作って中身を移す。台帳の地域だけを書き換える操作は用意しない |
| 選び方を 2 つに分ける | 設定の項目を `location`(努力目標)と `jurisdiction`(制約)に分け、名前と文書で「保証する」と書くのは後者だけにする |
| 地域をまたぐ書き込みをしない | vCluster の間で RV、Lease、Watch を共有しない。1 つの vCluster を複数の地域へ複製することもしない |

### 今の境界の保ち方

| 境界 | vCluster を入れたあと |
|---|---|
| core のキー | `ResourceKey` に `vcluster_id` を入れない。core は 1 つのクラスタだけを扱い、どのクラスタかはアダプタが選ぶ。P1〜P7 の模型も 1 クラスタのまま使える |
| 保存域 | Adapter 1 は DO の ID で分かれるので、Facet の名前は `ns-<name>` のまま。Adapter 2 は `<data-dir>/vclusters/<vcluster_id>/` の下に `cluster.sqlite` と `facets/` を置き、今の配置は `default` として読む |
| 認証 | トークンの表を vCluster ごとに持つ。別の vCluster のトークンは `401`。登録の無い `vcluster_id` にも同じ `401` を返し、有無を知らせない |
| RBAC | `system:masters` と `RoleBinding` が効くのは自分の vCluster の中だけ。vCluster の作成と削除は別の管理用の資格情報で行い、Kubernetes API の権限からは届かない(P5、fail-closed) |
| outbox と alarm | Cluster DO ごとに 1 組のまま。別の vCluster の Lease や配送の遅れと混ざらない |
| ログと台帳 | `vcluster_id` と DO の ID は法域の外にも残りうるので、秘密や個人を指す語を入れない |

### ほかの項目との関係

- **Node の世代(ADR 0004)**: Node の名前と `uid` は vCluster の中だけで意味を持つ。2 つの vCluster に同じ名前の Node があっても、互いの束縛と認可に影響しない。
- **`Ready` の持ち主(ADR 0004)**: Lease の失効は各 Cluster DO の alarm が見る。kubelet に近い地域へ Cluster DO を置けば heartbeat の往復は短くなるが、判定の規則は変えない。
- **Facet の dump の障害(ADR 0003)**: 今でも影響は 1 つの vCluster で止まる。Phase 2b で Namespace 単位の `503` にすると、影響はさらに狭まる。どちらも同じ `FacetSupervisorPort` の中で扱い、vCluster 専用の障害処理は作らない。
- **vCluster の削除**: 台帳を「削除中」にし、Namespace の削除を終えてから、Cluster DO の保存域、台帳の順に消す。途中で止まっても台帳から再開できる(P3 と同じ考え方)。

## Consequences

### Positive

- Kubernetes の規則に手を入れず、DO を増やすだけでクラスタを増やせる。
- 処理量、保存量、障害の影響が vCluster ごとに分かれる。
- 2 つのアダプタで同じ構成を取れる。

### Negative / Trade-offs

- Directory DO が新しい共有部品になる。キャッシュの無い要求は、台帳との往復の分だけ遅くなる。
- vCluster をまたぐ一覧や検索はできない。
- 地域を変えるには移し替えが要る。

### 実装の順

1. `coracle-core` に手を入れず、Adapter 2 の保存先を vCluster ごとに分ける。
2. Directory DO と Worker の振り分けを足す。今あるテスト用の `x-coracle-cluster` ヘッダーは、本番の振り分けに使わない。
3. 新しい BDD シナリオ「vCluster の隔離」(別の vCluster のトークンが `401`、RV と Watch が混ざらない、片方の停止がもう片方に影響しない)を両アダプタで通す。
4. `locationHint` と `jurisdiction` を実エッジで確かめる。

## Alternatives Considered

| 案 | 却下した理由 |
|---|---|
| 親 DO → vCluster の Facet → Namespace の Facet(3 段の入れ子) | Facet は親の DO の中で動くので、vCluster ごとに地域を選べない。Facet は alarm を張れず、全 vCluster の Lease の期限を親の 1 本に集めることになる。入れ子は公式文書に記述が無い |
| 1 つの Cluster DO の中で、キーに `vcluster_id` を付ける | RV と書き込みの直列化を全 vCluster が共有し、1 つの負荷と故障が全体に及ぶ。認可の漏れが別の vCluster へ直に届く |
| 台帳を持たず、`vcluster_id` に地域を埋め込む | 作成済みかどうかを確かめられず、書き間違いがそのまま空のクラスタを作る |
| Namespace ごとに別の DO を置き、地域を分ける | 1 つのクラスタの RV の採番が地域をまたぎ、P1 と P2 を保つために毎回の往復が要る |
