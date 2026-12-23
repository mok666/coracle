---
title: Coracle MVPコントロールプレーン 計画書
status: current
updated: 2026-12-23
sources:
  - README.md
  - docs/adr/0001-functional-core-and-dual-adapters.md
  - docs/adr/0002-formal-verification-stack.md
  - docs/adr/0003-cloudflare-effect-journal-and-on-demand-alarm.md
  - docs/adr/0004-node-incarnation-readiness-and-unserved-apis.md
  - docs/adr/0005-vcluster-and-regional-clusters.md
  - docs/runbooks/standalone-kubelet-e2e.md
  - docs/runbooks/cloudflare-do-facets-e2e.md
  - spec/tla/CoracleControlPlane.tla
---

# Coracle MVPコントロールプレーン 計画書

実kubelet 1台をOutbound HTTPSで接続してPodの起動から削除までを一気通貫で動かす、Coracle Phase 1 MVPのアーキテクチャと段階PR計画を定める文書。

[toc]

## 結論(Before/Afterと到達目標)

CoracleのPhase 1 MVPでは、VPS上で保守する従来のKubernetesコントロールプレーンを、Pure RustのFunctional Coreと2つのアダプタで動くサーバーレス・形式検証済みコントロールプレーンへ置き換えます。最終目標はCNCF Sandbox採択であり、先行検証として`lab v2`でドッグフーディングを行う方針です。

![Coracleアーキテクチャ図](../artifact/coracle-architecture.png)

従来のVPS運用とCoracleの差分は以下の表のとおりです。

| 観点 | Before(VPS上のk8sコントロールプレーン) | After(Coracle Phase 1 MVP) |
|---|---|---|
| 保守対象 | VMのOS更新、SSH管理、etcdクォーラム保守が必要 | OSとSSH保守が不要。Cloudflare DO/Facets上で管理不要なSQLite永続化 |
| ワーカー接続 | ノード側ポート公開や制御面への常時VPN構成になりやすい | 実kubeletからのOutbound HTTPS接続のみで完結(`logs`/`exec`のReverse TunnelはPhase 2c) |
| ベンダー中立性 | マネージドk8sはクラウド固有実装へ依存しやすい | 同一の`wasm32`バイナリと`FacetSupervisorPort`隔離モデルをCloudflare DO/FacetsとStandalone(`wasmtime`+独立SQLite)の両方で同一実行 |
| 品質保証 | 単体テストと運用ノウハウに依存し、境界条件の不具合が残りやすい | TLA+、`stateright`、Kani、`proptest`、実kubelet BDDの5層で不変条件P1〜P7を連続検証 |

## 未達の項目

Phase 0の設計と仕様を起点として、段階PRの状態を以下に整理します。

| フェーズ | 対象 | 状態 | 次にやること |
|---|---|---|---|
| Phase 1a | `coracle-core`と形式検証ゲート | 完了(#2) | なし |
| Phase 1b | Standalone隔離アダプタと実kubelet E2E | 完了(#3) | なし |
| Phase 1c | Cloudflare DO/Facetsアダプタと等価性検証 | 完了(#5) | 実エッジでの実kubelet E2EはPhase 2bで行う |
| Phase 2a | Issue #4の指摘の解消と設計の決定 | レビュー中(#6) | 承認後にmerge |
| Phase 2b | 障害の隔離、Nodeの世代、vCluster | 未着手 | [Phase 2bの項目](#phase-2bの項目)を小さなPRに分けて進める |
| Phase 2c | 運用拡張と`lab v2`ドッグフーディング | 未着手 | Outbound Reverse Tunnel(`logs`/`exec`)、CRD、Deployment/ReplicaSet実装 |

## BDDシナリオ(Scenario 1〜6)

Phase 1 MVPの受け入れ基準を6つのBDDシナリオで固定します。すべてのシナリオは実装コードより先に受け入れ条件として扱い、CIの決定論ゲートへ組み込む方針です。

| ID | 名称 | 検証する振る舞い | 対応不変条件 |
|---|---|---|---|
| Scenario 1 | Node登録とLease収束 | 実kubeletがOutbound HTTPSで接続し、DiscoveryとNode登録、Lease定期更新を行い、期限切れ時にNotReadyへ収束する | P1(RV単調性)、P4(Lease整合) |
| Scenario 2 | Pod作成からRunning収束 | Pod作成後に最小SchedulerがNodeへ割り当て、kubeletが`fieldSelector=spec.nodeName`のWatchで受信してコンテナをRunningへ収束させる | P1(RV単調性)、P2(Watch順序)、P4(単一バインド) |
| Scenario 3 | Finalizerと部分障害GC収束 | Pod削除時にDeletionTimestampとFinalizerを処理し、親DOと子Facet間の部分障害や再起動が起きても冪等ReconcileでGC完了へ収束する | P3(DOとFacetの障害収束) |
| Scenario 4 | NodeRestrictionとRBAC強制 | kubeletが他Nodeのオブジェクトや無関係なPod・Secretへアクセスしたとき、fail-closedで403 Forbiddenを返す | P5(fail-closed認可)、P6(Secret非漏洩) |
| Scenario 5 | CAS競合とWatch再開 | 古い`resourceVersion`での更新に409 Conflictを返し、Watch再開では欠落や順序逆転を起こさず、保持履歴超過時は410 Goneを返す | P1(RV単調性)、P2(Watch順序と410) |
| Scenario 6 | 2アダプタ等価性 | 同一のAPI操作列とFacet障害注入に対して、Cloudflare DO/FacetsアダプタとStandalone隔離アダプタ(`wasmtime`+独立SQLite)が同一の`wasm32`バイナリで同一の状態遷移と不変条件を満たす | P7(I/O非依存と両立) |

## 不変条件(P1〜P7)と検証スタック

Coracleでは7つの不変条件を定義し、[ADR 0002](../adr/0002-formal-verification-stack.md)の方針に従って5層の検証スタックへ割り当てます。

| ID | 不変条件 | 主な検証ツール | 仕様・検査対象 |
|---|---|---|---|
| P1 | `resourceVersion`厳格単調性と線形化 | TLA+、`stateright`、`proptest` | すべての更新が厳格に増加するRVを得て、古いRVによるCASは409 Conflictで拒否される |
| P2 | Watch因果順序・無欠落・410 Gone | TLA+、`stateright`、`proptest` | 購読者へ届くイベント列のRVは厳格単調増加し、保持下限未満の再開要求は410 Goneとなる |
| P3 | 親DOと子Facetの非アトミック障害収束 | TLA+、`stateright`、障害注入BDD | 親DOと子Facetの片側クラッシュやRPC失敗の後も、冪等ReconcileでFinalizer除去とGCが完了する |
| P4 | Lease整合とSplit-Brain・二重バインド防止 | TLA+、`stateright` | 有効Leaseを持たないNodeはNotReadyへ遷移し、同一Podが2台以上のNodeへ二重バインドされない |
| P5 | `NodeRestriction`/RBACのfail-closed証明 | Kani、単体テスト、BDD | 明示許可のない要求はすべて403で拒否され、kubeletは自Node関連リソース以外へ到達できない |
| P6 | パニック不能・オーバーフロー不能・Secret非漏洩 | Kani、`#![forbid(unsafe_code)]` | 任意の外部入力で`coracle-core`がパニックや整数オーバーフローを起こさず、Secret値がログやエラーへ出ない |
| P7 | コアのCloudflare/OS I/O非依存と両立 | Cargoターゲット検証、`proptest`、BDD | `coracle-core`が`wasm32-unknown-unknown`とネイティブの両方でビルドでき、2アダプタが等価に動く |

## 実kubelet 1台稼働に必要な最小k8s API集合

Phase 1で実kubelet 1台を稼働させるため、対象APIを10リソース群とDiscoveryに絞ります。CRDや`logs`/`exec`のStreamingサブプロトコルはPhase 2cへ送り、Phase 1の検証面積を最小に保ちます。

| リソース群 | 主なパス | 必須Verb | 配置先(Cloudflareアダプタ) | 用途 |
|---|---|---|---|---|
| Discovery | `/version`、`/api`、`/api/v1`、`/apis`、`/apis/coordination.k8s.io/v1` | GET | 親Cluster DO | kubelet起動時のAPI探索と機能ネゴシエーション |
| Nodes | `/api/v1/nodes`、`/nodes/{name}`、`/nodes/{name}/status` | GET, LIST, WATCH, POST, PUT, PATCH | 親Cluster DO | Node登録、Condition更新、NotReady収束 |
| Leases | `/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases` | GET, LIST, WATCH, POST, PUT, PATCH | 親Cluster DO | kubeletハートビート更新とTTL失効判定 |
| Namespaces | `/api/v1/namespaces`、`/namespaces/{name}` | GET, LIST, WATCH, POST, DELETE | 親Cluster DO | Namespace管理と子Facetライフサイクル起点 |
| Pods | `/api/v1/namespaces/{ns}/pods`、`/status`、`/binding` | GET, LIST, WATCH, POST, PUT, PATCH, DELETE | 子Facet(`ns/{ns}`) | Pod配置、`fieldSelector=spec.nodeName` Watch、Running更新、Finalizer削除 |
| Events | `/api/v1/namespaces/{ns}/events` | POST, PATCH, LIST | 子Facet(`ns/{ns}`) | kubeletのコンテナ起動・障害イベント記録 |
| ConfigMaps | `/api/v1/namespaces/{ns}/configmaps` | GET, LIST, WATCH, POST, PUT, DELETE | 子Facet(`ns/{ns}`) | Podへの設定マウント参照 |
| Secrets | `/api/v1/namespaces/{ns}/secrets` | GET, LIST, WATCH, POST, PUT, DELETE | 子Facet(`ns/{ns}`) | Podが参照するSecretのみ`NodeRestriction`経由で許可 |
| Services | `/api/v1/namespaces/{ns}/services` | GET, LIST, WATCH, POST, DELETE | 子Facet(`ns/{ns}`) | kubeletがPod環境変数生成のため参照する最小Service一覧 |
| ServiceAccounts | `/api/v1/namespaces/{ns}/serviceaccounts` | GET, LIST, POST, DELETE | 子Facet(`ns/{ns}`) | Pod作成時のデフォルトServiceAccount検証 |

## 親Supervisorと子Facetの境界および非アトミック障害収束

Adapter 1(Cloudflare DO/Facets)とAdapter 2(Standalone隔離ランタイム)の両方で、親SupervisorとNamespace単位の子Facetがそれぞれ独立したSQLiteを保持する対称構造を採ります。両者のRPCは分散トランザクションではないため、途中でクラッシュや`abort()`による無停止差し替えが発生しても整合状態へ戻る冪等Reconcile設計を採ります。

```mermaid
sequenceDiagram
    participant Client as クライアント / kubelet
    participant Parent as 親Supervisor(Cluster DO / Native Rust)
    participant Facet as 子Facet(ctx.facets / wasmtime + 独立SQLite)

    Client->>Parent: DELETE Pod (削除要求)
    Parent->>Parent: グローバルRV採番 + 削除意図をGCキューへ記録
    Parent->>Facet: DeletionTimestamp付与RPC (べき等キー + RV)
    Note over Parent,Facet: ここでRPC失敗またはFacet abort()が発生可能
    Facet-->>Parent: 反映完了または再起動後リトライ応答
    Parent->>Parent: オンデマンドalarm(次の期限に1本)で未完了意図を再送
    Client->>Parent: Finalizer除去PATCH (kubelet停止完了)
    Parent->>Facet: Finalizer除去 + 物理削除(GC)
    Facet-->>Parent: 削除完了 + Watch DELETED発火
    Parent->>Parent: GCキューから意図を削除
```

両アダプタで同じ隔離境界と`FacetSupervisorPort`契約(`get()`/`abort()`/`delete()`)を維持するため、構成を以下の表で対称化します。

| 要素 | Adapter 1(Cloudflare DO + Facets) | Adapter 2(Standalone隔離ランタイム) |
|---|---|---|
| 親Supervisor | 親Cluster DO(Wasmコア + Cluster SQLite) | Pure Rustネイティブ(`tokio`+`axum` + `cluster.sqlite`) |
| 子Facetの実行隔離 | `ctx.facets`(`workerd`上の独立アイソレート) | `wasmtime`サンドボックス(Facet別Store/Instance、線形メモリ完全分離、fuel CPU上限、OS I/O権限ゼロ) |
| 子Facetの永続化 | Facet別独立DO SQLite | Facet別独立SQLiteファイル(`facets/<name>.sqlite`) |
| 実行バイナリ | `coracle-wasm`の`wasm32`バイナリ | Adapter 1と同一の`coracle-wasm` `wasm32`バイナリ |
| ライフサイクルと障害検証 | `get()`/`abort()`(SQLite保持のまま再起動)/`delete()` | 同一の`get()`/`abort()`/`delete()`と任意タイミングでの決定論的障害注入(P3収束実証) |

非アトミック境界で不変条件P1(RV単調性)とP3(DOとFacetの障害収束)を守るため、次の3つの契約を固定します。

| 契約 | 仕組み | 守る不変条件 |
|---|---|---|
| グローバルRVと配置の一元採番 | 親Supervisorがクラスタ全体の`resourceVersion`採番とスケジューリング判断を担い、子Facetは渡されたRVを単調増加ガード付きで永続化する | P1(RV単調性)、P4(単一バインド) |
| 変更RPCの冪等化 | 親Supervisorと子Facet間のすべての変更RPCは`(uid, target_rv, intent)`をキーに冪等化し、再送や重複到着でも同一状態へ収束させる | P3(DOとFacetの障害収束) |
| `abort()`時のSQLite維持再開 | 子Facetのコード更新や強制終了時は`abort()`でインメモリ状態だけを破棄して差し替え、独立SQLite上の永続データと親側の未完了Reconcileキューから再開する | P3(DOとFacetの障害収束) |

## Rustワークスペースとクレート分割案

[ADR 0001](../adr/0001-functional-core-and-dual-adapters.md)のベンダー中立要件(P7)を満たすため、Phase 1aで以下のクレート分割を導入します。

| クレート | ターゲット | 依存制約 | 責務 |
|---|---|---|---|
| `crates/coracle-ports` | `wasm32` + ネイティブ | 標準ライブラリとシリアライズ型のみ(I/O禁止) | `StateStorePort`、`WatchBusPort`、`AuthnPort`、`ClockPort`、`FacetSupervisorPort`トレイト定義 |
| `crates/coracle-core` | `wasm32` + ネイティブ | `coracle-ports`のみ依存(`#![forbid(unsafe_code)]`) | `ObjectMeta`/CAS、List/Watch/Bookmark、`NodeRestriction`/RBAC、Lease、最小Scheduler、Finalizer/GC |
| `crates/coracle-verify` | ネイティブ | `coracle-core`、`stateright`、Kani、`proptest` | 状態空間モデル検査、有界モデル検査ハーネス、PBTスイート |
| `crates/coracle-api` | `wasm32` + ネイティブ | `coracle-core`、`coracle-ports`、シリアライズ型のみ(I/O禁止) | 両アダプタ共通のHTTP境界(ルーティング、Bearer認証、wire、Patch、DeleteOptions、Watchの射影と有界履歴)。[ADR 0003](../adr/0003-cloudflare-effect-journal-and-on-demand-alarm.md) |
| `crates/coracle-local` | ネイティブ + `wasmtime` | `coracle-core`、`coracle-wasm`、`tokio`、`axum`、`wasmtime`、`rusqlite` | Adapter 2(親Supervisor + `wasmtime`隔離子Facet + 独立SQLiteファイル + 決定論的障害注入) |
| `crates/coracle-wasm` | `wasm32-unknown-unknown` | `coracle-core`、`coracle-api` | Adapter 1(`workerd`)とAdapter 2(`wasmtime`)の両方で同一実行するWasmバイナリ。子Facetの`coracle_eval`と、親Cluster DOの効果ジャーナルを返す`coracle_parent_eval`を持つ |
| `adapters/cloudflare` | TypeScript(Workers/DO) | `coracle-wasm`成果物とCloudflareランタイム | 薄いTS殻(HTTP/Watch終端、WebSocket Hibernation、効果のCluster SQLiteへの書き込み、outboxによる子Facetへの配送、オンデマンドalarm)。手順は[手順書](../runbooks/cloudflare-do-facets-e2e.md) |

## 段階PR計画

機能追加と形式検証を小さな単位で積み上げるため、Phase 1以降を6段階のPR群へ分割します。

```mermaid
flowchart LR
    P0["Phase 0: 設計・OSS基礎・TLA+"] --> P1a["Phase 1a: coracle-core + stateright/Kani/proptest"]
    P1a --> P1b["Phase 1b: Standalone Wasmtime隔離 + 実kubelet E2E"]
    P1b --> P1c["Phase 1c: Cloudflare DO/Facets + 等価性E2E"]
    P1c --> P2a["Phase 2a: Issue #4の解消 + 設計の決定"]
    P2a --> P2b["Phase 2b: 障害の隔離・Nodeの世代・vCluster"]
    P2b --> P2c["Phase 2c: Reverse Tunnel・CRD・lab v2"]
```

各段階で追加する成果物と通過条件を以下に固定します。

| 段階 | 主な成果物 | 通過させる検証ゲート |
|---|---|---|
| Phase 1a(Rustコアと形式検証基盤) | `coracle-ports`、`coracle-core`、`coracle-verify`、`coracle-wasm`の実装と`wasm32`/ネイティブ両ビルド | `stateright`、Kani、`proptest`でP1〜P7をコア単体検証 |
| Phase 1b(Standalone隔離アダプタと実kubelet E2E) | `coracle-local`(親Supervisor + `wasmtime`子Facet + `facets/<name>.sqlite` + 決定論的`abort()`障害注入)実装 | 実kubelet 1台でScenario 1〜5通過(任意タイミング障害注入でのP3収束含む) |
| Phase 1c(Cloudflare DO/Facetsと等価性) | `adapters/cloudflare`の薄いTS殻実装と同一`wasm32`バイナリ配備 | `workerd`上のScenario 1〜5とScenario 6(2アダプタ等価性)通過。実エッジでの実kubelet E2EはPhase 2bの通過条件へ移した |
| Phase 2a(硬化) | Issue #4の指摘の修正と回帰テスト、WebSocket Watchの定期bookmark、ADR 0004・0005 | CIの7ジョブ(DCO、Rust Gates、MSRV、Kani、TLA+、Cloudflareの`workerd` E2EとScenario 6、Standaloneの実kubelet E2E)と、指摘ごとの回帰テスト。実エッジでの実kubelet E2Eは含めない |
| Phase 2b(障害の隔離、Nodeの世代、vCluster) | 下の「Phase 2bの項目」 | TLA+・`stateright`・Kaniの更新、両アダプタでのScenario 6、vClusterの隔離シナリオ、実エッジでの実kubelet E2E(Scenario 1〜5) |
| Phase 2c(運用拡張とドッグフーディング) | Outbound Reverse Tunnel(`logs`/`exec`/`port-forward`)、CRD、Deployment/ReplicaSet | `lab v2`での継続ドッグフーディングとインバウンドポートゼロ維持 |

### Phase 2bの項目

Phase 2aで見送った項目を、理由と合わせて残します。上から順に着手する方針です。

| 項目 | 中身 | Phase 2aで見送った理由 |
|---|---|---|
| Facetのdump障害の隔離 | dumpに失敗したNamespaceだけを`503`にし、あとから読み込む | 親ランタイムの初期化とcoreの状態に「未読込のNamespace」が増え、P3の模型の更新が要る |
| Pod削除の猶予期限 | `terminationGracePeriodSeconds`の期限をcoreが持ち、最短の期限をalarmの計算に入れる | coreに猶予期限の状態が無く、両アダプタの削除の流れが変わる |
| Namespaceの二段の削除 | Facetの保存域が消えたことを確かめてからNamespaceを消す | 応答が`Terminating`に変わり、両アダプタを同時に変える必要がある([ADR 0003](../adr/0003-cloudflare-effect-journal-and-on-demand-alarm.md)) |
| Nodeの世代と`Ready`の持ち主 | 束縛とNodeRestrictionに`uid`を使い、旧世代の資格情報を失効させる(Nodeの`DELETE`を開く必須条件)。`Ready`の値はkubeletの報告に従う | 保存形式と証明が変わる([ADR 0004](../adr/0004-node-incarnation-readiness-and-unserved-apis.md)) |
| 全リソースの`annotations` | CSINode以外の`annotations`も保存する | Secretの値が`last-applied-configuration`に入りうるため、ログへ出さない型を先に用意する(P6) |
| vClusterと地域別クラスタ | 1 vClusterを1つのCluster DOに割り当て、地域を選べるようにする | 振り分けと認証の境界が増える([ADR 0005](../adr/0005-vcluster-and-regional-clusters.md)) |
| `RuntimeClass`と`CSIDriver` | 読み取り専用で1種類ずつ提供する | 提供するまでは`404`でkubeletが動く([ADR 0004](../adr/0004-node-incarnation-readiness-and-unserved-apis.md)) |
| 実エッジでの実kubelet E2E | Cloudflare本番でScenario 1〜5を通す | 本番への接続と資格情報の承認が要る |

## 詳細チェックリスト

Phase 0からPhase 2aまでの項目と、Phase 2b以降の未着手項目を一覧にします。

- [x] Phase 0: CNCF Sandbox基礎ファイル(`README.md`、`CONTRIBUTING.md`、`CODE_OF_CONDUCT.md`、`SECURITY.md`、`GOVERNANCE.md`、`AGENTS.md`、`.gitignore`)整備
- [x] Phase 0: アーキテクチャ設計図(`docs/artifact/coracle-architecture.drawio.svg`および2倍スケールPNG)作成
- [x] Phase 0: 薄い地図Plan(`0001`)および初期ADR(`0001`、`0002`)作成
- [x] Phase 0: TLA+初期仕様(`spec/tla/CoracleControlPlane.tla`および`.cfg`)作成
- [x] Phase 1a: `coracle-ports`・`coracle-core`・`coracle-verify`・`coracle-wasm`実装と`wasm32`/ネイティブ両立確認
- [x] Phase 1b: `coracle-local`(親Supervisor + `wasmtime`隔離子Facet + 独立SQLite)実装と実kubelet E2E(Scenario 1〜5)通過
- [x] Phase 1c: HTTP境界を`coracle-api`へ集約し、Adapter 2を載せ替え
- [x] Phase 1c: 親Cluster DO用の`coracle_parent_eval`(効果ジャーナル)を`coracle-wasm`へ追加
- [x] Phase 1c: Cloudflare DO/Facetsアダプタ実装(同一`wasm32`バイナリ、`ctx.facets`の`get()`/`abort()`/`delete()`、outbox、オンデマンドalarm、WebSocket Hibernation)
- [x] Phase 1c: `workerd`上のalarm規約テスト(空状態で張らない、Lease失効でNotReady、意図とoutboxの再送で収束して解除)
- [x] Phase 1c: `workerd`上のScenario 1〜5・Red Team・Facet障害のE2EとScenario 6(2アダプタ等価性)をCIへ追加
- [x] Phase 2a: Issue #4のコア・セキュリティ・Standalone・形式検証・E2Eの指摘を修正し、回帰テストを追加
- [x] Phase 2a: WebSocket Watchの定期bookmark
- [x] Phase 2a: Nodeの世代、`Ready`の持ち主、未提供APIの方針(ADR 0004)と、vCluster・地域別クラスタの設計(ADR 0005)
- [ ] Phase 2b: Facetのdump障害の隔離、Pod削除の猶予期限、Namespaceの二段の削除
- [ ] Phase 2b: Nodeの世代と`Ready`の持ち主の実装、全リソースの`annotations`、`RuntimeClass`と`CSIDriver`
- [ ] Phase 2b: vClusterと地域別クラスタ
- [ ] Phase 2b: 実エッジ(Cloudflare本番)での実kubelet E2E
- [ ] Phase 2c: Outbound Reverse Tunnel、CRD、Deployment対応と`lab v2`ドッグフーディング

## 参考文献

- [README.md](../../README.md)
- [ADR 0001: Functional Core and Dual Adapters](../adr/0001-functional-core-and-dual-adapters.md)
- [ADR 0002: Formal Verification Stack](../adr/0002-formal-verification-stack.md)
- [ADR 0003: Cloudflareアダプタの効果ジャーナル、outbox、オンデマンドalarmと共有のHTTP境界](../adr/0003-cloudflare-effect-journal-and-on-demand-alarm.md)
- [ADR 0004: Nodeの世代と認可、Readyの持ち主、未提供APIの404](../adr/0004-node-incarnation-readiness-and-unserved-apis.md)
- [ADR 0005: vClusterを既定にし、地域ごとにクラスタを作る](../adr/0005-vcluster-and-regional-clusters.md)
- [Standalone隔離ランタイム 実kubelet接続 手順書](../runbooks/standalone-kubelet-e2e.md)
- [Cloudflare DO/Facetsアダプタ workerd E2E 手順書](../runbooks/cloudflare-do-facets-e2e.md)
- [TLA+ Specification: CoracleControlPlane.tla](../../spec/tla/CoracleControlPlane.tla)
