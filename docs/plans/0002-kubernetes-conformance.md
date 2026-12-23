---
title: Kubernetes公式Conformance段階導入 計画書
status: current
updated: 2026-12-23
sources:
  - docs/plans/0001-coracle-mvp-control-plane.md
  - docs/adr/0002-formal-verification-stack.md
  - docs/adr/0004-node-incarnation-readiness-and-unserved-apis.md
  - hack/conformance/run.sh
  - hack/conformance/api-subset.txt
  - hack/conformance/baseline.tsv
---

# Kubernetes公式Conformance段階導入 計画書

Kubernetes公式のConformanceテストをCoracleへ段階的に導入し、通る項目と落ちる項目を実測で追えるようにするための計画を定める文書。

[toc]

## 結論

Kubernetes v1.34.0のConformanceテスト424件のうち、Nodeもコンテナも要らない105件を`coracle-local`に対して実行しました。結果は**通過7件、失敗98件**です。通過のうちCoracle自身の適合を示すのは4件で、残る3件は[見かけの通過](#通過した7件の内訳)です。失敗のうち73件は未提供のAPI、25件は提供済みのリソースの仕様差が原因でした。

| 段階 | 対象 | 状態 | 完了の条件 |
|---|---|---|---|
| Phase 1 | API適合サブセット105件。`coracle-local`だけで動き、Nodeは要らない | このPR | 結果を何度でも再現でき、ベースラインとの差を機械的に検出できる |
| Phase 2 | 実kubeletをつないだクラスタと、CIでの定常実行 | 未着手 | コンテナを動かすテストが走り、後退をPRごとに止められる |
| Phase 3 | `hydrophone`による424件すべての実行 | 未着手 | 1件も飛ばさずに全件が通り、CNCFへ結果を提出できる |

## 受け入れシナリオ

| シナリオ | Given | When | Then |
|---|---|---|---|
| ベースラインの再現 | ビルド済みの`coracle-local`と、記録済みのベースラインがある | `hack/conformance/run.sh`を実行する | 105件すべてに結果が付き、ベースラインと一致して終了コード0で終わる |
| 後退の検出 | ベースラインで`passed`のテストがある | そのテストが落ちる変更を入れて実行する | 該当のテスト名を示し、終了コード1で終わる |
| ギャップの解消 | ベースラインで`failed`のテストがある | 実装を直して実行する | 差として示し、終了コード1で終わる。`--update-baseline`で記録を直すまで成功にならない |
| 実行の失敗を結果と混ぜない | `coracle-local`が起動しない、途中で落ちる、または一覧に無いテスト名がある | 実行する | テストの失敗とは数えず、終了コード2で終わる |

## 道具の選択

Conformanceの正体は、Kubernetesのリポジトリでビルドされる`e2e.test`の中の`[Conformance]`が付いたテストです。`hydrophone`とSonobuoyは、それをクラスタの中のPodとして動かす入れ物にあたります。

| 道具 | 動かし方 | 判断 |
|---|---|---|
| `e2e.test`(公式バイナリ) | クラスタの外から、kubeconfigでAPIに接続する | Phase 1と2で使う。Podを動かせなくても、API側のテストを実行できる |
| `hydrophone` | `registry.k8s.io/conformance`のイメージをPodとして起動する | Phase 3で使う。v0.8.0を`coracle-local`に当てると、最初のNamespace作成で止まった。protobufの本文をCoracleが読めず、`400`を返すため |
| Sonobuoy | クラスタ内に集約用のPodと各プラグインを置く | 使わない。役割が`hydrophone`と重なり、前提になるAPIはさらに多い |

## Phase 1: API適合サブセット

### テストの選び方

「合否がAPIサーバーと制御面のコントローラの動きだけで決まり、コンテナの起動を待たず、Nodeも要らないもの」を選びました。Coracleが未提供のAPIのテストも、この規則に合えば外していません。一覧は`hack/conformance/api-subset.txt`にあります。

| 分野 | Conformance全体 | サブセット | 通過 | 外した主な理由 |
|---|---|---|---|---|
| `sig-api-machinery` | 95 | 56 | 4 | Webhookと集約APIサーバーのPodが要る(25件)、`kubectl`が要る(`CustomResourcePublishOpenAPI`の9件)、Nodeが要る(GCの3件)、Podの起動を待つ(2件) |
| `sig-apps` | 60 | 3 | 0 | 作ったPodの起動を待つ |
| `sig-architecture` | 1 | 0 | 0 | Nodeが2台要る |
| `sig-auth` | 10 | 6 | 0 | Podの中からトークンを使う |
| `sig-cli` | 17 | 0 | 0 | `kubectl`が要る |
| `sig-instrumentation` | 4 | 4 | 0 | なし |
| `sig-network` | 45 | 13 | 2 | Pod間の通信を確かめる |
| `sig-node` | 91 | 10 | 1 | コンテナを動かす |
| `sig-scheduling` | 11 | 2 | 0 | Nodeの資源量と割り当てを確かめる |
| `sig-storage` | 90 | 11 | 0 | ボリュームをコンテナから読み書きする |
| 合計 | 424 | 105 | 7 | |

### 実行の仕組み

```mermaid
flowchart LR
    A["run.sh"] --> B["公式のe2e.testを取得<br/>SHA-512で照合"]
    B --> C["サブセットの名前を<br/>e2e.testの一覧と照合"]
    C --> D["coracle-localを2つ起動<br/>(並列の組、Serialの組)"]
    D --> E["1件を1プロセスで実行"]
    E --> F["baseline.tsvと比較"]
```

1件ごとに別のプロセスで動かすのは、`e2e.test`がプロセスごと落ちるテストがあるためです。まとめて動かした最初の計測では、`API chunking`のテストがプロセスを落とし、同じ組の100件の結果がすべて失われました。

素のKubernetesと条件を変えているのは次の3点です。テストの中身と待ち時間には手を加えていません。

| 変えた点 | 理由 | 結果への影響 |
|---|---|---|
| `default/kubernetes`のServiceをハーネスが作る | kube-apiserverは自分で作るが、Coracleは作らない。無いと`e2e.test`は1件も始まらない | このServiceを見る2件が通過になる |
| `--e2e-verify-service-account=false` | テストのたびに`default`のServiceAccountと`kube-root-ca.crt`を待つ。Coracleはどちらも作らないので、全件が同じ理由で落ちる | この2つの欠落は、それぞれを直接確かめるテスト2件の失敗として残る |
| `--num-nodes=0`、`--allowed-not-ready-nodes=-1` | 開始前にNodeの準備を待つ処理を飛ばす | Nodeが要るテストはサブセットに入れていない |

### 手元での実行

Linux(amd64)またはWSL2で動きます。root権限とkubeletは要りません。全件で約3分かかり、その大半は、Coracleが応えない項目を公式テストが待つ時間です(GCの150秒、`default`のServiceAccountの120秒)。1つの項目を直しているときは`--filter`で絞ります。

```bash
cargo build --target wasm32-unknown-unknown -p coracle-wasm --release
cargo build -p coracle-local --bin coracle-local
hack/conformance/run.sh                                # 全件を実行し、ベースラインと比べる
hack/conformance/run.sh --filter 'Watchers|Lease'      # 名前が合うものだけ
hack/conformance/run.sh --update-baseline              # ギャップを塞いだら記録を直す
```

失敗の理由は`target/conformance/details.tsv`に1件1行で出ます。CIでは`Conformance (API subset)`ワークフローが同じスクリプトを動かします。手動で起動するか、`hack/conformance/`を変えたPRで走ります。必須のゲートにはしていません。

## 実測の結果

2026-12-23に、`main`の`ff86f41`をWSL2(Ubuntu 24.04)で3回測りました。デバッグビルドで2回、releaseビルドで1回です。合否は3回とも一致しました。

### 通過した7件の内訳

| テスト | 評価 |
|---|---|
| `Watchers should receive events on concurrent watches in same order` | 適合。並行する複数のWatchへ同じ順序でイベントが届く(P2) |
| `Namespaces should patch a Namespace` | 適合 |
| `Namespaces should apply an update to a Namespace` | 適合 |
| `server version should find the server version` | 適合。ただし`/version`は`v1.31.0-coracle`を返し、テストの版(v1.34.0)と合わない |
| `Services should provide secure master service` | **ハーネス依存**。ハーネスが作った`default/kubernetes`を見ている |
| `Services should find a service from listing all namespaces` | **ハーネス依存**。全NamespaceのLISTは動くが、見つける対象は上と同じService |
| `ConfigMap should fail to create ConfigMap with empty key` | **偶然の通過**。テストが付ける名前に大文字があり、Coracleは名前の検査で`422`を返す。正しい名前なら、空のキーを持つConfigMapが`201`で作れてしまう |

### 提供済みのリソースにある仕様差(25件)

テストは最初の失敗で止まるので、直した先に別の差が見つかることがあります。

| 仕様差 | 件数 | 落ちるテスト | 方針 |
|---|---|---|---|
| 集合型のラベルセレクタ(`in`、`notin`、キーの有無)を`422`で断る | 4 | `Watchers`の4件 | 最初に直す。Watchの本体は動いていて、入口だけで落ちている |
| コレクションの`DELETE`が`405` | 4 | `ConfigMap`、`Secrets`、`Services`、`Events` | 2番目に直す |
| 送ったフィールドを保存しない(`ownerReferences`、`annotations`、`automountServiceAccountToken`、Eventの`series`) | 5 | GCの循環依存、`ServiceAccounts`の2件、`CSIVolumeSource`、`Events` | `annotations`は[Plan 0001](0001-coracle-mvp-control-plane.md#phase-2bの項目)のPhase 2bに従い、Secretの値をログへ出さない型を先に用意する |
| サブリソースが無い(Namespaceの`status`と`finalize`、Serviceの`status`) | 3 | `Namespaces`の2件、`Services` | `finalize`はNamespaceの二段の削除(Phase 2b)と一緒に設計する |
| `immutable`を無視し、変更を受け付ける | 2 | `ConfigMap`、`Secrets` | フィールドの保存と一緒に直す |
| 個別の`DELETE`が`405` | 2 | `Node Lifecycle`、`CSINodes` | Nodeは[ADR 0004](../adr/0004-node-incarnation-readiness-and-unserved-apis.md)の必須条件がそろうまで開かない。**意図した差**として残す |
| 制御面が作るはずの物を作らない(`default`のServiceAccount、`kube-root-ca.crt`) | 2 | `Namespaces`(Serviceの削除)、`ServiceAccounts` | Phase 2の前提。`default/kubernetes`のServiceも合わせて作る |
| 末尾に`/`が付いたDiscovery(`/apis/`)が`404` | 1 | `Discovery`(PreferredVersion) | 小さな修正で済む |
| Secretの空のキーを受け付ける | 1 | `Secrets` | ConfigMapの同じ検査も合わせて直す |
| 1970年より前の時刻を`400`で断る | 1 | `Lease` | テストは西暦1年の`renewTime`を送る。Coracleは`renewTime`をサーバーの時計で書き直すので、P4との両立を先に決める |

### 未提供のAPI(73件)

未提供のAPIは、[ADR 0004](../adr/0004-node-incarnation-readiness-and-unserved-apis.md)の決定どおり`404`を返しています。件数は、最初に当たった未提供のAPIで数えました。

| API | 件数 | 今の予定 |
|---|---|---|
| CRD(`apiextensions.k8s.io`) | 14 | Phase 2c([Plan 0001](0001-coracle-mvp-control-plane.md)) |
| `ResourceQuota` | 12 | 未定 |
| `Endpoints`、`EndpointSlice`、`Ingress`、`IngressClass`、`ServiceCIDR`、`IPAddress` | 9 | 未定 |
| `Deployment`、`ReplicationController`、`CronJob`、`PodDisruptionBudget` | 8 | `Deployment`と`ReplicaSet`はPhase 2c。ほかは未定 |
| `admissionregistration.k8s.io` | 7 | 未定 |
| `StorageClass`、`PersistentVolume`、`VolumeAttachment`、`CSIDriver`、`CSIStorageCapacity` | 7 | `CSIDriver`はPhase 2b。ほかは未定 |
| `PodTemplate` | 5 | 未定。LISTの分割(`limit`、`continue`)のテスト2件も、準備で`PodTemplate`を作るためここで落ちる |
| `SubjectAccessReview`の類、`TokenRequest`、`CertificateSigningRequest` | 4 | 未定 |
| `events.k8s.io`、`FlowSchema`の類、`LimitRange`、`RuntimeClass` | 7 | `RuntimeClass`はPhase 2b。ほかは未定 |

## Phase 2: 実クラスタとCIでの定常実行

1. 上の表の順で、提供済みのリソースの仕様差を小さなPRに分けて塞ぐ。ベースラインは同じPRで更新する。
2. `default`のServiceAccount、`kube-root-ca.crt`、`default/kubernetes`のServiceをCoracleが作る。ハーネスの補助と`--e2e-verify-service-account=false`を外す。
3. ワークフローの起動条件に`crates/`の変更を加え、結果が安定していることを確かめてから必須のゲートにする。
4. `hack/e2e/kubelet-e2e.sh`と同じ手順で実kubeletをつなぎ、`[NodeConformance]`のテストを足す。いまのCoracleはPodの`status`のうち`phase`しか保存しないので、`podIP`や`containerStatuses`を見るテストのために、保存の形を先に広げる。
5. 同じサブセットをCloudflareアダプタ(`workerd`)にも当て、2つのアダプタの合否が一致することを確かめる(P7)。

## Phase 3: 全件の実行

CNCFの認証では、対象の版のConformanceテストを1件も飛ばさずに通す必要があります。サブセットの通過は、適合の主張には使えません。`hydrophone`を動かすまでに、少なくとも次が要ります。

| 前提 | 今の状態 |
|---|---|
| protobufの要求と応答 | JSONだけを受け付ける |
| `ServiceAccount`のトークンの発行と、Podへの配布 | 未提供 |
| `ClusterRole`と`ClusterRoleBinding`のAPI | 未提供。認可は起動時の設定だけで決まる |
| Podのログと`exec` | Phase 2cのOutbound Reverse Tunnelで扱う |
| Service宛ての通信とクラスタDNS | 未提供。`Endpoints`と`EndpointSlice`が先に要る |
| 2台以上のNode | 実kubelet E2Eは1台で行っている |
| `/version`と実装の版の一致 | `v1.31.0-coracle`を固定で返す |

## 進捗

- [x] API適合サブセットの選定と実行ハーネス
- [x] ベースラインの記録とギャップの分類
- [x] opt-inのCIワークフロー
- [ ] Phase 2: 提供済みのリソースの仕様差の解消
- [ ] Phase 2: 実kubeletでの`[NodeConformance]`と、CIでの必須化
- [ ] Phase 3: `hydrophone`による全件の実行

## 参考文献

- [Plan 0001: Coracle MVPコントロールプレーン 計画書](0001-coracle-mvp-control-plane.md)
- [ADR 0004: Nodeの世代と認可、Readyの持ち主、未提供APIの404](../adr/0004-node-incarnation-readiness-and-unserved-apis.md)
- [Standalone隔離ランタイム 実kubelet接続 手順書](../runbooks/standalone-kubelet-e2e.md)
- [Kubernetes Conformance Tests](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/conformance-tests.md)
- [kubernetes-sigs/hydrophone](https://github.com/kubernetes-sigs/hydrophone)
- [CNCF Certified Kubernetesの提出手順](https://github.com/cncf/k8s-conformance/blob/master/instructions.md)
