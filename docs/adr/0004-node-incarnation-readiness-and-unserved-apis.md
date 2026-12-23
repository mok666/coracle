# ADR 0004: Node の世代と認可、Ready の持ち主、未提供 API の 404

- **Status**: Proposed(実装は Phase 2b)
- **Date**: 2026-12-23
- **Deciders**: `@mok666`
- **Related**: [Plan 0001](../plans/0001-coracle-mvp-control-plane.md)、[ADR 0001](0001-functional-core-and-dual-adapters.md)、[ADR 0003](0003-cloudflare-effect-journal-and-on-demand-alarm.md)、[ADR 0005](0005-vcluster-and-regional-clusters.md)

## Context

Issue #4 のレビューで、設計を決めてから直すべき問いが 3 つ残りました。どれも core の状態の持ち方に関わるため、Phase 2a では今の動きと決めた形だけを書き、実装は Phase 2b で行います。

| 問い | 今の動き | 困ること |
|---|---|---|
| 同じ名前で Node を登録し直したとき、前の Node の Pod をどう扱うか | Pod の束縛は Node の名前だけを持つ。`NodeRestriction` も名前だけを比べる | 作り直した Node(別の `uid`)が、前の Node に束縛された Pod と、その Pod が参照する Secret を読める |
| `Ready` は kubelet と core のどちらが決めるか | kubelet の status 更新も、Lease の更新と失効も、同じ `ready` を書き換える。Lease を更新すると core は `Ready=True` へ戻し、`conditions` を `Ready` の 1 件に置き換える | CNI の準備ができていない kubelet が `Ready=False` を報告しても、次の Lease 更新で `True` に戻り、Pod が割り当てられる。`MemoryPressure` などの条件も消える |
| kubelet が見に行く `RuntimeClass` と `CSIDriver` をどう返すか | API グループの Discovery に載せず、`404` を返す | kubelet は informer の LIST を再試行し続け、ログにエラーが残る |

1 つ目は、今は HTTP からは起きません。Node の `DELETE` を `405` で断っているからです。core の `delete_object` は Node も消せるので、`DELETE` を開く前に次の決定を実装する必要があります。

## Decision

### Node の世代は `uid` で表す

| 決めたこと | 中身 |
|---|---|
| 束縛に `uid` を持つ | Scheduler は `BindPod` の意図と Pod に、割り当てた時点の Node の `uid` を記録する。wire の `spec.nodeName` は名前のまま変えない |
| 認可は 2 つとも比べる | ノードの資格情報は名前(`system:node:<name>`)しか持たない。そこで `NodeRestriction` は「呼び出し元の名前 = 束縛先の名前」に加えて「束縛に記録した `uid` = いま登録されている Node の `uid`」を求める。どちらかが欠ければ `403`(P5、fail-closed)。これで守れるのは前の世代の Pod だけで、次の行と組で初めて成り立つ |
| 前の世代の資格情報を通さない | 上の照合は、呼び出し元がどの世代かを見ていない。旧 Node のトークンが生きていれば、後継の Node に新しく割り当てた Pod と、その Pod が参照する Secret まで読めてしまう。そこで Node の削除と同じ書き込みで旧資格情報を失効させるか、認証のときに資格情報の世代を今の Node と照合して、食い違えば `403` にする。登録(POST)、Lease、CSINode、開いたままの Watch にも同じ規則を掛ける |
| 前の世代の Pod は GC で消す | Node を消すとき、その `uid` に束縛された Pod の `MarkDeleting` を、Node の削除と同じ書き込みで durable queue に積む。Finalizer は尊重し、Facet への配送は今の outbox に載せる(P3) |
| Lease も世代に合わせる | Node を消すとき、同じ名前の Lease も消す。残った Lease で新しい Node が heartbeat 無しに `Ready` になるのを防ぐ(P4) |
| Node の `DELETE` は最後に開く | 上の 5 つと、下の「検証」の表の更新がすべてそろうまで `405` を返し続ける。とくに旧資格情報の失効または世代の照合は**必須条件**で、これを欠いたまま `DELETE` を開かない |

資格情報の世代には、Node の `uid` ではなく、トークンを発行するたびに変わる識別子を使います。Node の `uid` は登録するまで決まらないからです。Node は登録に使われた識別子を覚え、削除した世代の識別子は「失効済み」として残します。静的トークンファイルには `uid` の列がありますが、今の実装は読み飛ばしているので、この列を使うか別の発行の仕組みを作るかは Phase 2b で決めます。どちらの場合も、同じ名前で登録し直す機械には新しいトークンを配ります。

### `Ready` の値は kubelet、生死は core が持つ

| 事象 | 書く側 | 結果 |
|---|---|---|
| kubelet が status を更新する | kubelet | 報告された `conditions` をそのまま保存する |
| Lease が切れる | core | `Ready` だけを `Unknown`(`NodeStatusUnknown`)にする。ほかの条件は残す |
| Lease の更新が再開する | core | `Unknown` の間だけ、最後に kubelet が報告した値へ戻す。`True` を作り出さない |
| Pod を割り当てる | core | 「kubelet の報告が `Ready=True`」かつ「Lease が有効」の Node だけを選ぶ |

最後に報告された値は Node の列として持ちます。`Unknown` への変更は Lease の失効だけが行うため、2 つの書き手が同じ値を取り合うことはありません。Kubernetes の node-lifecycle-controller と同じ分け方です。

### `RuntimeClass` と `CSIDriver` は、提供するまで `404` を返す

- Discovery に載せない API は `404` とする。空の一覧は返さない。空の一覧は「対応していて 0 件」を意味し、作成や Watch を試すクライアントを誤らせる。
- 実 kubelet v1.34.0 は、2 つが `404` のままでも Node の登録から Pod の起動・削除まで動く(`hack/e2e/kubelet-e2e.sh`)。
- `spec.runtimeClassName` は落とさずに kubelet へ渡す。隔離用のランタイムを求める Pod が、黙って既定のランタイムで動くことを避けるためである。この Pod が kubelet で起動に失敗することは、まだ E2E で確かめていない。
- 提供するときは 1 種類ずつ、GET・LIST・WATCH と `NodeRestriction` の読み取り許可、両アダプタ、Scenario 6 をそろえて入れる。順は `RuntimeClass`、`CSIDriver` とする。

## Consequences

### Positive

- 作り直した Node が、前の Node の Pod と Secret に届かない。前の Node のトークンも、作り直した Node の Pod と Secret に届かない。
- `Ready=False` を報告した kubelet に Pod を割り当てない。
- 未対応の API を、対応しているように見せない。

### Negative / Trade-offs

- Pod と `BindPod` の保存形式が変わる。`uid` の無い既存の束縛は、読み込み時に今の Node の `uid` で埋める移行が要る。
- 同じ名前で Node を作り直すたびに、トークンを発行し直す手間が増える。失効済みの識別子も持ち続ける。
- Lease の失効で `Ready` が `False` ではなく `Unknown` になるので、Scenario 1 の期待値を変える。
- `RuntimeClass` と `CSIDriver` を入れるまで、kubelet のログに LIST の失敗が残る。

### 検証

| 不変条件 | 足すもの |
|---|---|
| P3 | TLA+ に Node の削除と再登録を足し、前の世代の Pod がいずれ消えることを確かめる |
| P4 | `stateright` に「`Ready=False` を報告した Node には束縛しない」を足す |
| P5 | Kani の `NodeRestriction` の証明に、束縛の `uid` の食い違いを拒む場合と、資格情報の世代の食い違いを拒む場合を足す |
| P5(E2E) | Red Team のテストに「Node を削除して同じ名前で登録し直した後、旧トークンで新しい Pod、参照先の Secret、Lease を読み書きすると拒まれ、旧トークンでの再登録も拒まれる」を両アダプタで足す |

## Alternatives Considered

| 案 | 却下した理由 |
|---|---|
| 同じ名前の Node の再登録を断る | 故障した機械の入れ替えができない |
| 前の世代の Pod を新しい Node が引き継ぐ | 新しい機械にはコンテナもローカルのデータも無い。Secret を読める範囲も広がる |
| ノードのトークンに `uid` を入れる | トークンは Node の登録より前に配るので、その時点で `uid` が決まっていない |
| `Ready` を core だけが決める | CNI やランタイムの不調は kubelet にしか分からない |
| 空の一覧を返して kubelet のログを静める | 対応していない API を対応済みと見せることになる |
