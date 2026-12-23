# ADR 0003: Cloudflare アダプタの効果ジャーナル、outbox、オンデマンド alarm と共有の HTTP 境界

- **Status**: Accepted
- **Date**: 2026-12-14
- **Deciders**: `@mok666`
- **Related**: [Plan 0001](../plans/0001-coracle-mvp-control-plane.md)、[ADR 0001](0001-functional-core-and-dual-adapters.md)、[ADR 0002](0002-formal-verification-stack.md)、[手順書](../runbooks/cloudflare-do-facets-e2e.md)

## Context

Phase 1c では、Adapter 2(Standalone)と同じ `wasm32` バイナリで Adapter 1(Cloudflare Workers + Durable Objects + `ctx.facets`)を作り、2 つが同じ振る舞いをすること(Scenario 6、P7)を示す必要がありました。課題は次の 4 つでした。

- Phase 1b の HTTP 境界(ルーティング、認証、wire の形、Patch、DeleteOptions、Watch の射影)は `coracle-local` の `axum` の中にあり、Adapter 1 から使えなかった。TS 殻に書き直すと、K8s の振る舞いが片方のアダプタにだけ入る(ADR 0001 の禁止事項)。
- `wasm32` のコアは I/O を持てない。一方で親 DO は、評価の結果を DO SQLite に書き、子 Facet(別の DO と別の SQLite)へ配る必要がある。親と子の書き込みは 1 つのトランザクションにならない(P3)。
- Lease の失効、未完了の意図の再送、配送の再試行を、何かが定期的に回す必要がある。
- Watch は DO が眠っても切れずに続く必要がある(WebSocket Hibernation)。

## Decision

| 決めたこと | 中身 |
|---|---|
| 共有の HTTP 境界 `coracle-api` | I/O の無いクレートに `dispatch` を置き、ルーティング、Bearer 認証、wire、Patch、DeleteOptions、Watch の射影、有界の Watch 履歴を持たせる。Adapter 2 の `axum` は fallback 1 つからこれを呼び、Adapter 1 は同じ物を wasm の中で呼ぶ |
| 親ランタイムの効果ジャーナル | `coracle-wasm` に `coracle_parent_eval` を足す。ポートは書き込みを記録するだけの実装(`JournalStore`、`MirrorFacets`、`StreamWatchBus`、`HostClock`)で、1 回の評価ごとに `Effects`(RV、Cluster SQLite への書き込み、未完了の意図、Facet への操作、Watch のフレーム)を返す。import は 0 のまま |
| 1 トランザクションで書く | TS 殻は `Effects` を `transactionSync` で Cluster SQLite と outbox に書いてから応答する。親が覚えた時点で書き込みは確定し、読みは親から返す |
| outbox による子への配送 | Facet ごとに直列(FIFO)に配り、失敗は 1 秒から倍々に 60 秒までの backoff で再送する。backoff 中の先頭より後ろの行は、新しい書き込みも含めて先頭の再送時刻まで待つ。子は配られた行を guest で検証してから、`rv` が下がらない条件付きの upsert で書く。再送しても同じ状態になる(冪等) |
| 確定と同時に張る alarm | `transactionSync` の直後に await を挟まず、確定した期限(Lease の期限、意図、outbox、止まった Facet の再試行)と、配送中なら `now + 1 秒` の保険のうち早い方へ alarm を前倒しする。DO の書き込みの合体(write coalescing)で、確定した中身と alarm が 1 つの書き込みになってから、RPC が出たり親が止まったりする。期限内に配り終えれば、そのあとの `rearm()` が正確な時刻へ張り直す |
| alarm の失敗 | alarm の処理が例外を出したら自分で捕まえ、backoff を付けて alarm を張り直す(プラットフォームの再試行の上限に任せない)。処理の途中で落ち続けてプラットフォームが alarm を捨てた場合も、次に DO が起きたとき(どの要求でも)コンストラクタが持続した期限から alarm を張り直す |
| 止まった Facet の再試行 | auto モードでは、`abort()` した Facet を 1 秒後から倍々(1 秒、2 秒、4 秒、最大 60 秒)の backoff で alarm が `get()` で起こしに行く。再試行の時刻と回数は Facet ごとに `facets` の行に持ち(`facets_probe` インデックス)、時刻が来た Facet だけを起こす。ほかに期限が無くても alarm は残り、戻れば外れる |
| Watch の期限 | alarm はコントローラーを回す前に、期限を過ぎた Watch を閉じる。送る時にも期限を見て、過ぎていれば送らずに閉じる |
| オンデマンド alarm を 1 本 | 次の期限を `min(Lease の最短期限, 未完了の意図の次の再送, outbox の次の再送)` で求め、`setAlarm` は 1 本だけ張る。何も残っていなければ張らず、張ってあれば消す。Lease を更新するたびに期限が後ろへ動く(デッドマン・スイッチ)。期限は列のインデックス(`objects_lease_expiry`、`pending_intents (state, next_retry_at)`、`outbox (next_attempt_at)`)で引き、全表を走査しない |
| 掃いた時刻で Lease を数える | alarm の期限には、最後に controllers が回った時刻より後に切れた Lease を数える。期限切れから alarm が鳴るまでの間に要求が来て alarm を張り直しても、まだ掃いていない Lease が期限に残るので、alarm は外れない |
| `abort()` からの再起動 | alarm は abort 済みの Facet を `get()` で起こし、応えたら `facet_recover` を流して、その Facet 宛ての意図を再送する |
| Watch | Chunked の Watch と、`acceptWebSocket` による Hibernation 対応の WebSocket の Watch を持つ。殻は wasm が Watch を登録した直後、await を挟まずに自分の側にも登録するので、並行した書き込みのフレームは必ず初期リストの後に届く。Chunked の初期リストはクライアントが読む分だけ順に出し、未読の上限(1,024)はそのあとのライブのフレームにだけ掛ける。WebSocket は attachment に Watch の位置と仕様を持ち、DO が起き直したら復元する。セレクタで落ちたイベントでも位置は進め、attachment に書く。位置が保持している履歴より古ければ 410 を送って閉じる |
| 定期 bookmark | Chunked は 30 秒ごとの `setInterval` で送る。WebSocket では timer も alarm も使わない(どちらも DO の眠りを妨げる)。RV は書き込みでしか進まないので、購読範囲(Watch している種別と Namespace)の書き込みがセレクタで落ちたときに、最後に RV を送ってから 30 秒たっていれば `BOOKMARK` を送る。送った時刻は attachment に持つ |
| bookmark のきっかけにする書き込み | 購読範囲の中だけに限る。範囲外の書き込みでフレームを送ると、権限の無い Namespace や種別に書き込みがあった時刻を知らせてしまうからである。範囲の判定は `coracle-api` の `WatchStream::covers` が行い、殻は結果(`in_scope`)に従う。`BOOKMARK` に載る RV はクラスタ全体の値で、これは LIST の応答や通常のイベントと同じである。`fieldSelector` で絞った Node の Pod Watch では、ほかの Node の Pod に変更があったことが、Watch 1 本につき 30 秒に 1 回まで分かる。Pod の名前や Node は載らない |
| bookmark が保証しないこと | 再接続のときに取り直す量の上限は保証しない。範囲外の書き込みしか無い間や、間隔の途中で書き込みが止まった後は、`BOOKMARK` が出ないままクライアントの RV が古くなる。Watch の履歴はメモリにだけ持つので、親のランタイムが作り直されると、古い RV からの再接続は `410` になり、クライアントは LIST からやり直す。attachment の位置で続けられるのは、切れていない同じ接続だけである |
| 検証 | 配送の経路(確定、RPC、応答の確認、alarm の張り直し、親の停止、例外、プラットフォームによる alarm の破棄と起床時の張り直し、分断)を `spec/tla/CoracleOutboxAlarm.tla` で TLC にかける。安全性は「Facet は確定した書き込みの先頭からの列だけを持つ」「未配送があれば alarm が張られている(プラットフォームが捨てた直後だけは、次の起床で張り直すまでの間を除く)」、活性は「いずれ全部配られ、alarm は外れたままになる」。活性は「alarm を捨てられた DO もいずれ起こされる」を前提に置く。TS 殻の実装は workerd のテスト(`test/workers`)で同じ規約を確かめる |

## Consequences

### Positive

- K8s の振る舞いは Rust の 1 か所にだけあり、TS 殻は I/O の配線だけになった。Scenario 6 で、2 つのアダプタの状態コード、本文、Watch のフレームが一字一句同じであることを CI で確かめている。
- 親と子の非アトミックな境界は、outbox と冪等な upsert で収束する(P3)。分断と abort を workerd のテストで確かめている。
- アイドルのクラスタは alarm を張らないので、課金と起床が起きない。

### Negative / Trade-offs

- 親は毎回 `Effects` を JSON で wasm の外へ出すので、書き込みの多い要求ではシリアライズの手間が増える。
- 子 Facet の SQLite は親の書き込みを後から追う写しになる。親が正で、子は outbox が空になった時点で追いつく。
- Pod 削除の猶予期限は core に無いので、alarm の期限にはまだ入れていない(Phase 2b)。
- 親のランタイムは、全 Facet の SQLite の写し(dump)を読めてから起動する。ある Facet の dump が失敗し続けると、親全体が起動できない。ただし失敗は `blockConcurrencyWhile()` の中で捕まえて外へ投げ直すので、DO はリセットされず、`alarm()` が backoff 付きで自分を張り直して再試行を続ける(workerd テスト (3e))。`ctx.facets` の子は親と同じ場所で動き、dump はその場の SQLite を読むだけなので、失敗し続けるのは同じ DO の保存域の故障に当たる。Adapter 2 も Facet の SQLite を開けなければ起動しない。障害を当の Namespace に閉じ込める(その Namespace だけ 503 にして、あとから読み込む)形は Phase 2b で扱う。
- Namespace の削除で Facet の保存域を消す(`ctx.facets.delete()`)のは outbox 経由で、親が Namespace を消して DELETED を出したあとになる。Adapter 2 は Facet の SQLite を消してから Namespace を消す。消す処理は同じ場所の呼び出しで、親の写しが正なので API から古い行は見えず、同じ名前の後継の Namespace への書き込みより前に FIFO で届く。二段にする(消えたことを殻が知らせてから Namespace を消す)と、空の Namespace の削除が Adapter 2 では即時、Cloudflare では Terminating になって Scenario 6 の等価が崩れるため、Phase 2b で core の側の二段の削除と合わせて扱う。
- outbox の行は、put の object の JSON を `row_json` 列にそのまま持ち、操作の JSON の中へ入れ直さない。入れ直すとエスケープが一段増え、DO SQLite の 1 行の上限に先に当たるため。

## Alternatives Considered

| 案 | 却下した理由 |
|---|---|
| TS 殻に HTTP のルーティングと Watch の射影を書く | K8s の振る舞いが Adapter 1 にだけ入り、ADR 0001 と P7 に反する。Scenario 6 の差の元になる |
| wasm から DO SQLite を host import で直接触る | import が 0 でなくなり、Adapter 2 の `wasmtime` 側にも同じ import が要る。コアの決定性と検証のしやすさを失う |
| 親と子を 1 つのトランザクションで書く | 別の DO の SQLite をまたぐトランザクションは無い。2 相コミットを自前で持つより、outbox と冪等な再送の方が単純で、TLA+ の P3 の模型にも合う |
| Cron Worker で毎分ポーリングする | 何も無いクラスタでも毎分起き、期限の粒度も 1 分に縛られる。オーナーの規約(2026-12-14)で禁止 |
| 期限ごとに別の alarm を張る | DO の alarm は 1 本しか持てない。最短の期限を 1 本に畳むのが唯一の形 |
