---
title: Standalone隔離ランタイム 実kubelet接続 手順書
status: current
updated: 2026-12-23
sources:
  - docs/plans/0001-coracle-mvp-control-plane.md
  - docs/adr/0001-functional-core-and-dual-adapters.md
  - docs/adr/0002-formal-verification-stack.md
  - hack/e2e/kubelet-e2e.sh
---

# Standalone隔離ランタイム 実kubelet接続 手順書

Adapter 2(`coracle-local`)をLinuxまたはWSL2上で起動し、`coracle_wasm.wasm`隔離子Facetと独立SQLiteファイル群に対して実kubeletおよび`kubectl`を接続するための手順を示す文書。

[toc]

## 結論(実行の全体像)

`coracle-local`は、親Supervisor(`cluster.sqlite`)とNamespace別`wasmtime`隔離子Facet(`facets/ns-<name>.sqlite`)を単一コマンドで起動します。本手順書ではビルド、トークンファイルの作成、TLSでの起動と起動完了の確認、`kubeconfig`の生成、実kubelet接続を順に示します。組み込みの固定資格(`admin`、`node:<任意名>`)はありません。トークンファイルに登録したBearerトークンだけが認証を通り、未登録・空・改ざんされたトークンは`401`で拒否されます。

```mermaid
flowchart LR
    B["1. coracle_wasm.wasm をビルド"] --> T["2. トークンファイルを作る"]
    T --> S["3. coracle-local を起動(自己署名 TLS)"]
    S --> H["4. /healthz が ok を返すまで待つ"]
    H --> K["5. kubeconfig を生成(CA 埋め込み、トークンは標準入力)"]
    K --> L["6. 実 kubelet / kubectl を接続"]
```

## 前提条件とデータ配置

実kubelet接続にはLinuxカーネル環境(LinuxホストまたはWSL2 Ubuntu)とRustツールチェイン(`wasm32-unknown-unknown`ターゲット導入済み)が必要です。起動後のデータ配置は以下の表のとおりです。

| パス | 役割 | 隔離単位 |
|---|---|---|
| `target/wasm32-unknown-unknown/release/coracle_wasm.wasm` | 子Facet実行バイナリ(ホストインポート0件) | Adapter 1(`workerd`)と共通のWasm成果物 |
| `<data-dir>/cluster.sqlite` | 親Supervisor用SQLite(WAL) | `Nodes`、`Leases`、`Namespaces`、グローバルRV |
| `<data-dir>/facets/ns-<name>.sqlite` | 子Facet用SQLite(WAL) | Namespace単位の`Pods`、`Secrets`、`ConfigMaps`等 |
| `<data-dir>/tls/ca.crt`、`server.crt`、`server.key` | 自己署名TLSの証明書と鍵(0600) | 初回起動時に作成。CAの秘密鍵は保存しない |
| `<data-dir>/.coracle.lock` | データディレクトリの排他ロック | 同じディレクトリでの二重起動を拒否 |
| `tokens.csv` | Kubernetes静的トークンファイル形式(`token,user,uid,"groups"`) | 起動時に読み込み、定数時間で照合 |

トークンファイルの利用者名と所属グループは次の表のとおり識別子へ対応付けられます。トークンは16〜4096バイトで、空白と制御文字を含められません。

| トークンファイルの記述 | 識別子 | 認可 |
|---|---|---|
| グループ`system:masters` | `ClusterAdmin` | 全操作 |
| 利用者`system:node:<name>` | `Node(<name>)` | `NodeRestriction`(自ノードのNode・Lease、`metadata.name=<name>`で絞ったNodeのLIST/Watch、自ノードのCSINode、束縛Podのstatus更新、参照Secret・ConfigMapの取得のみ) |
| 利用者`system:serviceaccount:<ns>:<name>` | `ServiceAccount` | RBAC |
| その他 | `User` | RBAC |

再起動すると、保存済みの子Facet(`facets/ns-*.sqlite`)と親側の未完了intent(`MarkDeleting`等)を復元してから要求を受け付けます。再起動前の`resourceVersion`からのWatch再開には`410 Gone`が返るため、クライアントはLISTからやり直します。

## 起動とkubeconfig生成の手順

既定の待ち受けはTLSです。証明書を指定しなければ、初回起動時に`<data-dir>/tls/`へ自己署名のCA証明書(`ca.crt`)とサーバー証明書・鍵(`server.crt`、`server.key`、いずれも0600)を作ります。作るのはデータディレクトリのロックを取った後で、一時ディレクトリに書いてfsyncしてから`tls/`へ一度に改名します。再起動時は、3つのファイルがそろい、鍵が証明書と合い、サーバー証明書が保存したCAで検証でき、必要な名前(`localhost`、ループバック、bindのIP、`--tls-san`)をすべて含むときだけ使い回します。どれかが欠けたり壊れたりしていれば、まとめて作り直します。CAの秘密鍵は保存しないので、作り直すとCAも変わり、kubeconfigの生成からやり直します。kubeconfigの生成はこの`ca.crt`を`certificate-authority-data`へ埋め込むため、サーバーを一度起動してから行います。client-goは`http://`の接続先にBearerトークンを送らないので、実kubeletは必ずHTTPSでつなぎます。

```bash
# 1. 共通 wasm32 バイナリと coracle-local をビルドする
cargo build --target wasm32-unknown-unknown -p coracle-wasm --release
cargo build -p coracle-local --bin coracle-local
BIN=target/debug/coracle-local

# 2. 推測できない乱数トークンでトークンファイルを作る
#    umask 077 を先に設定し、ファイルが作られた瞬間から所有者だけが読める(0600)ようにする。
umask 077
NODE_TOKEN=$(openssl rand -hex 32)
ADMIN_TOKEN=$(openssl rand -hex 32)
cat > tokens.csv <<CSV
${ADMIN_TOKEN},admin,1,"system:masters"
${NODE_TOKEN},system:node:worker-1,2,"system:nodes"
CSV

# 3. Standalone 隔離ランタイムを起動する(自己署名 TLS、実時間の時計と定期コントローラ付き)
"$BIN" --bind 127.0.0.1:6443 --data-dir ./coracle-data --token-auth-file ./tokens.csv &

# 4. CA 証明書ができ、/healthz が ok を返すまで待つ(最長 60 秒)。待たずに次へ進むと、
#    ca.crt がまだ無く kubeconfig の生成に失敗する。
for _ in $(seq 1 60); do
  [ -s coracle-data/tls/ca.crt ] \
    && curl -fs --cacert coracle-data/tls/ca.crt https://127.0.0.1:6443/healthz && break
  sleep 1
done

# 5. kubeconfig を生成する。トークンはコマンドの引数に出さず、標準入力(-)か 0600 のファイルで渡す。
printf '%s\n' "$NODE_TOKEN"  | "$BIN" --bind 127.0.0.1:6443 --data-dir ./coracle-data \
  --print-kubeconfig --token-file - > kubelet.kubeconfig
printf '%s\n' "$ADMIN_TOKEN" | "$BIN" --bind 127.0.0.1:6443 --data-dir ./coracle-data \
  --print-kubeconfig --token-file - > admin.kubeconfig
ls -l tokens.csv kubelet.kubeconfig admin.kubeconfig   # すべて -rw------- であることを確かめる
```

`printf`はシェルの組み込みなので、トークンはプロセスの引数一覧に現れません。kubeconfigとトークンファイルは`.gitignore`の対象(`*.kubeconfig`、`kubeconfig-*`、`tokens.csv`など)ですが、リポジトリの外に置くことを勧めます。起動後はスケジューラ、Lease失効判定、親から子Facetへのintent再送が`--controller-interval-ms`(既定1000、0は拒否)ごとに動きます。

TLSに関わる起動オプションは次の表のとおりです。

| オプション | 用途 |
|---|---|
| `--tls-cert FILE --tls-key FILE [--tls-ca-file FILE]` | 既存の証明書と鍵を使う(2つは組で指定する) |
| `--tls-san NAME` | 自己署名証明書へ追加するSAN(DNS名またはIP、複数可) |
| `--server URL` | kubeconfigへ書く接続先(既定は`https://<bind>`) |
| `--insecure-plaintext` | 平文HTTP。loopbackの`--bind`に限り起動でき、実kubeletのトークン認証は通らない(試験用) |

トークンを入れ替えるときは、`tokens.csv`の行を書き換えてサーバーを再起動し、古いトークンを含むkubeconfigを消します。トークンファイルは起動時にだけ読み込むため、再起動するまで古いトークンが有効です。

## 実kubelet接続コマンド(Linux / WSL2)

確認したkubeletの版は**v1.34.0**で、CIの`kubelet-e2e`ジョブが同じ手順をPRごとに実行します(`hack/e2e/kubelet-e2e.sh`)。kubeletの設定は`hack/e2e/kubelet-config.yaml`を使います。この設定には次の2点が必須です。

| 設定 | 値 | 理由 |
|---|---|---|
| `contentType` | `application/json` | kubeletの既定はprotobufで、coracle-localはJSONの本文だけを受け付ける |
| `configMapAndSecretChangeDetectionStrategy` | `Get` | `NodeRestriction`(P5)はノードに束縛したPodが参照するSecret・ConfigMapの個別GETだけを許し、Namespace全体のWatchを許さない |

containerdのCRIプラグインを有効にし(Docker同梱のcontainerdは既定で無効)、CNIを入れてから、kubeletを起動します。kubeletは実行環境のネットワークが準備できるまでNodeを`Ready=False`と報告するので、CNIの無いホストではNodeがReadyになりません。CNIの設定例は`hack/e2e/10-coracle-bridge.conflist`(bridge、host-local、portmap、loopback)です。トークンは`system:node:worker-1`に対応付けられ、`NodeRestriction`で自ノード以外の操作を拒否します。

```bash
sudo mkdir -p /opt/cni/bin /etc/cni/net.d
containerd config default | sed 's/SystemdCgroup = false/SystemdCgroup = true/' \
  | sudo tee /etc/containerd/config.toml >/dev/null
curl -fsSL https://github.com/containernetworking/plugins/releases/download/v1.6.2/cni-plugins-linux-amd64-v1.6.2.tgz \
  | sudo tar -xz -C /opt/cni/bin
sudo install -m 0644 hack/e2e/10-coracle-bridge.conflist /etc/cni/net.d/
sudo systemctl restart containerd

sudo kubelet \
  --kubeconfig=./kubelet.kubeconfig \
  --config=./hack/e2e/kubelet-config.yaml \
  --hostname-override=worker-1 \
  --register-node=true
```

| 確認項目 | 確認コマンド | 期待結果 |
|---|---|---|
| ヘルスチェック | `curl -s --cacert coracle-data/tls/ca.crt https://127.0.0.1:6443/healthz` | `ok`が返る |
| Node登録とReady | `curl --cacert coracle-data/tls/ca.crt -H "Authorization: Bearer ${ADMIN_TOKEN}" https://127.0.0.1:6443/api/v1/nodes/worker-1` | `Ready`条件が`True` |
| Leaseの更新 | 同じ方法で`/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker-1`を2回取る | `spec.renewTime`が約10秒ごとに進む |
| 匿名の拒否 | `curl --cacert coracle-data/tls/ca.crt https://127.0.0.1:6443/api/v1/nodes` | `403`(匿名は認可で拒否) |
| CSINode | 同じ方法で`/apis/storage.k8s.io/v1/csinodes/worker-1`を取る | kubeletが作ったCSINodeが返る(作れないとkubeletは約16秒で終了する) |
| Node informer | kubeletのログに`failed to list *v1.Node`が出ない | `fieldSelector=metadata.name=worker-1`のLIST/Watchが通る |
| 固定資格の拒否 | `curl --cacert coracle-data/tls/ca.crt -H "Authorization: Bearer admin" https://127.0.0.1:6443/api/v1/nodes` | `401`(`Status`、`reason: Unauthorized`) |
| 子Facet SQLite分離 | 管理者で`POST /api/v1/namespaces`(`metadata.name: e2e`)の後に`ls ./coracle-data/facets/` | `ns-e2e.sqlite`が作られる |

CIの`hack/e2e/kubelet-e2e.sh`は、上の確認に続けてPlan 0001のScenario 1〜5を実kubelet 1台で確かめます。PodのRunningはテストがPATCHで作るのではなく、kubeletがcontainerdでコンテナを実際に起動して報告したものです。

| シナリオ | スクリプトの操作 | 期待結果 |
|---|---|---|
| Scenario 2 | 実行ごとに名前の変わるNamespace(`e2e-<乱数>`)にPod `web`(`registry.k8s.io/pause`、Secret `app-ref`をvolumeで参照)を作る | Schedulerが`worker-1`へ割り当て、kubeletが`fieldSelector=spec.nodeName`のWatchで受けてコンテナを起動し、`Running`になる。containerdに`io.kubernetes.pod.name=web`のコンテナがある |
| Scenario 4 | ノードのトークンで他Node・他ノードのLease・参照されていないSecret・Secret一覧を取る | すべて`403`。参照されているSecretと自Nodeは`200` |
| Scenario 5 | ConfigMapを古い`resourceVersion`でPUTし、作成時のRVからWatchを再開する | `409`で更新されない。Watchは`MODIFIED`→`ADDED`×3をRV順に欠落なく届ける |
| Scenario 3 | Finalizer付きPod `gc`を削除し、kubeletがコンテナを止めた後に`coracle-local`を再起動してからFinalizerを外す | 再起動後も削除中のまま残り、Finalizerを外すとGCで`404`になる |
| Scenario 5(続き) | 再起動前のRVからWatchする | `410 Gone` |
| Scenario 2(続き) | 再起動した`coracle-local`へ新しいPod `after`を作る | つなぎ直したkubeletがコンテナを起動し、`Running`になる |
| Scenario 3(続き) | Pod `web`と`after`を削除する | どちらも`404`になり、containerdのコンテナも残らない |
| Scenario 1(続き) | kubeletを止める | Leaseが切れてNodeが`Ready=True`でなくなる |

途中で失敗したときは、この実行が作ったPodのコンテナだけを消します。Namespaceの名前とPodの`uid`の両方が合う物に限るので、同じcontainerdにあるほかのコンテナには触れません。

Node登録とLease更新は親ストアの操作なので、それだけでは子Facetは作られません。空の`coracle-data`から始めたときは、先にNamespaceを作ってからSQLiteファイルを確かめます。

## 旧版へ戻すときのCSINode注釈の保全

CSINodeの`metadata.annotations`を保存するのは、Phase 2a(#6)からです。それより前の版は注釈を読み飛ばすので、旧版に戻してから同じCSINodeが更新されると、注釈の無い内容で上書きされます。新しい版へ戻しても、上書きされた値は戻りません。両アダプタに共通の制約なので、旧版へ戻す前に`hack/csinode-annotations.sh`で控えを取り、新しい版へ戻した後に書き戻します。**控えを取れるまで、旧版へ切り替えてはいけません。**

```bash
export CORACLE_SERVER=https://127.0.0.1:6443
export CORACLE_CA_FILE=coracle-data/tls/ca.crt
export ADMIN_TOKEN                      # グループ system:masters のトークン
BACKUP=csinode-annotations.$(date +%Y%m%d-%H%M%S).json

# 1. kubelet を止めて書き込みを止め、控えを取る。
#    「BACKUP OK」が出なければここで止め、旧版へ切り替えない。
hack/csinode-annotations.sh backup "$BACKUP" && echo "BACKUP OK"

# 2. 一覧に全ノードが載り、注釈の数が合うことを確かめてから、旧版へ切り替える

# 3. 新しい版へ戻した後、kubelet を起動する前に書き戻す
hack/csinode-annotations.sh restore "$BACKUP" && echo "RESTORE OK"

# 4. もう一度実行し、すべて ok(または理由の分かる skip)になることを確かめて、kubelet を起動する
hack/csinode-annotations.sh restore "$BACKUP" && echo "VERIFIED"
```

Cloudflareアダプタでの接続先と認証は[Cloudflare側の手順書](cloudflare-do-facets-e2e.md#旧版へ戻すときの-csinode-注釈の保全)に示します。スクリプトは次の規則で動きます。

| 場面 | 動き |
|---|---|
| 控えの取得に失敗した(接続できない、`200`以外、`CSINodeList`でない) | 控えを作らず、`0`以外で終わる。検証を通った内容だけを、一時ファイルからの改名で控えにする |
| 同じ名前の控えがある | 上書きせずに断る。旧版へ戻した後に取り直して、注釈の無い内容で控えを潰すことを防ぐ |
| 書き戻す鍵 | 控えにあって今は無い鍵だけ。今ある値は変えない |
| 読んだ後にほかの書き手がCSINodeを変えた | PATCHに読んだ時点の`resourceVersion`を付けるので、`409 Conflict`で断られる。読み直して、欠けた鍵を判定し直す(5回まで) |
| CSINodeが作り直された(`uid`が違う)、消えた | 書かずに`skip`と出す |
| 控えを取った接続先と違う | 書かずに断る |

## 参考文献

- [Plan 0001: Coracle MVPコントロールプレーン 計画書](../plans/0001-coracle-mvp-control-plane.md)
- [ADR 0001: Pure Rust Functional Core and Dual-Adapter Architecture](../adr/0001-functional-core-and-dual-adapters.md)
