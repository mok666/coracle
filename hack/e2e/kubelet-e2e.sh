#!/usr/bin/env bash
# 実 kubelet を coracle-local(Standalone 隔離ランタイム、自己署名 TLS)へつなぎ、
# Plan 0001 の Scenario 1〜5 を実 kubelet 1 台で確かめる(Phase 1b の完了条件)。
#   S1: Node 登録・Ready・heartbeat Lease の更新、kubelet 停止後の NotReady への収束
#   S2: Pod 作成 → Scheduler の割り当て → kubelet が Watch で受けてコンテナを実際に起動し Running。
#       coracle-local の再起動後に作った Pod も同じ kubelet が起動する
#   S3: Finalizer 付き Pod の削除と、coracle-local の再起動をはさんだ GC の収束
#   S4: ノードのトークンで他 Node・参照されていない Secret が 403(fail-closed)
#   S5: 古い resourceVersion の更新が 409、Watch の欠落なき再開、再起動前の RV からの Watch が 410
# Linux(root で kubelet を動かせ、containerd の CRI が有効な環境)で実行する。
set -euo pipefail
trap 'echo "ERROR: line ${LINENO}: ${BASH_COMMAND}" >&2' ERR

KUBELET_VERSION="${KUBELET_VERSION:-v1.34.0}"
WORK="${WORK:-$(mktemp -d)}"
BIN="${CORACLE_BIN:-target/debug/coracle-local}"
WASM="${CORACLE_WASM:-target/wasm32-unknown-unknown/release/coracle_wasm.wasm}"
NODE=worker-1
ADDR=127.0.0.1:6443
# 実行ごとに違う Namespace。coracle の uid は作成時の RV から決まる連番で、別の回の実行と
# 重なりうるので、コンテナがこの実行の物かどうかは Namespace と Pod の uid の両方で見る。
NS="e2e-$(openssl rand -hex 4)"
declare -A POD_UID=() # Pod 名 → この実行で作った Pod の uid
umask 077

if [ ! -x "$WORK/kubelet" ]; then
  curl -fsSL -o "$WORK/kubelet" "https://dl.k8s.io/release/${KUBELET_VERSION}/bin/linux/amd64/kubelet"
  chmod 0700 "$WORK/kubelet"
fi

NODE_TOKEN=$(openssl rand -hex 32)
ADMIN_TOKEN=$(openssl rand -hex 32)
cat > "$WORK/tokens.csv" <<CSV
${ADMIN_TOKEN},admin,1,"system:masters"
${NODE_TOKEN},system:node:${NODE},2,"system:nodes"
CSV

CORACLE_PID=""
start_coracle() {
  "$BIN" --bind "$ADDR" --data-dir "$WORK/data" --wasm-path "$WASM" \
    --token-auth-file "$WORK/tokens.csv" >>"$WORK/coracle.log" 2>&1 &
  CORACLE_PID=$!
}
stop_coracle() {
  kill "$CORACLE_PID" 2>/dev/null || true
  wait "$CORACLE_PID" 2>/dev/null || true
  CORACLE_PID=""
}
wait_healthy() {
  for _ in $(seq 1 60); do
    [ -s "$WORK/data/tls/ca.crt" ] && curl -fsS --cacert "$WORK/data/tls/ca.crt" "https://${ADDR}/healthz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "ERROR: coracle-local did not become healthy"; return 1
}
start_coracle
KUBELET_PID=""
WATCH_PID=""
# kubelet を止め、終わるまで最長 30 秒待つ。
stop_kubelet() {
  local pid=$KUBELET_PID
  KUBELET_PID=""
  sudo kill "$pid" 2>/dev/null || true
  for _ in $(seq 1 30); do sudo kill -0 "$pid" 2>/dev/null || return 0; sleep 1; done
  echo "WARNING: kubelet (pid ${pid}) did not exit within 30s"
}
# containerd の Kubernetes 用 namespace にあるコンテナの ID。
container_ids() { sudo ctr -n k8s.io containers ls -q; }
# コンテナが属する Pod の「Namespace uid」。
container_pod() {
  sudo ctr -n k8s.io containers info "$1" 2>/dev/null \
    | jq -er '"\(.Labels["io.kubernetes.pod.namespace"] // "") \(.Labels["io.kubernetes.pod.uid"] // "")"'
}
# 途中で失敗したときに残る、この実行が作った Pod のコンテナだけを消す。
# 成功したときは kubelet が Pod の削除で片付け終えているので、消す物は無い。
remove_leftover_containers() {
  local ids id owner uid
  [ "${#POD_UID[@]}" -gt 0 ] || return 0
  if ! ids=$(container_ids); then
    echo "WARNING: could not list containers; leftovers of Namespace ${NS} were not removed"
    return 0
  fi
  for id in $ids; do
    owner=$(container_pod "$id") || continue
    for uid in "${POD_UID[@]}"; do
      if [ "$owner" = "${NS} ${uid}" ]; then
        echo "removing leftover container ${id} (Pod uid ${uid})"
        sudo ctr -n k8s.io tasks rm -f "$id" >/dev/null 2>&1 || true
        sudo ctr -n k8s.io containers rm "$id" >/dev/null 2>&1 || true
      fi
    done
  done
}
cleanup() {
  status=$?
  trap - ERR
  set +e
  if [ -n "$WATCH_PID" ]; then kill "$WATCH_PID" 2>/dev/null || true; fi
  if [ "$status" -ne 0 ]; then
    echo "----- coracle-local log -----"; tail -n 200 "$WORK/coracle.log" || true
    echo "----- kubelet log -----"; sudo tail -n 300 "$WORK/kubelet.log" || true
    echo "----- pods -----"; api "https://${ADDR}/api/v1/namespaces/${NS}/pods" 2>/dev/null | jq -c '.items[]? | {name: .metadata.name, node: .spec.nodeName, phase: .status.phase, del: .metadata.deletionTimestamp}' || true
  fi
  # コンテナを消した後に作り直されないよう、kubelet を先に止める。
  if [ -n "$KUBELET_PID" ]; then stop_kubelet; fi
  if [ -n "$CORACLE_PID" ]; then kill "$CORACLE_PID" 2>/dev/null || true; fi
  remove_leftover_containers
  exit "$status"
}
trap cleanup EXIT

wait_healthy
CA="$WORK/data/tls/ca.crt"
api() { curl -fsS --cacert "$CA" -H "Authorization: Bearer ${ADMIN_TOKEN}" "$@"; }
node_api() { curl -fsS --cacert "$CA" -H "Authorization: Bearer ${NODE_TOKEN}" "$@"; }
# HTTP の状態コードだけを返す(1 個目の引数はトークン)。
code_of() { local tok=$1; shift; curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" -H "Authorization: Bearer ${tok}" "$@"; }
expect_code() {
  local want=$1 what=$2; shift 2
  local got; got=$(code_of "$@")
  [ "$got" = "$want" ] || { echo "ERROR: ${what}: want HTTP ${want}, got ${got}"; exit 1; }
  echo "ok: ${what} -> ${got}"
}
# 引数は URL、本文、続けて curl の追加の引数。
json_post() { local url=$1 body=$2; shift 2; api -X POST -H 'Content-Type: application/json' "$@" "$url" -d "$body"; }
# この実行が作った Pod のコンテナの数。containerd に聞けなかったときは何も出さずに失敗し、
# 0 件とは区別する。
pod_containers() {
  local ids id owner n=0
  ids=$(container_ids) || return 1
  for id in $ids; do
    if ! owner=$(container_pod "$id"); then
      # 一覧を取った後に消えたコンテナは数えない。まだ在るのに読めないなら照会の失敗。
      ids=$(container_ids) || return 1
      if grep -qxF -- "$id" <<<"$ids"; then return 1; fi
      continue
    fi
    if [ "$owner" = "${NS} ${POD_UID[$1]}" ]; then n=$((n + 1)); fi
  done
  echo "$n"
}
# Pod のコンテナが無くなるまで最長 90 秒待つ。照会に失敗した回は「無くなった」と数えない。
wait_containers_gone() {
  local left
  for _ in $(seq 1 90); do
    left=$(pod_containers "$1") || left="unknown: containerd query failed"
    if [ "$left" = "0" ]; then return 0; fi
    sleep 1
  done
  echo "ERROR: Pod $1 still has containers (${left})"
  return 1
}
pod_url() { echo "https://${ADDR}/api/v1/namespaces/${NS}/pods/$1"; }
wait_pod_running() {
  local name=$1 pod phase node
  for _ in $(seq 1 180); do
    if pod=$(api "$(pod_url "$name")" 2>/dev/null); then
      phase=$(jq -r '.status.phase' <<<"$pod"); node=$(jq -r '.spec.nodeName // empty' <<<"$pod")
      if [ "$phase" = "Running" ] && [ "$node" = "$NODE" ]; then echo "Pod ${name} is Running on ${node}"; return 0; fi
    fi
    sleep 1
  done
  echo "ERROR: Pod ${name} did not reach Running on ${NODE}"; api "$(pod_url "$name")" | jq . || true; return 1
}

# トークンは引数に出さず、標準入力から渡す。
printf '%s\n' "$NODE_TOKEN" | "$BIN" --bind "$ADDR" --data-dir "$WORK/data" \
  --print-kubeconfig --token-file - >"$WORK/kubelet.kubeconfig"

sudo mkdir -p /var/lib/kubelet
sudo "$WORK/kubelet" \
  --kubeconfig="$WORK/kubelet.kubeconfig" \
  --config="$(pwd)/hack/e2e/kubelet-config.yaml" \
  --hostname-override="$NODE" \
  --register-node=true \
  --v=2 >"$WORK/kubelet.log" 2>&1 &
KUBELET_PID=$!

echo "waiting for Node ${NODE} to register and become Ready"
ready=""
for _ in $(seq 1 120); do
  if node=$(api "https://${ADDR}/api/v1/nodes/${NODE}" 2>/dev/null); then
    ready=$(jq -r '.status.conditions[]? | select(.type=="Ready") | .status' <<<"$node")
    [ "$ready" = "True" ] && break
  fi
  sleep 1
done
if [ "$ready" != "True" ]; then
  echo "ERROR: Node ${NODE} did not become Ready"
  api "https://${ADDR}/api/v1/nodes/${NODE}" | jq '.status.conditions' || true
  exit 1
fi
echo "Node ${NODE} is Ready"

lease_url="https://${ADDR}/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/${NODE}"
# kubelet の status で Node が先に Ready になることがあるので、Lease ができるまで待つ。
first=""
for _ in $(seq 1 60); do
  if lease=$(api "$lease_url" 2>/dev/null); then
    first=$(jq -r '.spec.renewTime' <<<"$lease")
    break
  fi
  sleep 1
done
[ -n "$first" ] || { echo "ERROR: heartbeat Lease ${NODE} was never created"; exit 1; }
echo "first renewTime: $first"
renewed=""
for _ in $(seq 1 60); do
  now=$(api "$lease_url" | jq -r '.spec.renewTime') || now="$first"
  if [ "$now" != "$first" ]; then renewed="$now"; break; fi
  sleep 1
done
[ -n "$renewed" ] || { echo "ERROR: heartbeat Lease was not renewed"; exit 1; }
echo "Lease renewed: $renewed"

# kubelet の Node informer(fieldSelector=metadata.name=<self> の LIST/Watch)が
# NodeRestriction を通っていること。
if sudo grep -q 'failed to list \*v1.Node' "$WORK/kubelet.log"; then
  echo "ERROR: kubelet's Node informer was refused"; exit 1
fi

# 匿名(トークン無し)は認可で 403、未登録トークンは認証で 401。
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" "https://${ADDR}/api/v1/nodes")
[ "$code" = "403" ] || { echo "ERROR: anonymous request returned $code"; exit 1; }
expect_code 401 "unregistered token" admin "https://${ADDR}/api/v1/nodes"

# 子 Facet の SQLite は Namespace を作ると現れる。
json_post "https://${ADDR}/api/v1/namespaces" \
  "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"${NS}\"}}" >/dev/null
[ -f "$WORK/data/facets/ns-${NS}.sqlite" ] || { echo "ERROR: facets/ns-${NS}.sqlite missing"; ls -l "$WORK/data/facets" || true; exit 1; }

PAUSE_IMAGE="${PAUSE_IMAGE:-registry.k8s.io/pause:3.10}"
pod_json() { # name, finalizers(JSON 配列), volumes(JSON 配列)
  cat <<JSON
{"apiVersion":"v1","kind":"Pod","metadata":{"name":"$1","namespace":"${NS}","finalizers":$2},
 "spec":{"containers":[{"name":"app","image":"${PAUSE_IMAGE}"}],"volumes":$3,
         "enableServiceLinks":false,"automountServiceAccountToken":false,
         "terminationGracePeriodSeconds":1}}
JSON
}
# Pod を作り、uid を控える。引数は pod_json と同じ。
# サーバーは応答の前に Pod を保存するので、応答を受け取れなくても kubelet がコンテナを起動しうる。
# そのときは名前で引き直して uid を控え、後始末の対象に入れてから失敗する。NS はこの実行だけの
# 名前なので、同じ名前の Pod はこの実行が作った物に限られる。
create_pod() {
  local uid
  if uid=$(json_post "https://${ADDR}/api/v1/namespaces/${NS}/pods" "$(pod_json "$@")" --max-time 30 \
    | jq -er '.metadata.uid'); then
    POD_UID[$1]=$uid
    return 0
  fi
  echo "ERROR: no usable response to creating Pod $1"
  for _ in $(seq 1 5); do
    if uid=$(api --max-time 5 "$(pod_url "$1")" 2>/dev/null | jq -er '.metadata.uid'); then
      POD_UID[$1]=$uid
      echo "Pod $1 was created anyway (uid ${uid}); its containers will be cleaned up"
      break
    fi
    sleep 1
  done
  return 1
}

echo "=== Scenario 2: Pod creation converges to Running through the kubelet's Watch ==="
secret_url="https://${ADDR}/api/v1/namespaces/${NS}/secrets"
json_post "$secret_url" '{"apiVersion":"v1","kind":"Secret","metadata":{"name":"app-ref"},"data":{"k":"dmFsdWU="}}' >/dev/null
json_post "$secret_url" '{"apiVersion":"v1","kind":"Secret","metadata":{"name":"unrelated"},"data":{"k":"c2VjcmV0"}}' >/dev/null
# kubelet と同じ fieldSelector の Watch を横で取り、Running への遷移が Watch で届くことも見る。
api -N "https://${ADDR}/api/v1/namespaces/${NS}/pods?watch=true&fieldSelector=spec.nodeName%3D${NODE}" \
  >"$WORK/pod-watch.log" 2>/dev/null &
WATCH_PID=$!
create_pod web '[]' '[{"name":"ref","secret":{"secretName":"app-ref"}}]'
wait_pod_running web
[ "$(pod_containers web)" -ge 1 ] || { echo "ERROR: no containerd container for Pod web"; sudo ctr -n k8s.io containers ls || true; exit 1; }
echo "containerd runs Pod web's container"
# GET で Running が見えた時点では、Watch のフレームはまだ curl がファイルへ書く途中のことがある。
seen=""
for _ in $(seq 1 30); do
  if grep -q '"type":"ADDED"' "$WORK/pod-watch.log" && grep -q '"phase":"Running"' "$WORK/pod-watch.log"; then
    seen=1; break
  fi
  sleep 1
done
[ -n "$seen" ] \
  || { echo "ERROR: the spec.nodeName Watch did not deliver the Running Pod within 30s"; cat "$WORK/pod-watch.log"; exit 1; }
kill "$WATCH_PID" 2>/dev/null || true; WATCH_PID=""

echo "=== Scenario 4: NodeRestriction is fail-closed for the kubelet's token ==="
expect_code 200 "node reads its own Node" "$NODE_TOKEN" "https://${ADDR}/api/v1/nodes/${NODE}"
expect_code 403 "node reads another Node" "$NODE_TOKEN" "https://${ADDR}/api/v1/nodes/worker-2"
expect_code 403 "node reads another node's Lease" "$NODE_TOKEN" "https://${ADDR}/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker-2"
expect_code 200 "node reads a Secret its Pod references" "$NODE_TOKEN" "${secret_url}/app-ref"
expect_code 403 "node reads an unreferenced Secret" "$NODE_TOKEN" "${secret_url}/unrelated"
expect_code 403 "node lists every Secret" "$NODE_TOKEN" "${secret_url}"
if node_api "${secret_url}/unrelated" 2>/dev/null | grep -q 'c2VjcmV0'; then
  echo "ERROR: unreferenced Secret data leaked to the node"; exit 1
fi

echo "=== Scenario 5: CAS conflicts and Watch resume ==="
cm_url="https://${ADDR}/api/v1/namespaces/${NS}/configmaps"
cm=$(json_post "$cm_url" '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cas"},"data":{"v":"0"}}')
rv0=$(jq -r '.metadata.resourceVersion' <<<"$cm")
api -X PUT -H 'Content-Type: application/json' "${cm_url}/cas" \
  -d "$(jq -c '.data.v="1"' <<<"$cm")" >/dev/null
expect_code 409 "update with a stale resourceVersion" "$ADMIN_TOKEN" -X PUT -H 'Content-Type: application/json' \
  "${cm_url}/cas" -d "$(jq -c '.data.v="2"' <<<"$cm")"
[ "$(api "${cm_url}/cas" | jq -r '.data.v')" = "1" ] || { echo "ERROR: the stale update was applied"; exit 1; }
# rv0 から再開した Watch は、その後の変更を欠落も逆転もなく届ける。
api -N --max-time 5 "${cm_url}?watch=true&resourceVersion=${rv0}" >"$WORK/cm-watch.log" 2>/dev/null &
resume_pid=$!
sleep 1
for n in a b c; do
  json_post "$cm_url" "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"w-${n}\"}}" >/dev/null
done
wait "$resume_pid" 2>/dev/null || true
got=$(jq -r '"\(.type) \(.object.metadata.name)"' "$WORK/cm-watch.log" | tr '\n' ',')
[ "$got" = "MODIFIED cas,ADDED w-a,ADDED w-b,ADDED w-c," ] \
  || { echo "ERROR: resumed Watch delivered [$got]"; exit 1; }
rvs=$(jq -r '.object.metadata.resourceVersion' "$WORK/cm-watch.log" | tr '\n' ' ')
sort -n -C <<<"$(tr ' ' '\n' <<<"$rvs" | sed '/^$/d')" || { echo "ERROR: Watch RVs out of order: $rvs"; exit 1; }
echo "resumed Watch: $got (rv $rvs)"
rv_before_restart=$(api "${cm_url}/cas" | jq -r '.metadata.resourceVersion')

echo "=== Scenario 3: Finalizer + partial failure (coracle-local restart) converge to GC ==="
create_pod gc '["e2e.coracle.dev/hold"]' '[]'
wait_pod_running gc
term=$(api -X DELETE "$(pod_url gc)")
[ "$(jq -r '.metadata.deletionTimestamp // empty' <<<"$term")" != "" ] || { echo "ERROR: DELETE did not mark Pod gc terminating"; exit 1; }
# kubelet が Watch で削除を受け、コンテナを実際に止める。
wait_containers_gone gc
echo "kubelet stopped Pod gc's containers; the Finalizer still holds the object"
[ "$(api "$(pod_url gc)" | jq -r '.metadata.finalizers[0]')" = "e2e.coracle.dev/hold" ]
# 部分障害: Finalizer が残ったまま親 Supervisor を落として起こし直す。
stop_coracle
start_coracle
wait_healthy
echo "coracle-local restarted on the same data directory"
api "$(pod_url gc)" | jq -e '.metadata.deletionTimestamp != null' >/dev/null
api -X PATCH -H 'Content-Type: application/merge-patch+json' "$(pod_url gc)" \
  -d '{"metadata":{"finalizers":null}}' >/dev/null
gone=""
for _ in $(seq 1 60); do
  if [ "$(code_of "$ADMIN_TOKEN" "$(pod_url gc)")" = "404" ]; then gone=1; break; fi
  sleep 1
done
[ -n "$gone" ] || { echo "ERROR: Pod gc was not garbage collected after the restart"; exit 1; }
echo "Pod gc was garbage collected after the restart"

echo "=== Scenario 5 (cont.): Watch from a pre-restart resourceVersion is 410 Gone ==="
gone_body=$(curl -s --max-time 5 --cacert "$CA" -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -w '\n%{http_code}' "${cm_url}?watch=true&resourceVersion=${rv0}" || true)
if ! grep -q '"code":410' <<<"$gone_body" && [ "$(tail -n1 <<<"$gone_body")" != "410" ]; then
  echo "ERROR: Watch from pre-restart rv ${rv0} (current before restart ${rv_before_restart}) was not 410: $gone_body"; exit 1
fi
echo "pre-restart Watch cursor -> 410 Gone"

echo "=== Scenario 2 (cont.): the kubelet reconnected and keeps Pod web Running ==="
wait_pod_running web
[ "$(pod_containers web)" -ge 1 ] || { echo "ERROR: Pod web's container is gone after the restart"; exit 1; }
# web の Running は再起動前に保存された値なので、つなぎ直した証拠にならない。再起動後に作った
# Pod を kubelet が新しく起動して報告することで確かめる。
create_pod after '[]' '[]'
wait_pod_running after
[ "$(pod_containers after)" -ge 1 ] || { echo "ERROR: no containerd container for Pod after"; exit 1; }
echo "the kubelet started a Pod created after the restart"

# kubelet は CSINode を初期化できないと約 16 秒で終了する。起動から十分たった今も動いていて、
# 自分の CSINode を作れていること。
sudo kill -0 "$KUBELET_PID" || { echo "ERROR: kubelet exited"; exit 1; }
api "https://${ADDR}/apis/storage.k8s.io/v1/csinodes/${NODE}" >/dev/null \
  || { echo "ERROR: CSINode ${NODE} was not created"; exit 1; }
if sudo grep -q 'Failed to initialize CSINode' "$WORK/kubelet.log"; then
  echo "ERROR: kubelet could not initialize its CSINode"; exit 1
fi
# 旧版へ戻すときの手順(手順書)のスクリプトで、kubelet が作った CSINode の注釈を控えて書き戻す。
csinode_url="https://${ADDR}/apis/storage.k8s.io/v1/csinodes/${NODE}"
probe() { api -X PATCH -H 'Content-Type: application/merge-patch+json' "$csinode_url" \
  -d "{\"metadata\":{\"annotations\":{\"e2e.coracle.dev/probe\":$1}}}" >/dev/null; }
csinode_tool() { CORACLE_SERVER="https://${ADDR}" CORACLE_CA_FILE="$CA" ADMIN_TOKEN="$ADMIN_TOKEN" \
  bash hack/csinode-annotations.sh "$1" "$WORK/csinode-annotations.json"; }
probe '"kept"'
csinode_tool backup
probe null
csinode_tool restore
[ "$(api "$csinode_url" | jq -r '.metadata.annotations["e2e.coracle.dev/probe"]')" = "kept" ] \
  || { echo "ERROR: the CSINode annotation was not restored"; exit 1; }

echo "=== Scenario 3 (cont.): the kubelet cleans up deleted Pods ==="
# kubelet を止める前に Pod を消し、コンテナを kubelet 自身に片付けさせる。
for name in web after; do api -X DELETE "$(pod_url "$name")" >/dev/null; done
for name in web after; do
  gone=""
  for _ in $(seq 1 90); do
    if [ "$(code_of "$ADMIN_TOKEN" "$(pod_url "$name")")" = "404" ]; then gone=1; break; fi
    sleep 1
  done
  [ -n "$gone" ] || { echo "ERROR: Pod ${name} was not deleted"; exit 1; }
  wait_containers_gone "$name"
done
echo "Pods web and after are gone, and so are their containers"

echo "=== Scenario 1 (cont.): a silent kubelet converges to NotReady ==="
stop_kubelet
not_ready=""
for _ in $(seq 1 120); do
  ready=$(api "https://${ADDR}/api/v1/nodes/${NODE}" | jq -r '.status.conditions[]? | select(.type=="Ready") | .status')
  if [ "$ready" != "True" ]; then not_ready="$ready"; break; fi
  sleep 1
done
[ -n "$not_ready" ] || { echo "ERROR: Node ${NODE} stayed Ready after its kubelet stopped"; exit 1; }
echo "Node ${NODE} converged to Ready=${not_ready}"
echo "kubelet e2e passed (Scenarios 1-5)"
