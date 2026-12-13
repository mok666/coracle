#!/usr/bin/env bash
# 実 kubelet を coracle-local(Standalone 隔離ランタイム、自己署名 TLS)へつなぎ、
# runbook の手順どおりに Node 登録・Ready・heartbeat Lease の更新・子 Facet の SQLite を確かめる。
# Linux(root で kubelet を動かせ、containerd の CRI が有効な環境)で実行する。
set -euo pipefail
trap 'echo "ERROR: line ${LINENO}: ${BASH_COMMAND}" >&2' ERR

KUBELET_VERSION="${KUBELET_VERSION:-v1.34.0}"
WORK="${WORK:-$(mktemp -d)}"
BIN="${CORACLE_BIN:-target/debug/coracle-local}"
WASM="${CORACLE_WASM:-target/wasm32-unknown-unknown/release/coracle_wasm.wasm}"
NODE=worker-1
ADDR=127.0.0.1:6443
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

"$BIN" --bind "$ADDR" --data-dir "$WORK/data" --wasm-path "$WASM" \
  --token-auth-file "$WORK/tokens.csv" >"$WORK/coracle.log" 2>&1 &
CORACLE_PID=$!
KUBELET_PID=""
cleanup() {
  status=$?
  if [ -n "$KUBELET_PID" ]; then sudo kill "$KUBELET_PID" 2>/dev/null || true; fi
  kill "$CORACLE_PID" 2>/dev/null || true
  if [ "$status" -ne 0 ]; then
    echo "----- coracle-local log -----"; tail -n 200 "$WORK/coracle.log" || true
    echo "----- kubelet log -----"; sudo tail -n 300 "$WORK/kubelet.log" || true
  fi
}
trap cleanup EXIT

for _ in $(seq 1 60); do
  [ -s "$WORK/data/tls/ca.crt" ] && curl -fsS --cacert "$WORK/data/tls/ca.crt" "https://${ADDR}/healthz" >/dev/null 2>&1 && break
  sleep 1
done
CA="$WORK/data/tls/ca.crt"
api() { curl -fsS --cacert "$CA" -H "Authorization: Bearer ${ADMIN_TOKEN}" "$@"; }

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
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" -H "Authorization: Bearer admin" "https://${ADDR}/api/v1/nodes")
[ "$code" = "401" ] || { echo "ERROR: unregistered token returned $code"; exit 1; }

# 子 Facet の SQLite は Namespace を作ると現れる。
api -X POST -H 'Content-Type: application/json' "https://${ADDR}/api/v1/namespaces" \
  -d '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"e2e"}}' >/dev/null
[ -f "$WORK/data/facets/ns-e2e.sqlite" ] || { echo "ERROR: facets/ns-e2e.sqlite missing"; ls -l "$WORK/data/facets" || true; exit 1; }
# kubelet は CSINode を初期化できないと約 16 秒で終了する。起動から十分たった今も動いていて、
# 自分の CSINode を作れていること。
sleep 20
sudo kill -0 "$KUBELET_PID" || { echo "ERROR: kubelet exited"; exit 1; }
api "https://${ADDR}/apis/storage.k8s.io/v1/csinodes/${NODE}" >/dev/null \
  || { echo "ERROR: CSINode ${NODE} was not created"; exit 1; }
if sudo grep -q 'Failed to initialize CSINode' "$WORK/kubelet.log"; then
  echo "ERROR: kubelet could not initialize its CSINode"; exit 1
fi
echo "kubelet e2e passed"
