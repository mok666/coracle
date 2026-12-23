#!/usr/bin/env bash
# Kubernetes 公式の Conformance テスト(e2e.test)から API 適合サブセットだけを選び、
# coracle-local に対して実行して、記録済みのベースラインと突き合わせる。
# 設計とギャップの一覧は docs/plans/0002-kubernetes-conformance.md。
#
#   hack/conformance/run.sh                    実行してベースラインと比べる
#   hack/conformance/run.sh --filter 正規表現  名前が合うテストだけを実行して比べる
#   hack/conformance/run.sh --update-baseline  実行した結果でベースラインを書き直す(全件のみ)
#
# 前提: Linux(amd64)、bash、curl、jq、openssl、tar。kubelet と root 権限は要らない。
#   cargo build --target wasm32-unknown-unknown -p coracle-wasm --release
#   cargo build -p coracle-local --bin coracle-local
#
# 環境変数:
#   CORACLE_BIN / CORACLE_WASM  使うバイナリ(既定は target/ の下)
#   CONFORMANCE_CACHE           公式バイナリの置き場(既定は ~/.cache/coracle-conformance)
#   CONFORMANCE_OUT             結果とログの置き場(既定は target/conformance)
#   CONFORMANCE_PROCS           同時に動かすテストの数(既定は 8。多くは待ち時間なので CPU の数より多くてよい)
#   CONFORMANCE_PORT            待ち受けのポート。次の番号も使う(既定は 16443)
#
# 終了コード: 0 = ベースラインと一致、1 = 結果が食い違う、2 = 実行そのものができなかった。
set -euo pipefail
umask 077
export LC_ALL=C # sort と comm の順を環境によらず同じにする

die() { echo "ERROR: $*" >&2; exit 2; }
trap 'echo "ERROR: line ${LINENO}: ${BASH_COMMAND}" >&2; exit 2' ERR

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
UPDATE="" FILTER=""
case "$#:${1:-}" in
  0:) ;;
  1:--update-baseline) UPDATE=1 ;;
  2:--filter) FILTER=$2 ;;
  *) die "usage: $0 [--filter REGEX | --update-baseline]" ;;
esac

# 版を上げるときは、ハッシュ、サブセット、ベースラインを一緒に見直す。
K8S_VERSION=v1.34.0
K8S_TEST_SHA512=4334d3d24841b4408ce98a90e481104e40f4929c88569965cdc60fe11ad04f681fd030ab9e3f4bfea6c31ccb30c981f436ada56581cab45ca4b226df6630eda2

SUBSET="$HERE/api-subset.txt"
BASELINE="$HERE/baseline.tsv"
BIN="${CORACLE_BIN:-$ROOT/target/debug/coracle-local}"
WASM="${CORACLE_WASM:-$ROOT/target/wasm32-unknown-unknown/release/coracle_wasm.wasm}"
CACHE="${CONFORMANCE_CACHE:-$HOME/.cache/coracle-conformance}/$K8S_VERSION"
OUT="${CONFORMANCE_OUT:-$ROOT/target/conformance}"
PORT="${CONFORMANCE_PORT:-16443}"
PROCS="${CONFORMANCE_PROCS:-8}"

[ -x "$BIN" ] || die "coracle-local not found: $BIN"
[ -f "$WASM" ] || die "coracle_wasm.wasm not found: $WASM"

# 公式の配布物をハッシュで確かめてから展開する。展開は改名で一度に終える。
if [ ! -x "$CACHE/e2e.test" ]; then
  mkdir -p "$(dirname "$CACHE")"
  dl=$(mktemp -d "$CACHE.XXXXXX")
  curl -fsSL -o "$dl/test.tar.gz" "https://dl.k8s.io/release/$K8S_VERSION/kubernetes-test-linux-amd64.tar.gz"
  sha512sum -c --quiet <<<"$K8S_TEST_SHA512  $dl/test.tar.gz" || die "checksum mismatch for the Kubernetes test bundle"
  tar -xzf "$dl/test.tar.gz" -C "$dl" --strip-components=3 kubernetes/test/bin/e2e.test
  rm "$dl/test.tar.gz"
  rm -rf "$CACHE"
  mv "$dl" "$CACHE"
fi

# 前回の結果を今回の結果と取り違えないよう、自分が作るファイルだけを消す。
mkdir -p "$OUT/tests"
rm -f "$OUT"/tests/{parallel,serial}-*.{json,log,tsv} "$OUT"/{results.tsv,details.tsv,baseline.diff,parallel-coracle.log,serial-coracle.log}

# サブセットの名前が、この版の Conformance テストに 1 件ずつ対応していること。
"$CACHE/e2e.test" --list-tests 2>/dev/null | sed -nE 's/^ +[^ ]+\.go:[0-9]+: //p' | grep -F '[Conformance]' | sort >"$OUT/conformance-all.txt"
mapfile -t TESTS < <(grep -vE '^(#|$)' "$SUBSET")
unknown=$(printf '%s\n' "${TESTS[@]}" | sort | comm -23 - "$OUT/conformance-all.txt")
[ -z "$unknown" ] || die "not a $K8S_VERSION Conformance test (or listed twice): $unknown"
if [ -n "$FILTER" ]; then mapfile -t TESTS < <(printf '%s\n' "${TESTS[@]}" | grep -E -- "$FILTER"); fi
[ "${#TESTS[@]}" -gt 0 ] || die "no test to run"

# データは使い捨てなので、あれば tmpfs に置く。SQLite の書き込みごとのディスク待ちが無くなり、
# 並列に動かしたときに要求が詰まらない。トークンもディスクに残らない。
WORK=$(mktemp -d -p "$([ -w /dev/shm ] && echo /dev/shm || echo "${TMPDIR:-/tmp}")")
ADMIN_TOKEN=$(openssl rand -hex 32)
echo "${ADMIN_TOKEN},admin,1,\"system:masters\"" >"$WORK/tokens.csv"
declare -A CORACLE_PID=()
cleanup() {
  local pid
  for pid in "${CORACLE_PID[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

# トークンは引数に出さず、標準入力の設定として curl に渡す。引数は組の名前、続けて curl の引数。
api() {
  local dir="$WORK/$1"
  shift
  curl -sS --cacert "$dir/data/tls/ca.crt" -K - -o "$dir/reply" -w '%{http_code}' "$@" <<<"header = \"Authorization: Bearer $ADMIN_TOKEN\""
}
# 組ごとに空の coracle-local を 1 つ起こす。引数は組の名前とポート。
start_coracle() {
  local group=$1 addr="127.0.0.1:$2" dir="$WORK/$1" code healthy=""
  mkdir "$dir"
  "$BIN" --bind "$addr" --data-dir "$dir/data" --wasm-path "$WASM" \
    --token-auth-file "$WORK/tokens.csv" >"$OUT/$group-coracle.log" 2>&1 &
  CORACLE_PID[$group]=$!
  for _ in $(seq 1 120); do
    kill -0 "${CORACLE_PID[$group]}" 2>/dev/null || { cat "$OUT/$group-coracle.log" >&2; die "coracle-local ($group) exited"; }
    if [ -s "$dir/data/tls/ca.crt" ] && curl -fsS --cacert "$dir/data/tls/ca.crt" "https://$addr/healthz" >/dev/null 2>&1; then healthy=1; break; fi
    sleep 0.5
  done
  [ -n "$healthy" ] || die "coracle-local ($group) did not become healthy"
  printf '%s\n' "$ADMIN_TOKEN" | "$BIN" --bind "$addr" --data-dir "$dir/data" \
    --print-kubeconfig --token-file - >"$dir/admin.kubeconfig"
  # kube-apiserver は default/kubernetes の Service を自分で作る。coracle は作らず、これが無いと
  # e2e.test は 1 件も始まらない(BeforeSuite が失敗する)。ここで 1 つだけ補い、ギャップとして
  # 計画書に載せる。補う物を増やすときも、必ず計画書に書く。
  code=$(api "$group" "https://$addr/api/v1/namespaces/default/services/kubernetes")
  if [ "$code" = 404 ]; then
    code=$(api "$group" -X POST -H 'Content-Type: application/json' "https://$addr/api/v1/namespaces/default/services" \
      -d '{"apiVersion":"v1","kind":"Service","metadata":{"name":"kubernetes","namespace":"default","labels":{"component":"apiserver","provider":"kubernetes"}},"spec":{"clusterIP":"10.96.0.1","ports":[{"name":"https","port":443,"protocol":"TCP","targetPort":6443}]}}')
    [ "$code" = 201 ] || die "could not create the default/kubernetes Service: HTTP $code $(cat "$dir/reply")"
    echo "bootstrap ($group): created the default/kubernetes Service (coracle does not publish it)"
  fi
}

# 1 件を専用の e2e.test プロセスで動かし、「結果 <TAB> 名前 <TAB> 秒 <TAB> 失敗の要旨」を 1 行書く。
# 1 つのプロセスに複数を載せると、プロセスごと落ちるテストが 1 件あるだけで残りの結果も失われる。
# 引数は組の名前、通し番号、テストの名前。
run_one() {
  local group=$1 out="$OUT/tests/$1-$2" name=$3 focus status=0
  focus=$(sed -E 's/[][\.*^$+?(){}|/]/\\&/g' <<<"$name")
  # Node を 0 台にする指定は e2e.test が用意している引数で、Node を待つ処理だけを飛ばす。
  # e2e-verify-service-account=false は、全テストの前に default の ServiceAccount と
  # kube-root-ca.crt を待つ処理を飛ばす。coracle はどちらも作らないので、待つと全件が
  # 同じ理由で落ちて個々の API の適合が見えない(この 2 つの欠落自体は計画書に載せる)。
  "$CACHE/e2e.test" --ginkgo.focus="$focus" --ginkgo.timeout=15m --ginkgo.no-color --ginkgo.silence-skips \
    --ginkgo.json-report="$out.json" \
    --kubeconfig="$WORK/$group/admin.kubeconfig" --provider=skeleton --kube-api-content-type=application/json \
    --num-nodes=0 --allowed-not-ready-nodes=-1 --e2e-verify-service-account=false \
    --dump-logs-on-failure=false --disable-log-dump >"$out.log" 2>&1 || status=$?
  if [ -s "$out.json" ]; then
    # It が 1 件も無いのは、BeforeSuite が失敗したとき。テストの失敗とは分ける。
    jq -r '[.[].SpecReports[]? | select(.NumAttempts > 0)]
      | (map(select(.LeafNodeType == "It")) | if length == 0 then null else . end)
        // map(select(.State != "passed") | .State = "setup-failed")
      | .[] | [.State, ((.ContainerHierarchyTexts // []) + [.LeafNodeText] | join(" ")),
               (.RunTime / 1e9 | floor), (.Failure.Message // "" | gsub("\\s+"; " ") | .[0:600])]
      | @tsv' "$out.json" >"$out.tsv"
    rm "$out.json" # 飛ばした約 7,000 件も入っていて 1 件 10 MB ほどになる
  else
    printf 'crashed\t%s\t0\te2e.test exited with %s before writing a report\n' "$name" "$status" >"$out.tsv"
  fi
}
# 引数は組の名前、並列数、続けてテストの名前。
run_group() {
  local group=$1 procs=$2 n=0 t
  shift 2
  echo "running $# $group tests, $procs at a time"
  for t in "$@"; do
    if [ "$n" -ge "$procs" ]; then wait -n; fi
    n=$((n + 1))
    run_one "$group" "$n" "$t" &
  done
  wait
}
PARALLEL=() SERIAL=()
for t in "${TESTS[@]}"; do
  case "$t" in *'[Serial]'*) SERIAL+=("$t") ;; *) PARALLEL+=("$t") ;; esac
done
# [Serial] はクラスタ全体に触るので 1 件ずつ動かす。組ごとに coracle-local が別なので、
# 2 つの組は互いに影響せず、同時に走らせてよい。
start_coracle parallel "$PORT"
start_coracle serial "$((PORT + 1))"
run_group parallel "$PROCS" "${PARALLEL[@]}" &
parallel_job=$!
run_group serial 1 "${SERIAL[@]}" &
serial_job=$!
wait "$parallel_job" || die "the parallel group did not run"
wait "$serial_job" || die "the serial group did not run"
# 途中で coracle-local が落ちていれば、以後の失敗はテストの結果ではない。
for g in "${!CORACLE_PID[@]}"; do
  kill -0 "${CORACLE_PID[$g]}" 2>/dev/null || { tail -n 50 "$OUT/$g-coracle.log" >&2; die "coracle-local ($g) exited during the run"; }
done

sort -t$'\t' -k2 "$OUT"/tests/*.tsv >"$OUT/details.tsv"
if grep '^setup-failed' "$OUT/details.tsv" >&2; then die "the suite did not start"; fi
# 落ち方(failed、panicked、crashed、timedout)の別は details.tsv に残し、比べる値は 2 つに絞る。
awk -F'\t' -v OFS='\t' '{print ($1 == "passed" ? "passed" : "failed"), $2}' "$OUT/details.tsv" >"$OUT/results.tsv"
# 頼んだ件数がそのまま結果になっていること。欠けた件を「落ちていない」と見せない。
missing=$(printf '%s\n' "${TESTS[@]}" | sort | comm -3 - <(cut -f2 "$OUT/results.tsv" | sort))
[ -z "$missing" ] || die "the reported tests differ from the subset: $missing"

echo "=== $K8S_VERSION API subset against coracle-local ==="
cut -f1 "$OUT/results.tsv" | sort | uniq -c
echo "details: $OUT/details.tsv, logs: $OUT/tests/"

if [ -n "$UPDATE" ]; then
  { echo "# hack/conformance/run.sh --update-baseline が書く。手で直さない。"
    echo "# kubernetes ${K8S_VERSION}"
    cat "$OUT/results.tsv"; } >"$BASELINE"
  echo "baseline updated: $BASELINE"
  exit 0
fi
# 絞り込んだときは、実行したテストの行だけをベースラインから取り出して比べる。
expected() { grep -v '^#' "$BASELINE" | awk -F'\t' 'NR == FNR {run[$0]; next} $2 in run' <(printf '%s\n' "${TESTS[@]}") -; }
if diff -u <(expected) "$OUT/results.tsv" >"$OUT/baseline.diff"; then
  echo "the results match the baseline"
  exit 0
fi
grep -E '^[-+][^-+]' "$OUT/baseline.diff" || true
echo "ERROR: the results differ from hack/conformance/baseline.tsv ('-' is the baseline, '+' is this run)."
echo "Fix a regression. If a gap was closed, run with --update-baseline and commit the baseline and the plan."
exit 1
