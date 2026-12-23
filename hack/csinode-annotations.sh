#!/usr/bin/env bash
# CSINode の metadata.annotations を控え(backup)、欠けた鍵だけを書き戻す(restore)。
# 注釈を保存しない旧版へ戻す前後に使う。使い方は docs/runbooks/standalone-kubelet-e2e.md の
# 「旧版へ戻すときのCSINode注釈の保全」。
#
#   hack/csinode-annotations.sh backup  <控えのファイル>
#   hack/csinode-annotations.sh restore <控えのファイル>
#
# 環境変数:
#   CORACLE_SERVER  接続先(例: https://127.0.0.1:6443、Worker の URL)
#   ADMIN_TOKEN     グループ system:masters のトークン(引数には出さない)
#   CORACLE_CA_FILE 自己署名の CA。省略するとシステムの CA で検証する
#
# 終了コードが 0 でなければ、切替を先へ進めない。
set -euo pipefail
umask 077

die() { echo "ERROR: $*" >&2; exit 1; }
usage() { die "usage: $0 backup|restore <file>"; }

[ $# -eq 2 ] || usage
MODE=$1
FILE=$2
[ -n "${CORACLE_SERVER:-}" ] || die "CORACLE_SERVER is not set"
[ -n "${ADMIN_TOKEN:-}" ] || die "ADMIN_TOKEN is not set"
SERVER=${CORACLE_SERVER%/}
CSINODES="${SERVER}/apis/storage.k8s.io/v1/csinodes"

WORK=$(mktemp -d)
PARTIAL=""
trap 'rm -rf "$WORK"; if [ -n "$PARTIAL" ]; then rm -f "$PARTIAL"; fi' EXIT

# 応答の本文を $1 に書き、HTTP の状態コードを出す。接続できなければ失敗する。
request() {
  local out=$1 token
  shift
  token=${ADMIN_TOKEN//\\/\\\\}
  token=${token//\"/\\\"}
  curl -sS --max-time 30 ${CORACLE_CA_FILE:+--cacert "$CORACLE_CA_FILE"} \
    -K - -o "$out" -w '%{http_code}' "$@" <<<"header = \"Authorization: Bearer ${token}\""
}

BACKUP_IS_VALID='length == 1 and (.[0] | type == "object" and (.server | type == "string")
  and (.csinodes | type == "array") and all(.csinodes[];
    (.name | type == "string" and . != "") and (.uid | type == "string" and . != "")
    and (.annotations | type == "object")))'

backup() {
  local code
  # 旧版へ戻した後に誤って取り直すと、注釈の無い控えで上書きしてしまう。
  [ ! -e "$FILE" ] || die "${FILE} already exists; it is never overwritten, choose another name"
  code=$(request "$WORK/list" "$CSINODES") || die "could not reach ${SERVER}"
  [ "$code" = "200" ] || die "listing CSINodes returned HTTP ${code}"
  jq -es 'length == 1 and (.[0] | type == "object" and .kind == "CSINodeList"
    and (.items | type == "array"))' <"$WORK/list" >/dev/null \
    || die "the response is not a CSINodeList"
  # 途中で止まっても半端な控えが残らないよう、同じ場所の一時ファイルに書いてから改名する。
  PARTIAL=$(mktemp "${FILE}.partial.XXXXXX")
  jq --arg server "$SERVER" '{server: $server, csinodes: [.items[] | {name: .metadata.name,
    uid: .metadata.uid, annotations: (.metadata.annotations // {})}]}' <"$WORK/list" >"$PARTIAL" \
    || die "could not build the backup"
  jq -es "$BACKUP_IS_VALID" <"$PARTIAL" >/dev/null || die "the backup is not valid"
  mv "$PARTIAL" "$FILE"
  PARTIAL=""
  echo "saved $(jq '.csinodes | length' <"$FILE") CSINode(s) of ${SERVER} to ${FILE}:"
  jq -r '.csinodes[] | "  \(.name): \(.annotations | length) annotation(s)"' <"$FILE"
}

# 控えの 1 件を書き戻す。
restore_one() {
  local saved=$1 name code body
  name=$(jq -r '.name' <<<"$saved") || return 1
  for _ in 1 2 3 4 5; do
    code=$(request "$WORK/now" "${CSINODES}/${name}") || return 1
    if [ "$code" = "404" ]; then echo "skip ${name}: it no longer exists"; return 0; fi
    if [ "$code" != "200" ]; then echo "ERROR: reading ${name} returned HTTP ${code}" >&2; return 1; fi
    # 1 行目が今の CSINode、2 行目が控え。欠けた鍵が無ければ null、作り直されていれば false。
    # 読んだ時点の resourceVersion を付け、その後に書かれた注釈を古い控えで上書きしない。
    body=$({ jq -c . <"$WORK/now" && printf '%s\n' "$saved"; } | jq -cs '
      .[0].metadata as $now | .[1] as $old
      | if ($now.resourceVersion // "") == "" then error("no resourceVersion") else . end
      | if $now.uid != $old.uid then false else
          ($now.annotations // {}) as $have
          | ($old.annotations | with_entries(select(.key as $k | $have | has($k) | not))) as $lost
          | if $lost == {} then null else
              {metadata: {resourceVersion: $now.resourceVersion, annotations: $lost}} end
        end') || return 1
    case "$body" in
      null) echo "ok ${name}"; return 0 ;;
      false) echo "skip ${name}: it was re-created (different uid)"; return 0 ;;
    esac
    code=$(request "$WORK/patched" -X PATCH -H 'Content-Type: application/merge-patch+json' \
      --data-binary "$body" "${CSINODES}/${name}") || return 1
    case "$code" in
      200) echo "restored ${name}: ${body}"; return 0 ;;
      409) echo "retry ${name}: it changed after it was read" ;;
      *) echo "ERROR: patching ${name} returned HTTP ${code}" >&2; return 1 ;;
    esac
  done
  echo "ERROR: ${name} kept changing; stop its writers and run restore again" >&2
  return 1
}

restore() {
  local failed=0 saved
  [ -s "$FILE" ] || die "${FILE} is missing or empty"
  jq -es "$BACKUP_IS_VALID" <"$FILE" >/dev/null || die "${FILE} is not a valid backup"
  # uid は連番で別のクラスタと重なりうるので、控えを取った接続先にだけ書き戻す。
  jq -e --arg server "$SERVER" '.server == $server' <"$FILE" >/dev/null \
    || die "${FILE} was taken from another server"
  jq -c '.csinodes[]' <"$FILE" >"$WORK/entries"
  while IFS= read -r saved <&3; do
    restore_one "$saved" || failed=1
  done 3<"$WORK/entries"
  [ "$failed" = "0" ] || die "some CSINodes were not restored"
}

case "$MODE" in
  backup) backup ;;
  restore) restore ;;
  *) usage ;;
esac
