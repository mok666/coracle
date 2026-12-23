//! Kubernetes PATCH semantics applied at the HTTP boundary of Adapter 2.
//!
//! Supported `Content-Type`s:
//! - `application/merge-patch+json` — RFC 7386 JSON Merge Patch.
//! - `application/strategic-merge-patch+json` — Kubernetes strategic merge patch for the
//!   lists Coracle models (`conditions` by `type`; `containers`/`volumes`/`env`/
//!   `imagePullSecrets` by `name`; `ports` by `port`; `metadata.finalizers` as a set with
//!   `$deleteFromPrimitiveList/finalizers`; `$patch: delete|replace` directives).
//! - `application/json-patch+json` — RFC 6902 JSON Patch (`add`, `remove`, `replace`,
//!   `move`, `copy`, `test`).
//!
//! The patched document is converted back to the typed model and committed through the
//! core's CAS path, so PATCH never bypasses validation, authorization or `409 Conflict`.

use serde_json::{Map, Value};

use crate::wire::HttpError;

/// Maximum nesting depth accepted for patch documents (stack-exhaustion guard).
const MAX_DEPTH: usize = 64;

/// Upper bound on the (approximate, serialized) size of any intermediate JSON Patch
/// document. `copy` can otherwise double the document per operation (exponential
/// amplification from a tiny request), exhausting memory before type validation.
pub const MAX_PATCHED_DOC_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of RFC 6902 operations in one request (kube-apiserver uses 10000).
pub const MAX_JSON_PATCH_OPS: usize = 10_000;

/// The patch flavour requested by `Content-Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchKind {
    Merge,
    Strategic,
    Json,
}

impl PatchKind {
    /// Maps a `Content-Type` header to a patch kind (`415` for anything else).
    pub fn from_content_type(ct: Option<&str>) -> Result<Self, HttpError> {
        let base = ct
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match base.as_str() {
            "application/merge-patch+json" => Ok(Self::Merge),
            "application/strategic-merge-patch+json" => Ok(Self::Strategic),
            "application/json-patch+json" => Ok(Self::Json),
            _ => Err(HttpError::unsupported_media_type(
                "PATCH requires Content-Type application/merge-patch+json, \
                 application/strategic-merge-patch+json or application/json-patch+json",
            )),
        }
    }
}

/// Applies `patch` to `target` according to `kind`.
pub fn apply_patch(kind: PatchKind, target: &Value, patch: &Value) -> Result<Value, HttpError> {
    if depth(patch) > MAX_DEPTH {
        return Err(HttpError::bad_request("patch document nests too deeply"));
    }
    match kind {
        PatchKind::Merge => {
            let mut out = target.clone();
            merge_patch(&mut out, patch);
            Ok(out)
        }
        PatchKind::Strategic => {
            if !patch.is_object() {
                return Err(HttpError::bad_request(
                    "strategic merge patch must be a JSON object",
                ));
            }
            let mut out = target.clone();
            strategic_merge(&mut out, patch, None)?;
            Ok(out)
        }
        PatchKind::Json => json_patch(target, patch),
    }
}

fn depth(v: &Value) -> usize {
    // Iterative to stay panic- and stack-safe on hostile input.
    let mut max = 0usize;
    let mut stack = vec![(v, 1usize)];
    while let Some((node, d)) = stack.pop() {
        max = max.max(d);
        if d > MAX_DEPTH {
            return d;
        }
        match node {
            Value::Array(a) => stack.extend(a.iter().map(|x| (x, d.saturating_add(1)))),
            Value::Object(o) => stack.extend(o.values().map(|x| (x, d.saturating_add(1)))),
            _ => {}
        }
    }
    max
}

/// RFC 7386 JSON Merge Patch.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(patch_map) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    if let Value::Object(tmap) = target {
        for (k, v) in patch_map {
            if v.is_null() {
                tmap.remove(k);
            } else {
                merge_patch(tmap.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
    }
}

fn merge_key_for(field: &str) -> Option<&'static str> {
    match field {
        "conditions" => Some("type"),
        "containers" | "volumes" | "env" | "imagePullSecrets" | "initContainers" => Some("name"),
        "ports" => Some("port"),
        _ => None,
    }
}

fn strategic_merge(
    target: &mut Value,
    patch: &Value,
    field: Option<&str>,
) -> Result<(), HttpError> {
    let Value::Object(pmap) = patch else {
        *target = patch.clone();
        return Ok(());
    };
    match pmap.get("$patch") {
        None => {}
        Some(Value::String(d)) if d == "replace" || d == "merge" => {}
        Some(Value::String(d)) if d == "delete" => {
            // Child maps are removed by the caller; only the document root ends up here.
            return Err(HttpError::bad_request(
                "$patch: delete cannot be applied to the whole object",
            ));
        }
        Some(_) => {
            return Err(HttpError::bad_request(
                "unsupported $patch directive (expected replace, merge or delete)",
            ));
        }
    }
    if pmap.get("$patch").and_then(Value::as_str) == Some("replace") {
        let mut replaced = patch.clone();
        if let Value::Object(m) = &mut replaced {
            m.remove("$patch");
        }
        *target = replaced;
        return Ok(());
    }
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    let Value::Object(tmap) = target else {
        return Ok(());
    };
    // `$deleteFromPrimitiveList/<field>` directives.
    for (k, v) in pmap {
        if let Some(list_field) = k.strip_prefix("$deleteFromPrimitiveList/") {
            let remove = v.as_array().ok_or_else(|| {
                HttpError::bad_request("$deleteFromPrimitiveList expects an array")
            })?;
            if let Some(Value::Array(existing)) = tmap.get_mut(list_field) {
                existing.retain(|x| !remove.contains(x));
            }
        }
    }
    for (k, v) in pmap {
        if k.starts_with('$') {
            continue;
        }
        if v.is_null() || is_delete_directive(v) {
            // `null` or `{"$patch": "delete"}`: remove the whole field from the parent.
            tmap.remove(k);
            continue;
        }
        match (tmap.get_mut(k), v) {
            (Some(Value::Array(existing)), Value::Array(items)) => {
                merge_list(k, existing, items)?;
            }
            (Some(existing @ Value::Object(_)), Value::Object(_)) => {
                strategic_merge(existing, v, Some(k))?;
            }
            (None | Some(Value::Null), Value::Array(items)) => {
                // An absent list is merged as an empty one, so list-level directives
                // (`[{"$patch": "replace"}, ...]`) behave identically whether or not the
                // field existed before.
                let mut list = Vec::new();
                merge_list(k, &mut list, items)?;
                tmap.insert(k.clone(), Value::Array(list));
            }
            _ => {
                let mut fresh = Value::Null;
                strategic_merge(&mut fresh, v, Some(k))?;
                strip_directives(&mut fresh);
                tmap.insert(k.clone(), fresh);
            }
        }
    }
    let _ = field;
    Ok(())
}

/// `{"$patch": "delete"}` addressed at a map field.
fn is_delete_directive(v: &Value) -> bool {
    v.as_object()
        .and_then(|m| m.get("$patch"))
        .and_then(Value::as_str)
        == Some("delete")
}

/// A list element that is only a list-level directive (e.g. `{"$patch": "replace"}`).
fn is_list_directive(v: &Value) -> Option<&str> {
    let m = v.as_object()?;
    if m.len() != 1 {
        return None;
    }
    m.get("$patch").and_then(Value::as_str)
}

fn strip_directives(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.retain(|k, _| !k.starts_with('$'));
            m.values_mut().for_each(strip_directives);
        }
        Value::Array(a) => a.iter_mut().for_each(strip_directives),
        _ => {}
    }
}

fn merge_list(field: &str, existing: &mut Vec<Value>, items: &[Value]) -> Result<(), HttpError> {
    // List-level directives come first: `[{"$patch": "replace"}, ...]` replaces the whole
    // list with the remaining elements (the directive element itself is dropped).
    let mut replace = false;
    for it in items {
        match is_list_directive(it) {
            None => {}
            Some("replace") => replace = true,
            Some(_) => {
                return Err(HttpError::bad_request(format!(
                    "unsupported list-level $patch directive in '{field}'"
                )));
            }
        }
    }
    if replace {
        *existing = items
            .iter()
            .filter(|it| is_list_directive(it).is_none())
            .cloned()
            .map(|mut it| {
                strip_directives(&mut it);
                it
            })
            .collect();
        return Ok(());
    }
    if field == "finalizers" {
        // metadata.finalizers: patchStrategy=merge on a primitive list (set union).
        for it in items {
            if !existing.contains(it) {
                existing.push(it.clone());
            }
        }
        return Ok(());
    }
    let Some(key) = merge_key_for(field) else {
        *existing = items.to_vec();
        return Ok(());
    };
    for it in items {
        let Some(id) = it.get(key).cloned() else {
            return Err(HttpError::bad_request(format!(
                "strategic merge list '{field}' items require merge key '{key}'"
            )));
        };
        let delete = it.get("$patch").and_then(Value::as_str) == Some("delete");
        let pos = existing.iter().position(|e| e.get(key) == Some(&id));
        match (pos, delete) {
            (Some(i), true) => {
                existing.remove(i);
            }
            (None, true) => {}
            (Some(i), false) => {
                if let Some(slot) = existing.get_mut(i) {
                    strategic_merge(slot, it, Some(field))?;
                }
            }
            (None, false) => {
                let mut fresh = it.clone();
                strip_directives(&mut fresh);
                existing.push(fresh);
            }
        }
    }
    Ok(())
}

// --- RFC 6902 ----------------------------------------------------------------

fn parse_pointer(ptr: &str) -> Result<Vec<String>, HttpError> {
    if ptr.is_empty() {
        return Ok(Vec::new());
    }
    let rest = ptr
        .strip_prefix('/')
        .ok_or_else(|| HttpError::bad_request("JSON pointer must start with '/'"))?;
    rest.split('/').map(unescape_token).collect()
}

/// Decodes one RFC 6901 reference token: only `~0` (`~`) and `~1` (`/`) are valid
/// escapes; any other `~` sequence is rejected (`/a~02` is the literal key `a~2`).
fn unescape_token(tok: &str) -> Result<String, HttpError> {
    let mut out = String::with_capacity(tok.len());
    let mut chars = tok.chars();
    while let Some(c) = chars.next() {
        if c != '~' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('0') => out.push('~'),
            Some('1') => out.push('/'),
            _ => {
                return Err(HttpError::bad_request(
                    "invalid JSON pointer escape (only ~0 and ~1 are allowed)",
                ))
            }
        }
    }
    Ok(out)
}

fn array_index(tok: &str, len: usize, allow_end: bool) -> Result<usize, HttpError> {
    if allow_end && tok == "-" {
        return Ok(len);
    }
    if tok.is_empty()
        || (tok.len() > 1 && tok.starts_with('0'))
        || !tok.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(HttpError::bad_request("invalid JSON pointer array index"));
    }
    let i: usize = tok
        .parse()
        .map_err(|_| HttpError::bad_request("invalid JSON pointer array index"))?;
    let limit = if allow_end {
        len
    } else {
        len.saturating_sub(1)
    };
    if (allow_end && i > len) || (!allow_end && (len == 0 || i > limit)) {
        return Err(HttpError::invalid("JSON pointer array index out of range"));
    }
    Ok(i)
}

fn get_mut<'a>(root: &'a mut Value, path: &[String]) -> Result<&'a mut Value, HttpError> {
    let mut cur = root;
    for tok in path {
        cur = match cur {
            Value::Object(m) => m
                .get_mut(tok)
                .ok_or_else(|| HttpError::invalid("JSON pointer target does not exist"))?,
            Value::Array(a) => {
                let i = array_index(tok, a.len(), false)?;
                a.get_mut(i)
                    .ok_or_else(|| HttpError::invalid("JSON pointer target does not exist"))?
            }
            _ => return Err(HttpError::invalid("JSON pointer traverses a scalar")),
        };
    }
    Ok(cur)
}

fn get_ref<'a>(root: &'a Value, path: &[String]) -> Result<&'a Value, HttpError> {
    let mut cur = root;
    for tok in path {
        cur = match cur {
            Value::Object(m) => m
                .get(tok)
                .ok_or_else(|| HttpError::invalid("JSON pointer target does not exist"))?,
            Value::Array(a) => {
                let i = array_index(tok, a.len(), false)?;
                a.get(i)
                    .ok_or_else(|| HttpError::invalid("JSON pointer target does not exist"))?
            }
            _ => return Err(HttpError::invalid("JSON pointer traverses a scalar")),
        };
    }
    Ok(cur)
}

fn add(root: &mut Value, path: &[String], value: Value) -> Result<(), HttpError> {
    let Some((last, parent)) = path.split_last() else {
        *root = value;
        return Ok(());
    };
    match get_mut(root, parent)? {
        Value::Object(m) => {
            m.insert(last.clone(), value);
            Ok(())
        }
        Value::Array(a) => {
            let i = array_index(last, a.len(), true)?;
            a.insert(i, value);
            Ok(())
        }
        _ => Err(HttpError::invalid("JSON patch add parent is a scalar")),
    }
}

fn remove(root: &mut Value, path: &[String]) -> Result<Value, HttpError> {
    let Some((last, parent)) = path.split_last() else {
        return Err(HttpError::invalid("cannot remove the document root"));
    };
    match get_mut(root, parent)? {
        Value::Object(m) => m
            .remove(last)
            .ok_or_else(|| HttpError::invalid("JSON patch remove target does not exist")),
        Value::Array(a) => {
            let i = array_index(last, a.len(), false)?;
            Ok(a.remove(i))
        }
        _ => Err(HttpError::invalid("JSON patch remove parent is a scalar")),
    }
}

/// The value an `add` at `path` would overwrite: the whole document for the root, or an
/// object member that already exists. Array insertion displaces nothing.
fn displaced_by_add<'a>(doc: &'a Value, path: &[String]) -> Option<&'a Value> {
    let Some((last, parent)) = path.split_last() else {
        return Some(doc);
    };
    match get_ref(doc, parent).ok()? {
        Value::Object(m) => m.get(last),
        _ => None,
    }
}

/// Approximate serialized size of `v`, scanning at most until `limit` is exceeded
/// (so measuring a huge value costs no more than the remaining budget).
fn approx_size_within(v: &Value, limit: usize) -> Option<usize> {
    let mut total = 0usize;
    let mut stack = vec![v];
    while let Some(node) = stack.pop() {
        let own = match node {
            Value::Null | Value::Bool(_) => 5,
            Value::Number(_) => 24,
            Value::String(s) => s.len().saturating_add(2),
            Value::Array(a) => {
                stack.extend(a.iter());
                a.len().saturating_add(2)
            }
            Value::Object(o) => {
                let mut keys = 2usize;
                for (k, child) in o {
                    keys = keys.saturating_add(k.len()).saturating_add(4);
                    stack.push(child);
                }
                keys
            }
        };
        total = total.saturating_add(own);
        if total > limit {
            return None;
        }
    }
    Some(total)
}

fn json_patch(target: &Value, patch: &Value) -> Result<Value, HttpError> {
    let ops = patch
        .as_array()
        .ok_or_else(|| HttpError::bad_request("JSON patch must be an array of operations"))?;
    if ops.len() > MAX_JSON_PATCH_OPS {
        return Err(HttpError::payload_too_large(format!(
            "JSON patch has more than {MAX_JSON_PATCH_OPS} operations"
        )));
    }
    let too_large = || {
        HttpError::payload_too_large(format!(
            "patched object exceeds the {MAX_PATCHED_DOC_BYTES}-byte size limit"
        ))
    };
    // Running size of the intermediate document: every value that is inserted
    // (add/replace/copy) is charged *before* it is cloned or inserted, and every value it
    // displaces (replace, remove, and add/move/copy over an existing value) is credited
    // back, so the limit applies to the document's real size rather than to the sum of all
    // writes. A move itself is neutral: the value it takes out is the value it puts in.
    let mut doc_size = approx_size_within(target, MAX_PATCHED_DOC_BYTES).ok_or_else(too_large)?;
    let charge = |doc_size: &mut usize, v: &Value| -> Result<(), HttpError> {
        let budget = MAX_PATCHED_DOC_BYTES.saturating_sub(*doc_size);
        let size = approx_size_within(v, budget).ok_or_else(too_large)?;
        *doc_size = doc_size.saturating_add(size);
        Ok(())
    };
    let credit = |doc_size: &mut usize, v: &Value| {
        let size = approx_size_within(v, usize::MAX).unwrap_or(usize::MAX);
        *doc_size = doc_size.saturating_sub(size);
    };
    let mut doc = target.clone();
    for op in ops {
        let o = op
            .as_object()
            .ok_or_else(|| HttpError::bad_request("JSON patch operation must be an object"))?;
        let name = o
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| HttpError::bad_request("JSON patch operation requires 'op'"))?;
        let path = parse_pointer(
            o.get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| HttpError::bad_request("JSON patch operation requires 'path'"))?,
        )?;
        let value = || {
            o.get("value")
                .cloned()
                .ok_or_else(|| HttpError::bad_request("JSON patch operation requires 'value'"))
        };
        let from =
            || -> Result<Vec<String>, HttpError> {
                parse_pointer(o.get("from").and_then(Value::as_str).ok_or_else(|| {
                    HttpError::bad_request("JSON patch operation requires 'from'")
                })?)
            };
        match name {
            "add" => {
                let v = value()?;
                if let Some(old) = displaced_by_add(&doc, &path) {
                    credit(&mut doc_size, old);
                }
                charge(&mut doc_size, &v)?;
                add(&mut doc, &path, v)?;
            }
            "remove" => {
                let old = remove(&mut doc, &path)?;
                credit(&mut doc_size, &old);
            }
            "replace" => {
                let v = value()?;
                credit(&mut doc_size, get_ref(&doc, &path)?);
                charge(&mut doc_size, &v)?;
                *get_mut(&mut doc, &path)? = v;
            }
            "move" => {
                let src = from()?;
                if path.starts_with(&src) && path.len() > src.len() {
                    return Err(HttpError::invalid("cannot move a value into its own child"));
                }
                if path == src {
                    // A no-op by RFC 6902, for the document root as well.
                    get_ref(&doc, &src)?;
                    continue;
                }
                let v = remove(&mut doc, &src)?;
                if let Some(old) = displaced_by_add(&doc, &path) {
                    credit(&mut doc_size, old);
                }
                add(&mut doc, &path, v)?;
            }
            "copy" => {
                let src = get_ref(&doc, &from()?)?;
                if let Some(old) = displaced_by_add(&doc, &path) {
                    credit(&mut doc_size, old);
                }
                // Budget check happens on the borrowed source, before any clone.
                charge(&mut doc_size, src)?;
                let v = src.clone();
                add(&mut doc, &path, v)?;
            }
            "test" => {
                if get_ref(&doc, &path)? != &value()? {
                    return Err(HttpError::invalid("JSON patch test operation failed"));
                }
            }
            _ => return Err(HttpError::bad_request("unsupported JSON patch op")),
        }
    }
    Ok(doc)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn merge_patch_rfc7386() {
        let t = json!({"a": "b", "c": {"d": "e", "f": "g"}});
        let p = json!({"a": "z", "c": {"f": null}});
        assert_eq!(
            apply_patch(PatchKind::Merge, &t, &p).unwrap(),
            json!({"a": "z", "c": {"d": "e"}})
        );
    }

    #[test]
    fn strategic_merges_conditions_by_type_and_finalizers_as_set() {
        let t = json!({
            "metadata": {"finalizers": ["a", "b"]},
            "status": {"conditions": [{"type": "Ready", "status": "False"}, {"type": "Disk", "status": "False"}]}
        });
        let p = json!({
            "metadata": {"finalizers": ["c"], "$deleteFromPrimitiveList/finalizers": ["a"]},
            "status": {"conditions": [{"type": "Ready", "status": "True"}, {"type": "Disk", "$patch": "delete"}]}
        });
        let out = apply_patch(PatchKind::Strategic, &t, &p).unwrap();
        assert_eq!(out["metadata"]["finalizers"], json!(["b", "c"]));
        assert_eq!(
            out["status"]["conditions"],
            json!([{"type": "Ready", "status": "True"}])
        );
    }

    #[test]
    fn json_patch_rfc6902() {
        let t = json!({"metadata": {"finalizers": ["a", "b"]}, "x": 1});
        let p = json!([
            {"op": "test", "path": "/x", "value": 1},
            {"op": "remove", "path": "/metadata/finalizers/0"},
            {"op": "add", "path": "/metadata/labels", "value": {"k": "v"}},
            {"op": "replace", "path": "/x", "value": 2},
            {"op": "copy", "from": "/x", "path": "/y"},
            {"op": "move", "from": "/y", "path": "/z"}
        ]);
        let out = apply_patch(PatchKind::Json, &t, &p).unwrap();
        assert_eq!(
            out,
            json!({"metadata": {"finalizers": ["b"], "labels": {"k": "v"}}, "x": 2, "z": 2})
        );
        let bad = json!([{"op": "test", "path": "/x", "value": 9}]);
        assert_eq!(
            apply_patch(PatchKind::Json, &t, &bad).unwrap_err().code,
            422
        );
        let oob = json!([{"op": "remove", "path": "/metadata/finalizers/9"}]);
        assert!(apply_patch(PatchKind::Json, &t, &oob).is_err());
    }

    #[test]
    fn hostile_depth_rejected_without_stack_overflow() {
        let mut v = json!(1);
        for _ in 0..200 {
            v = json!({ "a": v });
        }
        assert_eq!(
            apply_patch(PatchKind::Merge, &json!({}), &v)
                .unwrap_err()
                .code,
            400
        );
    }

    #[test]
    fn strategic_object_delete_directive_removes_field() {
        let t = json!({"metadata": {"labels": {"a": "1"}, "annotations": {"x": "y"}}});
        let p = json!({"metadata": {"labels": {"$patch": "delete"}}});
        let out = apply_patch(PatchKind::Strategic, &t, &p).unwrap();
        assert_eq!(out, json!({"metadata": {"annotations": {"x": "y"}}}));
        // Root-level delete is rejected instead of silently ignored.
        let root = json!({"$patch": "delete"});
        assert_eq!(
            apply_patch(PatchKind::Strategic, &t, &root)
                .unwrap_err()
                .code,
            400
        );
        let bogus = json!({"metadata": {"labels": {"$patch": "explode"}}});
        assert_eq!(
            apply_patch(PatchKind::Strategic, &t, &bogus)
                .unwrap_err()
                .code,
            400
        );
    }

    #[test]
    fn strategic_list_level_replace_directive() {
        let t = json!({"status": {"conditions": [
            {"type": "Ready", "status": "False"}, {"type": "Disk", "status": "False"}
        ]}});
        let p = json!({"status": {"conditions": [
            {"$patch": "replace"}, {"type": "Ready", "status": "True"}
        ]}});
        let out = apply_patch(PatchKind::Strategic, &t, &p).unwrap();
        assert_eq!(
            out["status"]["conditions"],
            json!([{"type": "Ready", "status": "True"}])
        );
        // Primitive set lists honour it too.
        let t = json!({"metadata": {"finalizers": ["a", "b"]}});
        let p = json!({"metadata": {"finalizers": [{"$patch": "replace"}, "c"]}});
        let out = apply_patch(PatchKind::Strategic, &t, &p).unwrap();
        assert_eq!(out["metadata"]["finalizers"], json!(["c"]));
    }

    #[test]
    fn json_patch_copy_amplification_is_bounded() {
        let big = "x".repeat(128);
        let t = json!({"data": {"seed": big}});
        // Each copy doubles /data: 40 ops would be ~2^40 * 128 bytes without a budget.
        let ops: Vec<Value> = (0..40)
            .map(|i| json!({"op": "copy", "from": "/data", "path": format!("/data/c{i}")}))
            .collect();
        let err = apply_patch(PatchKind::Json, &t, &Value::Array(ops)).unwrap_err();
        assert_eq!(err.code, 413);
        let too_many: Vec<Value> = (0..=MAX_JSON_PATCH_OPS)
            .map(|_| json!({"op": "test", "path": "/data/seed", "value": "x"}))
            .collect();
        assert_eq!(
            apply_patch(PatchKind::Json, &t, &Value::Array(too_many))
                .unwrap_err()
                .code,
            413
        );
    }

    #[test]
    fn strategic_list_replace_on_absent_field_matches_existing_field() {
        let p = json!({"spec": {"initContainers": [{"$patch": "replace"}, {"name": "i1"}]}});
        let absent = apply_patch(PatchKind::Strategic, &json!({"spec": {}}), &p).unwrap();
        let present = apply_patch(
            PatchKind::Strategic,
            &json!({"spec": {"initContainers": [{"name": "old"}]}}),
            &p,
        )
        .unwrap();
        assert_eq!(
            absent,
            json!({"spec": {"initContainers": [{"name": "i1"}]}})
        );
        assert_eq!(absent, present);
    }

    #[test]
    fn json_pointer_rejects_invalid_escapes() {
        let t = json!({});
        let bad = json!([{"op": "add", "path": "/a~2", "value": 1}]);
        assert_eq!(
            apply_patch(PatchKind::Json, &t, &bad).unwrap_err().code,
            400
        );
        let trailing = json!([{"op": "add", "path": "/a~", "value": 1}]);
        assert_eq!(
            apply_patch(PatchKind::Json, &t, &trailing)
                .unwrap_err()
                .code,
            400
        );
        let ok = json!([{"op": "add", "path": "/a~02", "value": 1}, {"op": "add", "path": "/b~1c", "value": 2}]);
        assert_eq!(
            apply_patch(PatchKind::Json, &t, &ok).unwrap(),
            json!({"a~2": 1, "b/c": 2})
        );
    }

    #[test]
    fn json_patch_replace_is_charged_net_of_the_displaced_value() {
        let big = "x".repeat(2_200_000);
        let t = json!({"data": {"k": big}});
        let p = json!([{"op": "replace", "path": "/data/k", "value": "y".repeat(2_200_000)}]);
        let out = apply_patch(PatchKind::Json, &t, &p).unwrap();
        assert_eq!(out["data"]["k"].as_str().map(str::len), Some(2_200_000));
        // add over an existing key and remove + add are credited too.
        let p = json!([
            {"op": "add", "path": "/data/k", "value": "z".repeat(2_200_000)},
            {"op": "remove", "path": "/data/k"},
            {"op": "add", "path": "/data/k2", "value": "w".repeat(2_200_000)}
        ]);
        assert!(apply_patch(PatchKind::Json, &t, &p).is_ok());
        // A genuinely growing document is still rejected (copy doubles it past 4 MiB).
        let grow = json!([{"op": "copy", "from": "/data/k", "path": "/data/k3"}]);
        assert_eq!(
            apply_patch(PatchKind::Json, &t, &grow).unwrap_err().code,
            413
        );
    }

    #[test]
    fn json_patch_budget_credits_values_overwritten_by_add_move_and_copy() {
        const BIG: usize = 1_500_000;
        let big = |c: &str| c.repeat(BIG);
        let ok = |t: &Value, p: Value| apply_patch(PatchKind::Json, t, &p).unwrap();
        let code = |t: &Value, p: Value| apply_patch(PatchKind::Json, t, &p).unwrap_err().code;
        // `add` at the root replaces the whole document.
        let t = json!({"a": big("a"), "b": big("b")});
        let next = json!({"c": big("c"), "d": big("d")});
        assert_eq!(
            ok(&t, json!([{"op": "add", "path": "", "value": next}])),
            next
        );
        // A move over an existing value frees that value for the operations behind it.
        let grow = json!({"op": "add", "path": "/c", "value": big("c")});
        let moved = ok(
            &t,
            json!([{"op": "move", "from": "/a", "path": "/b"}, grow]),
        );
        assert_eq!(moved, json!({"b": big("a"), "c": big("c")}));
        // A move to a new place frees nothing.
        assert_eq!(
            code(
                &t,
                json!([{"op": "move", "from": "/a", "path": "/z"}, grow])
            ),
            413
        );
        // A copy over an existing value is charged net of it.
        let copied = ok(&t, json!([{"op": "copy", "from": "/a", "path": "/b"}]));
        assert_eq!(copied, json!({"a": big("a"), "b": big("a")}));
        assert_eq!(
            code(&t, json!([{"op": "copy", "from": "/a", "path": "/z"}])),
            413
        );
        // Moving a value onto itself changes neither the document nor the budget.
        let small = json!({"a": 1});
        assert_eq!(
            ok(&small, json!([{"op": "move", "from": "/a", "path": "/a"}])),
            small
        );
        assert_eq!(
            code(&small, json!([{"op": "move", "from": "/x", "path": "/x"}])),
            422
        );
    }

    #[test]
    fn content_type_mapping() {
        assert_eq!(
            PatchKind::from_content_type(Some("application/merge-patch+json; charset=utf-8"))
                .unwrap(),
            PatchKind::Merge
        );
        assert_eq!(
            PatchKind::from_content_type(Some("application/json"))
                .unwrap_err()
                .code,
            415
        );
        assert_eq!(PatchKind::from_content_type(None).unwrap_err().code, 415);
    }
}
