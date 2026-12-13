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
        if v.is_null() {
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
    Ok(rest
        .split('/')
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect())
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

fn json_patch(target: &Value, patch: &Value) -> Result<Value, HttpError> {
    let ops = patch
        .as_array()
        .ok_or_else(|| HttpError::bad_request("JSON patch must be an array of operations"))?;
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
            "add" => add(&mut doc, &path, value()?)?,
            "remove" => {
                remove(&mut doc, &path)?;
            }
            "replace" => {
                let v = value()?;
                *get_mut(&mut doc, &path)? = v;
            }
            "move" => {
                let src = from()?;
                if path.starts_with(&src) && path.len() > src.len() {
                    return Err(HttpError::invalid("cannot move a value into its own child"));
                }
                let v = remove(&mut doc, &src)?;
                add(&mut doc, &path, v)?;
            }
            "copy" => {
                let v = get_ref(&doc, &from()?)?.clone();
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
