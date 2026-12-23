//! kube-apiserver's Pod defaulting, shared by every adapter.
//!
//! The rules live in the functional core, not at a wire boundary, so that no adapter can
//! deliver a Pod to a kubelet with different defaults (Scenario 6, P7). They work on the
//! wire-format `spec` document that the core stores verbatim (`PodSpec::wire_spec_json`)
//! and never change a value the client set.

use serde_json::{json, Map, Value};

/// Sets `key` unless it already holds a value. An explicit `null` counts as unset, as
/// in Go's JSON decoding into a pointer field that kube-apiserver then defaults.
fn default_field(m: &mut Map<String, Value>, key: &str, v: Value) {
    match m.get(key) {
        None | Some(Value::Null) => {
            m.insert(key.to_owned(), v);
        }
        Some(_) => {}
    }
}

/// `0644`, the default file mode of ConfigMap, Secret, projected and downward-API volumes.
pub const DEFAULT_VOLUME_MODE: u32 = 0o644;

/// Default lifetime of a projected ServiceAccount token, in seconds.
pub const DEFAULT_TOKEN_EXPIRATION_SECONDS: u64 = 3600;

/// kube-apiserver's volume defaulting: kubelet v1.34 refuses to set up a ConfigMap,
/// Secret, projected or downward-API volume whose `defaultMode` is `nil`.
pub fn default_volume(v: &mut Map<String, Value>) {
    for source in ["configMap", "secret", "projected", "downwardAPI"] {
        if let Some(Value::Object(src)) = v.get_mut(source) {
            default_field(src, "defaultMode", json!(DEFAULT_VOLUME_MODE));
        }
    }
    if let Some(Value::Object(projected)) = v.get_mut("projected") {
        if let Some(Value::Array(sources)) = projected.get_mut("sources") {
            for s in sources.iter_mut().filter_map(Value::as_object_mut) {
                if let Some(Value::Object(tok)) = s.get_mut("serviceAccountToken") {
                    default_field(
                        tok,
                        "expirationSeconds",
                        json!(DEFAULT_TOKEN_EXPIRATION_SECONDS),
                    );
                }
            }
        }
    }
}

/// kube-apiserver's Pod defaulting (`pkg/apis/core/v1/defaults.go`) for the fields a
/// kubelet relies on being set. A real kubelet never sees an undefaulted Pod: a `nil`
/// `securityContext`, for example, makes it build the sandbox and the containers with
/// different user-namespace settings, and an empty `dnsPolicy` is rejected. Defaulting
/// is idempotent, so a re-encoded spec still compares equal to the stored one.
pub fn default_pod_spec(spec: &mut Map<String, Value>) {
    let mut set = |k: &str, v: Value| default_field(spec, k, v);
    set("dnsPolicy", json!("ClusterFirst"));
    set("restartPolicy", json!("Always"));
    set("terminationGracePeriodSeconds", json!(30));
    set("schedulerName", json!("default-scheduler"));
    set("securityContext", json!({}));
    set("enableServiceLinks", json!(true));
    for list in ["initContainers", "containers"] {
        let Some(Value::Array(containers)) = spec.get_mut(list) else {
            continue;
        };
        for c in containers.iter_mut().filter_map(Value::as_object_mut) {
            let pull = c
                .get("image")
                .and_then(Value::as_str)
                .map_or("IfNotPresent", default_image_pull_policy);
            default_field(c, "imagePullPolicy", json!(pull));
            default_field(c, "terminationMessagePath", json!("/dev/termination-log"));
            default_field(c, "terminationMessagePolicy", json!("File"));
            default_field(c, "resources", json!({}));
        }
    }
    if let Some(Value::Array(volumes)) = spec.get_mut("volumes") {
        for v in volumes.iter_mut().filter_map(Value::as_object_mut) {
            default_volume(v);
        }
    }
}

/// `Always` for an untagged or `:latest` image, `IfNotPresent` otherwise (digests too).
fn default_image_pull_policy(image: &str) -> &'static str {
    let last = image.rsplit('/').next().unwrap_or(image);
    if last.contains('@') {
        return "IfNotPresent";
    }
    match last.split_once(':') {
        Some((_, tag)) if tag != "latest" => "IfNotPresent",
        _ => "Always",
    }
}

#[cfg(test)]
mod tests {
    use super::{default_pod_spec, DEFAULT_TOKEN_EXPIRATION_SECONDS, DEFAULT_VOLUME_MODE};
    use serde_json::{json, Value};

    #[test]
    fn volume_defaults_fill_only_unset_fields_and_are_idempotent() {
        assert_eq!(DEFAULT_VOLUME_MODE, 420);
        assert_eq!(DEFAULT_TOKEN_EXPIRATION_SECONDS, 3600);
        let mut spec = json!({"volumes": [
            {"name": "unset", "configMap": {"name": "c"}},
            {"name": "null", "downwardAPI": {"defaultMode": null}},
            {"name": "explicit", "secret": {"secretName": "s", "defaultMode": 0}},
            {"name": "token", "projected": {"defaultMode": 256, "sources": [
                {"serviceAccountToken": {"path": "a"}},
                {"serviceAccountToken": {"path": "b", "expirationSeconds": 600}}
            ]}},
            {"name": "malformed", "configMap": "not an object"}
        ]});
        let Value::Object(map) = &mut spec else {
            unreachable!()
        };
        default_pod_spec(map);
        let once = map.clone();
        default_pod_spec(map);
        assert_eq!(*map, once, "defaulting is idempotent");
        let vols = &spec["volumes"];
        assert_eq!(vols[0]["configMap"]["defaultMode"], 420);
        assert_eq!(vols[1]["downwardAPI"]["defaultMode"], 420);
        assert_eq!(vols[2]["secret"]["defaultMode"], 0, "explicit 0 is kept");
        assert_eq!(vols[3]["projected"]["defaultMode"], 256);
        let sources = &vols[3]["projected"]["sources"];
        assert_eq!(sources[0]["serviceAccountToken"]["expirationSeconds"], 3600);
        assert_eq!(sources[1]["serviceAccountToken"]["expirationSeconds"], 600);
        assert_eq!(vols[4]["configMap"], "not an object");
    }
}
