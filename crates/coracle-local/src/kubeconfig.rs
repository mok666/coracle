/// Generates a standard Kubernetes YAML `kubeconfig` for connecting a real `kubelet`
/// or `kubectl` client to `coracle-local`.
///
/// Every scalar is emitted as a double-quoted YAML string (JSON string escaping is a
/// subset of YAML double-quoted scalars), so URLs, tokens or names containing `:`, `#`,
/// quotes or newlines can never break the document structure or inject keys.
#[must_use]
pub fn generate_kubeconfig(server_url: &str, token: &str, cluster_name: &str) -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
    let (server, tok, name) = (q(server_url), q(token), q(cluster_name));
    let lines = [
        "apiVersion: v1".to_owned(),
        "kind: Config".to_owned(),
        "clusters:".to_owned(),
        format!("- name: {name}"),
        "  cluster:".to_owned(),
        format!("    server: {server}"),
        "users:".to_owned(),
        "- name: \"coracle-client\"".to_owned(),
        "  user:".to_owned(),
        format!("    token: {tok}"),
        "contexts:".to_owned(),
        format!("- name: {name}"),
        "  context:".to_owned(),
        format!("    cluster: {name}"),
        "    user: \"coracle-client\"".to_owned(),
        format!("current-context: {name}"),
    ];
    let mut out = lines.join("\n");
    out.push('\n');
    out
}
