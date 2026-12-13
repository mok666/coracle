use base64::Engine as _;

/// Generates a standard Kubernetes YAML `kubeconfig` for connecting a real `kubelet`
/// or `kubectl` client to `coracle-local`.
///
/// `ca_pem` is embedded as `certificate-authority-data`, so client-go verifies the
/// `https://` endpoint against Coracle's CA (and only then presents the bearer token).
///
/// Every scalar is emitted as a double-quoted YAML string (JSON string escaping is a
/// subset of YAML double-quoted scalars), so URLs, tokens or names containing `:`, `#`,
/// quotes or newlines can never break the document structure or inject keys.
#[must_use]
pub fn generate_kubeconfig(
    server_url: &str,
    token: &str,
    cluster_name: &str,
    ca_pem: Option<&str>,
) -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
    let (server, tok, name) = (q(server_url), q(token), q(cluster_name));
    let mut lines = vec![
        "apiVersion: v1".to_owned(),
        "kind: Config".to_owned(),
        "clusters:".to_owned(),
        format!("- name: {name}"),
        "  cluster:".to_owned(),
        format!("    server: {server}"),
    ];
    if let Some(ca) = ca_pem {
        let data = base64::engine::general_purpose::STANDARD.encode(ca.as_bytes());
        lines.push(format!("    certificate-authority-data: {}", q(&data)));
    }
    lines.extend([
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
    ]);
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Reads a bearer token from a protected source instead of the process arguments
/// (which other local users may read): a file path, or `-` for standard input.
/// Surrounding whitespace / the trailing newline is stripped; an empty token is refused.
pub fn read_token_source(source: &str) -> Result<String, String> {
    use std::io::Read as _;
    let mut raw = String::new();
    if source == "-" {
        std::io::stdin()
            .read_to_string(&mut raw)
            .map_err(|e| format!("cannot read the token from stdin: {e}"))?;
    } else {
        raw = std::fs::read_to_string(source)
            .map_err(|e| format!("cannot read the token file: {e}"))?;
    }
    let token = raw.trim();
    if token.is_empty() {
        return Err("the token source is empty".to_owned());
    }
    if token.contains(['\n', '\r']) {
        return Err("the token source must contain exactly one token".to_owned());
    }
    Ok(token.to_owned())
}
