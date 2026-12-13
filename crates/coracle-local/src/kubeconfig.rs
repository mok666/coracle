/// Generates a standard Kubernetes YAML `kubeconfig` for connecting a real `kubelet`
/// or `kubectl` client to `coracle-local`.
#[must_use]
pub fn generate_kubeconfig(server_url: &str, token: &str, cluster_name: &str) -> String {
    format!(
        "apiVersion: v1\n\
kind: Config\n\
clusters:\n\
- name: {cluster_name}\n\
  cluster:\n\
    server: {server_url}\n\
users:\n\
- name: coracle-client\n\
  user:\n\
    token: {token}\n\
contexts:\n\
- name: {cluster_name}\n\
  context:\n\
    cluster: {cluster_name}\n\
    user: coracle-client\n\
current-context: {cluster_name}\n"
    )
}
