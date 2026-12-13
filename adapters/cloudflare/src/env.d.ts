declare module "*.wasm" {
  const module: WebAssembly.Module;
  export default module;
}

declare namespace Cloudflare {
  interface GlobalProps {
    mainModule: typeof import("./index");
    durableNamespaces: "ClusterSupervisor";
  }

  interface Env {
    CLUSTER: DurableObjectNamespace<import("./cluster").ClusterSupervisor>;
    /** Kubernetes static token file (`token,user,uid,"group1,group2"` per line). Secret. */
    CORACLE_TOKENS?: string;
    /** Optional RBAC RoleBindings (JSON array, `coracle-ports` `RoleBinding`). */
    CORACLE_ROLE_BINDINGS?: string;
    /**
     * Enables the test-only `/_coracle/admin/*` fault-injection API and per-test cluster
     * isolation (`x-coracle-cluster`). Never set in production.
     */
    CORACLE_ADMIN_TOKEN?: string;
    /** `auto` (default): controllers run inline and from `alarm()`; `manual`: admin only. */
    CORACLE_CONTROLLERS?: string;
    /** Maximum request body in bytes (default 3 MiB, as kube-apiserver). */
    CORACLE_MAX_BODY_BYTES?: string;
  }
}
