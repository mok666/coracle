// Adapter 1 Worker entry: every Kubernetes API request goes to the single Parent
// Supervisor (Cluster Durable Object). TLS is terminated by Cloudflare's edge, so the
// kubelet only ever opens an outbound HTTPS connection.

import { adminAuthorized } from "./cluster";

export { ClusterSupervisor } from "./cluster";
export { NamespaceFacet } from "./facet";

const DEFAULT_CLUSTER = "cluster";
const CLUSTER_NAME = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;

export default {
  async fetch(request: Request, env: Cloudflare.Env): Promise<Response> {
    let name = DEFAULT_CLUSTER;
    // Per-test cluster isolation exists only where the test-only admin API is enabled
    // and the caller proves the admin token.
    const requested = request.headers.get("x-coracle-cluster");
    if (requested !== null && adminAuthorized(env, request) && CLUSTER_NAME.test(requested)) {
      name = requested;
    }
    return env.CLUSTER.get(env.CLUSTER.idFromName(name)).fetch(request);
  },
} satisfies ExportedHandler<Cloudflare.Env>;
