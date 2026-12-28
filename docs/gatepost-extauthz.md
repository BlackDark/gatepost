# gatepost-extauthz

Standalone ext_authz service exposing this plugin's OIDC logic to any gateway that supports Envoy's `ext_authz` contract (HTTP or gRPC), not just Traefik. See [ADR-0005](adr/0005-standalone-ext-authz-service/) for why this exists and why both transports are kept.

Source: `cmd/gatepost-extauthz/`.

## Running

```sh
CONFIG_FILE=./config.yaml LISTEN_ADDR=:9002 GRPC_LISTEN_ADDR=:9003 go run ./cmd/gatepost-extauthz
```

- `CONFIG_FILE` — path to a **YAML** multi-client config (default `config.yaml`), see [Multi-client config](#multi-client-config) below. **Breaking:** the single-client JSON config is no longer supported; the process now always serves a `clients[]` map. Each entry carries the **same fields** as `.traefik.yml`'s `testData` / Traefik's dynamic plugin config (see `src/config/config.go` for all of them) under **camelCase YAML keys** — the same spelling Traefik itself uses, because both surfaces match the **Go field name** (see the casing note below). Values support `${VAR}` and `${file:/path}` expansion (same as Traefik). The two CA-bundle keys are `provider.cABundle` and `provider.cABundleFile` (note the initialism's capitals).
- `LISTEN_ADDR` — HTTP mode listener. Default `:9002`.
- `GRPC_LISTEN_ADDR` — gRPC mode listener. Unset by default (gRPC server does not start unless set).
- `SECRET_WATCH_DIRS` — optional comma-separated directories to watch (in addition to the config file's directory). Use for mounted Secret volumes so `${file:…}` rotations trigger reload.
- `SIGHUP` — triggers the same reload path as file watch.

Both modes can run simultaneously against the same Host→client map — pick whichever your gateway supports; see the compatibility table below.

## Multi-client config

One process serves many OIDC clients keyed by **Host** (exact, case-insensitive; port and one trailing FQDN dot stripped; `*.suffix` wildcards with a two-label-or-more suffix, exact wins). Unknown Host → **403**.

```yaml
clients:
  - id: grafana
    hosts:
      - grafana.example.com
    secret: ${file:/secrets/grafana/cookie-secret}   # exactly 32 chars after expand
    provider:
      url: https://idp.example.com
      clientId: grafana
      clientSecret: ${file:/secrets/grafana/client-secret}
    cookieNamePrefix: grafana
    callbackUri: /oidc/callback
    # …all other fields from src/config/config.go (Traefik camelCase YAML keys)
  - id: argo
    hosts:
      - argo.example.com
    secret: ${file:/secrets/argo/cookie-secret}
    provider:
      url: https://idp.example.com
      clientId: argo
      clientSecret: ${file:/secrets/argo/client-secret}
    cookieNamePrefix: argo
```

Rules:

- `clients` required, ≥1 entry
- Unique `id`, unique normalized hosts across clients, unique `cookieNamePrefix`, unique cookie `secret` — the uniqueness checks are **unconditional**, so two clients sharing `secret: ""` or the built-in default are rejected too, not just two clients sharing a real value.
- Hosts are normalized (lowercased, port stripped, one trailing FQDN dot stripped) and must be exact names or a whole-leftmost-label `*.suffix` wildcard whose suffix has at least two labels. A bare `*`, a `*.com`-style suffix, and a wildcard anywhere but the leftmost label are **rejected by name** at load: they match nothing (bare `*`) or silently widen to a whole public suffix (`*.com`, which this process has no public-suffix list for).
- A sub-struct explicitly set to YAML `null` (`sessionCookie:`, `authorization:`, `errorPages:`, `errorPages.unauthenticated:`, `errorPages.unauthorized:`, `authorizationHeader:`, `authorizationCookie:`, `provider:`) is **rejected with an error naming the field**, not re-defaulted. `src.New` dereferences these unconditionally, so a `null` used to panic the process; and quietly re-defaulting would contradict what the operator wrote (e.g. `authorization: null` becoming "no claim assertions"). Omit the key to get its defaults.
- No top-level shared provider/secret — everything per client
- Values support `${VAR}` and `${file:/path}` expansion (same as Traefik plugin)

**Reload:** file watch (debounced) on the config directory + `SECRET_WATCH_DIRS`, and `SIGHUP`. Bad reload keeps the previous map; bad boot exits 1. "Bad" includes **panicking**: the reload body runs under a `recover()` that logs the panic with a stack trace and keeps the previous map, so a config that triggers a bug in `src.New` can never take every tenant of the process down.

**K8s tip:** ConfigMap for the YAML; Secret volume for files under `/secrets/<id>/…`. Prefer `${file:…}` over env for secrets.

**Trust:** same-org clients in one process share blast radius. Split Deployments for cross-tenant / high-value isolation.

### Key casing

`CONFIG_FILE` keys are the lowerCamel Go field names, the same spelling Traefik uses (note `provider.cABundle` / `provider.cABundleFile`). snake_case keys are not valid; see [Plugin Config Block](guide/getting-started/middleware-configuration.md#plugin-config-block).

Boolean provider options accept a native YAML boolean or a string with `${VAR}` expansion.

`trustedProxies` in `CONFIG_FILE` has no effect in HTTP mode; use [`TRUSTED_PROXIES`](#trusted_proxies-http-mode-only).

## Network exposure

`gatepost-extauthz` is called only by the gateway (Traefik/Envoy Gateway) — never directly by browsers or API clients. The gateway calls it internally on every request, then relays the allow/deny decision back to the actual client as if it came from the protected backend. Expose it via `ClusterIP` only; it needs no public listener, ingress, or externally-resolvable name. Restrict ingress to the gateway's namespace/pods with a `NetworkPolicy` — this is defense-in-depth alongside `TRUSTED_PROXIES` below, not a substitute for it (see [Security notes](#security-notes)).

## `TRUSTED_PROXIES` (HTTP mode only)

:::caution This is not the `trustedProxies` config key
HTTP mode reads the allowlist **only** from the `TRUSTED_PROXIES` **environment variable**. The Traefik plugin, by contrast, only reads the `trustedProxies` config key.
:::

HTTP mode's `X-Forwarded-Method`/`X-Forwarded-Proto`/`X-Forwarded-Host`/`X-Forwarded-Uri` headers are only honored when the request's TCP peer address matches an entry in `TRUSTED_PROXIES` — a comma-separated list of IPs and/or CIDR ranges (e.g. `TRUSTED_PROXIES=10.42.0.0/16` for a typical pod CIDR, or the specific IP(s) of your gateway's pods/Service). **Unset by default — meaning `X-Forwarded-*` headers are never honored from anyone**, and the server logs a startup warning. This is deliberately fail-closed: get the gateway's source CIDR right, or HTTP mode will treat every request as its own literal request (no path/method rewriting), which is safe but breaks routing for gateways that rely on those headers (Traefik `forwardAuth`).

Without this, any caller that can reach the listener directly could set `X-Forwarded-Uri: /oidc/callback?...` and reach callback-only code paths regardless of what was actually requested — the same vulnerability class as [CVE-2026-40575](https://nvd.nist.gov/vuln/detail/CVE-2026-40575) in oauth2-proxy (unconditionally trusting `X-Forwarded-Uri` when reverse-proxy mode is enabled, with no source-address check). gRPC mode is unaffected — `CheckRequest`'s structured attributes carry the real method/path directly, there is no header to spoof.

Example: if your gateway's pods run with the cluster's pod CIDR (typical for Cilium/Calico), set `TRUSTED_PROXIES` to that CIDR. If you'd rather pin to the gateway's exact Service/pod IPs, use those instead (tighter, but breaks if the gateway is rescheduled onto a new IP without a corresponding config update — a CIDR covering the expected range is usually more operable).

## Which mode to use

| Gateway | Mode | Status |
|---|---|---|
| Traefik `forwardAuth` middleware | HTTP | Works. Verified end-to-end (real login) on live infra. |
| Envoy Gateway `SecurityPolicy.extAuth.http` | HTTP | **Broken for redirect-based login** — Envoy strips `Location`/`Set-Cookie` on denied responses ([envoyproxy/gateway#8202](https://github.com/envoyproxy/gateway/issues/8202), open, no fix). Non-redirect flows (pure Bearer-token APIs that only need 200/401/403) are unaffected. |
| Envoy Gateway `SecurityPolicy.extAuth.grpc` | gRPC | Works, including redirect-based login. Verified end-to-end (real login) on live infra. **Recommended for Envoy Gateway.** |
| Gateway API `ExternalAuth` HTTPRoute filter (GEP-1494) | — | Not usable — not implemented by Envoy Gateway or any other checked implementation as of writing ([envoyproxy/gateway#8422](https://github.com/envoyproxy/gateway/issues/8422), open, Backlog). |

If your gateway calls the auth backend with a fixed address and describes the real request via `X-Forwarded-Method`/`X-Forwarded-Proto`/`X-Forwarded-Host`/`X-Forwarded-Uri` headers (Traefik's convention), HTTP mode's `forwardedRequest()` adapter handles that automatically. If your gateway sends the real request line/structured attributes directly (Envoy's own HTTP or gRPC ext_authz), HTTP mode also works without the adapter doing anything (it falls back to using the request as received), and gRPC mode works natively since `CheckRequest` is already structured.

## Example: Traefik `forwardAuth`

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: extauthz-forward
spec:
  forwardAuth:
    address: http://gatepost-extauthz.<namespace>.svc.cluster.local:9002/
    authResponseHeaders:
    - X-Auth-Sub
    - X-Auth-Email
```

## Example: Envoy Gateway `SecurityPolicy` (gRPC)

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: extauthz
spec:
  targetRefs:
  - group: gateway.networking.k8s.io
    kind: HTTPRoute
    name: <your-route>
  extAuth:
    grpc:
      backendRefs:
      - name: gatepost-extauthz
        port: 9003
```

`headersToBackend` is not needed in gRPC mode — the equivalent (which headers reach the protected backend on allow) is controlled entirely by this plugin's own `config.headers` (see `src/config/config.go`'s `HeaderConfig`), since `OkHttpResponse.Headers` always carries whatever `attachHeaders()` set. Response headers that Gatepost sets on an allowed request, such as the `Set-Cookie` of a renewed session, go to the browser through `response_headers_to_add` and never to the backend.

## Security notes

- **Client-supplied identity headers at the gateway** — Gatepost strips them (well-known names, configured `headers[].name`, and `-`/`_` spellings) from its own copy of the request, so a stripped header is absent from the verdict rather than overwritten. gRPC mode turns the verdict into a diff against the request the gateway sent: headers Gatepost changed or added overwrite the client's value, unchanged headers are not repeated, and every header Gatepost deleted is returned in `headers_to_remove`. HTTP mode cannot express removal: Traefik `forwardAuth` only replaces headers listed in `authResponseHeaders` and Envoy HTTP mode only overlays `allowed_upstream_headers`. Stripping client copies of the other headers is then the job of the gateway, not of this service. List every header Gatepost sets in `authResponseHeaders`, and remove the rest before the auth call, for example with a Traefik `headers` middleware (`customRequestHeaders: {X-Forwarded-User: ""}`) placed ahead of `forwardAuth`, or `request_headers_to_remove` on the Envoy route. Both treat `X-Forwarded-User` and `X_Forwarded_User` as different names, and `authResponseHeaders` does not remove the underscore spelling either. A backend that maps `-` and `_` to the same variable therefore needs the alias spellings of every trusted identity header removed too, or underscore header names rejected at the edge (Envoy: `headers_with_underscores_action: REJECT_REQUEST`). Keep any header the gateway needs to authenticate the request itself.

- **Sessions are stateless** (encrypted into the session cookie with each client's `secret`), so replicas scale horizontally when they mount the same config and secrets.
- **Unknown Host → 403** (no default client). `Host` / `X-Forwarded-Host` chooses which OIDC client applies, so tenant selection depends on gateway-only reachability and a narrow `TRUSTED_PROXIES`.

### Known gaps

- **HTTP mode cannot tell an allowed request from a page Gatepost answers itself with 200.** The gateway reads any 2xx as "allow", so a request to `frontChannelLogoutUri` is forwarded to the backend. Gatepost's `Set-Cookie` on such a response, or on a renewed session, reaches the browser only if the gateway copies it, for example with Traefik's `addAuthCookiesToResponse`. gRPC mode is not affected.
- **No TLS on either listener.** Only acceptable for cluster-internal gateway-to-auth traffic. Add `BackendTLSPolicy` or similar if the call crosses a trust boundary.
- **No `NetworkPolicy` is shipped.** Restrict ingress to the gateway yourself (see [Network exposure](#network-exposure)).
- **No rate limiting or request body size cap** in HTTP mode (gRPC mode has grpc-go's 4 MiB default).
