---
sidebar_position: 6
---

# Bypass Authentication Rule

When using the *gatepost* middleware, every request requires authentication by default.
But you might want to forward some public paths to the upstream directly or skip authentication if you're accessing your service from an internal network etc. This is where the `bypassAuthenticationRule` comes in.

It lets you specify a rule, similar to traefik's `router`-rules. If a request matches this rule, it is forwarded to the upstream service without any authentication.

Here is an example:

```yml
http:
  middlewares:
    oidc-auth:
      plugin:
        gatepost:
          secret: "<your-random-32-character-secret>"
          provider:
            url: "${PROVIDER_URL}"
            clientId: "${CLIENT_ID}"
            clientSecret: "${CLIENT_SECRET}"
          # highlight-next-line
          bypassAuthenticationRule: "PathPrefix(`/public`) || HeaderRegexp(`X-Real-Ip`, `^172\\.18\\.`)"
```

:::tip
Multiple rules can also be combined logically by using `&&` (logical and) and `||` (logical or). A rule can also be negated by putting a `!` in front of it.
:::

The following rules are available:

| Rule | Description |
|---|---|
| <code>Header(&#96;X-Real-Ip&#96;, &#96;172.18.0.2&#96;)</code> | Match every request with an `X-Real-Ip` header set to `172.18.0.2`. |
| <code>HeaderRegexp(&#96;X-Real-Ip&#96;, &#96;^172\\.18\\.&#96;)</code> | Match every request with an `X-Real-Ip` header matching the given regex. |
| <code>Host(&#96;example\\.com&#96;)</code> | Match every request with the host set to `example.com`. |
| <code>HostRegexp(&#96;[a-z]\\.example\\.com&#96;)</code> | Match every request with the host matching the given regex. |
| <code>Path(&#96;/products&#96;)</code> | Match every request where the path matches `/products` exactly. |
| <code>PathPrefix(&#96;/products&#96;)</code> | Match every request by a path prefix. Eg. `/products/123` would match, `/user` would not match. |
| <code>PathRegexp(&#96;^/products/(shoes&#124;socks)/[0-9]+$&#96;)</code> | Match every request path against the given regex. |
| <code>Method(&#96;POST&#96;)</code> | Match every POST request. |
| <code>Query(&#96;apikey&#96;, &#96;1234&#96;)</code> | Match every request by a query parameter. Eg. `?apikey=1234` would match, `?apikey=4321` would not match. |
| <code>QueryRegexp(&#96;apikey&#96;, &#96;^[0-9]+$&#96;)</code> | Match the specified query parameter against the given regex. |

:::warning
Path rules (`Path`, `PathPrefix`, `PathRegexp`) evaluate the path as received by the middleware.
To prevent path traversal mismatches such as `/public/../admin` or `/public/..;/admin` (which some upstreams resolve to `/admin`),
any rule containing a path matcher fails closed and never matches requests whose path contains dot segments (`.`, `..`, including with path parameters like `..;`),
backslashes, or leftover percent-encoded separators (`%2e`, `%2f`, `%5c`, `%3b`). Such requests cannot bypass authentication through this rule; the configured `unauthenticatedBehavior` still applies.

Prefer anchored regular expressions (e.g. `^/public/`) for `PathRegexp` and keep Traefik's `sanitizePath` option enabled (the default).
:::

:::note
In order to forward headers to the upstream service when authentication is bypassed the `includeWhen` option of that header needs to be set to `Always` or `Public`. 
Otherwise the header will not be set, even if an existing session is present.
:::
