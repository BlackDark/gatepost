<div align="center">

# Gatepost

**OIDC authentication for Traefik and ext_authz gateways.**<br>
Hardened OpenID Connect relying party as a Traefik v3+ plugin and an experimental standalone Envoy `ext_authz` service.

[![CI](https://github.com/BlackDark/gatepost/actions/workflows/ci.yml/badge.svg)](https://github.com/BlackDark/gatepost/actions/workflows/ci.yml)
[![E2E Tests](https://github.com/BlackDark/gatepost/actions/workflows/e2e-tests.yml/badge.svg)](https://github.com/BlackDark/gatepost/actions/workflows/e2e-tests.yml)
[![Release](https://img.shields.io/github/v/release/BlackDark/gatepost)](https://github.com/BlackDark/gatepost/releases/latest)
[![License](https://img.shields.io/github/license/BlackDark/gatepost)](LICENSE)

</div>

## Why

Putting OpenID Connect in front of self-hosted services usually means running a separate auth proxy per gateway or accepting loose defaults for OIDC state, cookies, and forwarded headers. Gatepost runs inside Traefik v3+ (or as a standalone `ext_authz` sidecar) with hardened protocol defaults out of the box.

- **Hardened OIDC flows**: Purpose-bound AES-GCM-sealed expiring `state`, PKCE `code_verifier` inside `state`, login CSRF cookie binding, and mandatory ID token `nonce` validation ([ADRs](docs/adr/)).
- **Safer defaults**: Opt-in `trustedProxies`, opt-in redirect URI wildcards, pinned authorization params, bounded IdP call timeouts, and strict 32-byte secrets.
- **Full session lifecycle**: Idle and max session lifetimes, step-up auth (`maxAuthAgeSeconds`), refresh-token revocation on logout, and validated front-channel logout.
- **Two entry points, one core**: Native Traefik plugin (`src/`) plus an experimental Envoy `ext_authz` HTTP/gRPC sidecar (`cmd/gatepost-extauthz/`).

> [!WARNING]
> Read [`CHANGELOG.md`](CHANGELOG.md) for breaking changes before upgrading. `cmd/gatepost-extauthz` is **experimental** — see [`docs/gatepost-extauthz.md`](docs/gatepost-extauthz.md) before production use.

## Install

Enable the plugin in Traefik's static configuration (see [releases](https://github.com/BlackDark/gatepost/releases/latest) for the latest tag):

```yaml
experimental:
  plugins:
    gatepost:
      moduleName: github.com/BlackDark/gatepost
      version: v0.1.3
```

Then attach `plugin.gatepost` in your dynamic config — see the [getting started guide](docs/guide/getting-started/index.md) and [configuration reference](docs/guide/getting-started/middleware-configuration.md).

For Envoy Gateway, Istio, or Contour (experimental), pull `ghcr.io/blackdark/gatepost/gatepost-extauthz:latest` and see [`docs/gatepost-extauthz.md`](docs/gatepost-extauthz.md).

## Features

- **OIDC & sessions**: Sealed expiring `state`, PKCE-in-state for parallel logins, login CSRF & `nonce` checks, stateless chunked cookies, bounded session lifetimes, step-up auth, and logout revocation.
- **Access control**: Separate `unauthenticatedBehavior` and `unauthorizedBehavior`, claim/role rules, bypass rules, spoofed-header stripping, and `${file:/path}` secrets.
- **Identity providers**: Tested with ZITADEL, Kanidm, Keycloak, Microsoft Entra ID, Authentik, Pocket ID, and Logto — see [provider guides](docs/guide/identity-providers/index.md).

## FAQ

### Does Gatepost work with Traefik v2?

No. Gatepost is only tested against Traefik v3+.

### Why are callbacks failing behind an ingress or reverse proxy?

Forwarded-header trust is opt-in. List your proxy CIDRs in `trustedProxies` so Gatepost builds the right `redirect_uri` ([details](docs/guide/getting-started/faq.md#my-idp-rejects-the-callback--login-loops-after-upgrading)).

### How does Gatepost relate to `traefik-oidc-auth`?

Gatepost started as a hardened fork of `sevensolutions/traefik-oidc-auth` and now releases independently. See the [rename & migration table](docs/guide/getting-started/faq.md#how-does-gatepost-relate-to-traefik-oidc-auth) and [full FAQ](docs/guide/getting-started/faq.md).

## Development

Requires [mise](https://mise.jdx.dev).

```bash
git clone https://github.com/BlackDark/gatepost && cd gatepost
mise install
mise run check
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for local Docker Compose IdP stacks, running `gatepost-extauthz` locally, and PR guidelines. Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

---

<p align="center">
<a href="https://github.com/BlackDark/gatepost/issues/new">Report a bug</a> · <a href="SECURITY.md">Security</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="https://ko-fi.com/blackdark93">Support on Ko-fi</a> · License: <a href="LICENSE">MIT</a><br>
<sub>Gatepost is not affiliated with Traefik Labs, Envoy, or any listed identity provider.</sub>
</p>
