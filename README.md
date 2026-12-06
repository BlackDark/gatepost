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

Putting OpenID Connect in front of self-hosted services usually means either a separate auth proxy for every gateway or a plugin with loose defaults around OIDC `state`, cookies, and forwarded headers. Gatepost runs directly inside Traefik (or as a shared `ext_authz` sidecar) with hardened protocol defaults out of the box.

- **Hardened OIDC flows**: AES-GCM-sealed expiring `state` with purpose binding, PKCE `code_verifier` inside `state` (safe for parallel logins), login CSRF cookie binding, and mandatory ID token `nonce` validation ([ADRs](docs/adr/)).
- **Safer defaults**: Opt-in `trustedProxies`, opt-in redirect URI wildcards, pinned authorization parameters, bounded IdP call timeouts, and strict 32-byte encryption secrets.
- **Stateless sessions with full lifecycle control**: Idle and max session lifetimes, step-up authentication (`maxAuthAgeSeconds`), refresh-token revocation on logout, and front-channel logout validation.
- **One core, two entry points**: Use it as a native Traefik v3+ middleware (`src/`) or behind Envoy Gateway, Istio, or Contour via the experimental `gatepost-extauthz` service (`cmd/gatepost-extauthz/`).

> [!WARNING]
> Breaking changes are recorded in [`CHANGELOG.md`](CHANGELOG.md) — read it before upgrading.
> The standalone `gatepost-extauthz` service is **experimental**; see [`docs/gatepost-extauthz.md`](docs/gatepost-extauthz.md) for known gaps before running it in production.

## Install

### Traefik plugin

Enable Gatepost in Traefik's static configuration (check [releases](https://github.com/BlackDark/gatepost/releases/latest) for the latest tag):

```yaml
experimental:
  plugins:
    gatepost:
      moduleName: github.com/BlackDark/gatepost
      version: v0.1.3
```

Then configure the `plugin.gatepost` middleware in your dynamic configuration. Start with the [getting started guide](docs/guide/getting-started/index.md) and the [middleware configuration reference](docs/guide/getting-started/middleware-configuration.md).

### Standalone `ext_authz` service (experimental)

Multi-arch OCI images (`linux/amd64`, `linux/arm64`) are published to GHCR on every release:

```bash
docker pull ghcr.io/blackdark/gatepost/gatepost-extauthz:latest
```

See [`docs/gatepost-extauthz.md`](docs/gatepost-extauthz.md) for configuration, HTTP/gRPC modes, `TRUSTED_PROXIES`, and gateway wiring.

## Features

### Hardened OIDC & sessions

- **Purpose-bound sealed `state`**: AES-GCM-sealed with a 10-minute expiry and AEAD purpose binding, preventing cross-use with session cookies ([ADR-0002](docs/adr/0002-sealed-oidc-state/)).
- **PKCE in `state`**: Stores `code_verifier` encrypted inside `state` instead of a shared cookie so concurrent logins do not overwrite each other ([ADR-0001](docs/adr/0001-pkce-verifier-in-oidc-state/)).
- **Login CSRF & `nonce`**: Binds login initiation to a CSRF cookie ([ADR-0003](docs/adr/0003-login-csrf-binding/)) and requires matching ID token `nonce` claims ([ADR-0004](docs/adr/0004-oidc-nonce/)).
- **Session & logout controls**: Configurable `maxSessionLifetimeSeconds`, `sessionIdleTimeoutSeconds`, step-up authentication (`provider.maxAuthAgeSeconds`), refresh-token revocation on logout, and front-channel logout requiring `sid` or `id_token_hint`.

### Access control & configuration

- **Separate auth behaviors**: Distinct `unauthenticatedBehavior` (no credentials) and `unauthorizedBehavior` (credentials rejected) settings, plus authorization rules and bypass rules.
- **Strict request handling**: Strips spoofed identity and configured headers, requires explicit `trustedProxies` before trusting `X-Forwarded-*` headers, pins `authorizationParams` unless listed in `authorizationParamsOverridable`, and keeps redirect URI wildcards opt-in (`TOA_ENABLE_REDIRECT_URI_WILDCARDS=true`).
- **File-backed secrets**: Load any secret value at render time via `${file:/path}`.

### Tested identity providers

| Provider | Status | Guide |
|---|---|---|
| ZITADEL | ✅ | [zitadel.md](docs/guide/identity-providers/zitadel.md) |
| Kanidm | ✅ | [kanidm.md](docs/guide/identity-providers/kanidm.md) |
| Keycloak | ✅ | [keycloak.md](docs/guide/identity-providers/keycloak.md) |
| Microsoft Entra ID | ✅ | [entra-id.md](docs/guide/identity-providers/entra-id.md) |
| Authentik | ✅ | [authentik.md](docs/guide/identity-providers/authentik.md) |
| Pocket ID | ✅ | [pocket-id.md](docs/guide/identity-providers/pocket-id.md) |
| Logto | ✅ | [logto.md](docs/guide/identity-providers/logto.md) |
| HashiCorp Vault | ❌ | Not supported |
| GitHub | ❌ | OAuth only, no OIDC |

## FAQ

### How does Gatepost relate to `traefik-oidc-auth`?

Gatepost started as a hardened fork of [sevensolutions/traefik-oidc-auth](https://github.com/sevensolutions/traefik-oidc-auth) and now releases independently. Tags in this repository do not correspond to upstream version numbers; use [`docs/guide/`](docs/guide/) and [`CHANGELOG.md`](CHANGELOG.md) for Gatepost.

| Before | After |
|---|---|
| `github.com/BlackDark/test-oidc-traefik-plugin` | `github.com/BlackDark/gatepost` |
| dynamic-config key `traefik-oidc-auth:` | `gatepost:` |
| `cmd/extauth-server` | `cmd/gatepost-extauthz` |
| default `cookieNamePrefix` `TraefikOidcAuth` | `Gatepost` |

### Does Gatepost work with Traefik v2?

No. Gatepost is only tested against Traefik v3+.

### Can I use Gatepost with Envoy Gateway, Istio, or Contour?

Yes, via the experimental `cmd/gatepost-extauthz` service, which speaks Envoy's HTTP and gRPC `ext_authz` protocols. See [`docs/gatepost-extauthz.md`](docs/gatepost-extauthz.md) and [ADR-0005](docs/adr/0005-standalone-ext-authz-service/).

### Why are OIDC callbacks failing behind an ingress or reverse proxy?

Forwarded-header trust is opt-in. `X-Forwarded-Proto` and `X-Forwarded-Host` are ignored unless the proxy peer is listed in `trustedProxies` (empty by default). Set `trustedProxies` so Gatepost builds the right `redirect_uri`.

## Development

Requires [mise](https://mise.jdx.dev) (and Docker for local IdP workspaces under `workspaces/`).

```bash
git clone https://github.com/BlackDark/gatepost && cd gatepost
mise install
mise run check
```

To run a local Traefik + Keycloak stack (`admin` / `admin` on `http://localhost:9080`):

```bash
docker compose -f workspaces/keycloak/docker-compose.yml up
```

Other bundled IdP workspaces live in `workspaces/zitadel`, `workspaces/pocket-id`, `workspaces/logto`, and `workspaces/external-idp`. To run the standalone `ext_authz` service locally:

```bash
CONFIG_FILE=./config.yaml LISTEN_ADDR=:9002 GRPC_LISTEN_ADDR=:9003 go run ./cmd/gatepost-extauthz
```

Issues and PRs are welcome; follow Conventional Commits and run `mise run check` first. Report security issues privately via [`SECURITY.md`](SECURITY.md).

---

<p align="center">
<a href="https://github.com/BlackDark/gatepost/issues/new">Report a bug</a> · <a href="SECURITY.md">Security</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="https://ko-fi.com/blackdark93">Support on Ko-fi</a> · License: <a href="LICENSE">MIT</a><br>
<sub>Gatepost is not affiliated with Traefik Labs, Envoy, or any listed identity provider.</sub>
</p>
