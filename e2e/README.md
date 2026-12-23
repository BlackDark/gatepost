# E2E Tests

End to end tests are executed by using [_Microsoft Playwright_](https://playwright.dev/).
The test infrastructure is set up by [_docker compose_](https://docs.docker.com/compose/).

Test files are located in the _./tests_-folder within subfolders for different configurations or IDPs.

We're using _bun_ which can be installed by following the [official instructions](https://bun.com/docs/installation).

## First-time setup

```
bun install
bunx playwright install
```

## How to run the tests

```
bunx playwright test
```

You can also run the tests and watch the browser, or use the interactive UI mode:

```
bunx playwright test --headed
```
```
bunx playwright test --ui
```

## The two projects, and what each covers

There are two Playwright projects, both against `ghcr.io/navikt/mock-oauth2-server:5.0.2`.
They publish different host ports (9080/9443/8080 vs 9180/9543/8180) and write to
different Traefik config files (`.http.yml` vs `.http-tls.yml`), so both stacks can be up
at the same time and neither can overwrite the other's config mid-run.

```
bun run prepare          # pulls images for the mock-oidc project
bunx playwright test --project=mock-oidc
```

```
bun run prepare:tls      # generates a throwaway CA, then pulls the mock image
bunx playwright test --project=mock-oidc-tls
```

`prepare:tls` is required before `mock-oidc-tls`: it runs `tests/mock-oidc-tls/gencerts.sh`,
which creates `tests/mock-oidc-tls/certificates/` (gitignored, regenerated per run). The
suite fails fast with an explanatory error if that directory is missing.

### `mock-oidc` — general behaviour

Plain HTTP against the mock IdP. Covers login/logout over both entrypoints, post-login
redirects, headers, authorization rules, external authentication, error pages, and PKCE.

### `mock-oidc-tls` — the custom-CA trust path

TLS is terminated by nginx in front of the mock (see `tests/mock-oidc-tls/nginx.conf`).

Covers `provider.cABundle` and `provider.cABundleFile`: the option pair that lets the
plugin trust an IdP whose certificate is signed by a CA that is in nobody's system trust
store. Nine cases, T1–T9:

- **T1/T2** — the correct bundle, as a file and as inline base64, must complete a real
  login. T2 asserts _equivalence_ with T1 (same final status **and** the same authorize
  redirect target), not merely that it worked.
- **T3** — no bundle at all must fail with `x509: certificate signed by unknown
  authority`. This is what gives T1 meaning: without it, T1 could pass because the mock
  was reachable rather than because the bundle was honoured.
- **T4/T5/T6** — a valid but _wrong_ CA, an _empty_ `cABundleFile`, and a bundle file of
  _garbage_ PEM. Each is distinguished from T3 by a log line: `Loaded CA bundle` proves
  the file was read and applied (wrong CA), `Failed to append CA bundle` proves it was
  read but unparseable (garbage).
- **T7/T8/T9** — config errors that make the plugin's `New()` fail: invalid base64
  inline bundle, nonexistent bundle path, both options set at once.

T7–T9 assert on the plugin's **log line** rather than an HTTP status, on purpose: a config
whose constructor errored never becomes a router, so whether Traefik answers 404 or 500
is an internal detail that is deliberately not pinned. The log line is deterministic.

The negative cases also poll the Traefik log with a bounded retry rather than sleeping,
because the plugin logs asynchronously relative to the HTTP response.

## Known limitations: what no test here proves

mock-oauth2-server is the only IdP and it is deliberately permissive, so a regression against a real provider can be invisible to CI:

- It does not check `client_secret` or validate `redirect_uri`.
- It silently accepts a **missing** PKCE verifier (only a wrong one is rejected), so a PKCE downgrade is not caught.
- It emits no `sid` claim (front-channel logout keyed on `sid` is untested) and no `*_supported` discovery metadata.

Not covered end-to-end at all (unit tests only): `maxSessionLifetimeSeconds`, `sessionIdleTimeoutSeconds`, `trustedProxies`, `authorizationParamsOverridable`, `sessionStorageType`, `provider.revokeTokensOnLogout`, `provider.maxAuthAgeSeconds`, `provider.oidcTimeoutSeconds`. All can be tested against the plain-HTTP `mock-oidc` project.
