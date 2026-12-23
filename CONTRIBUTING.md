# Contributing to gatepost

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

By contributing you confirm that you authored the content or have the rights to it, and that it may be provided under the project [licence](LICENSE).

## Issues

Search the [existing issues](https://github.com/BlackDark/gatepost/issues) first. For bugs, use the latest version and include reproduction steps, Traefik logs, and versions/platform. For larger changes or features, open an issue before a PR.

**Never report security issues publicly**; follow the [Security Policy](SECURITY.md).

## Local development

Tooling is managed with [mise](https://mise.jdx.dev). Run the full non-Docker verification suite before opening a PR:

```bash
git clone https://github.com/BlackDark/gatepost && cd gatepost
mise install
mise run check
```

### Local Traefik + IdP stacks

Docker is required for the compose workspaces under `workspaces/`. Plugin config lives in `workspaces/configs/http.yml` and reloads automatically.

- **Keycloak** (`admin` / `admin` at `http://localhost:9080`):
  ```bash
  docker compose -f workspaces/keycloak/docker-compose.yml up
  ```
- **Other bundled IdPs**: `workspaces/zitadel`, `workspaces/pocket-id`, and `workspaces/logto` follow the same `docker compose -f …/docker-compose.yml up` pattern.
- **External IdP**: create `workspaces/external-idp/.env` with `PROVIDER_URL`, `CLIENT_ID`, `CLIENT_SECRET`, and `VALIDATE_AUDIENCE=true`, then run `docker compose -f workspaces/external-idp/docker-compose.yml up`.

### Standalone `ext_authz` service

```bash
CONFIG_FILE=./config.yaml LISTEN_ADDR=:9002 GRPC_LISTEN_ADDR=:9003 go run ./cmd/gatepost-extauthz
```

`GRPC_LISTEN_ADDR` is optional. See [`docs/gatepost-extauthz.md`](docs/gatepost-extauthz.md) for the config format and gateway wiring.

Use [Conventional Commits](https://www.conventionalcommits.org/) for PR titles and commits (`release-please` derives releases and `CHANGELOG.md` from them).

## Documentation

User-facing docs live in [`docs/guide/`](docs/guide/); ADRs in [`docs/adr/`](docs/adr/).
