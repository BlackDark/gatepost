
# Pocket ID
A simple and easy-to-use OIDC provider that allows users to authenticate exclusively using [passkeys](https://fidoalliance.org/passkeys/).

[https://github.com/pocket-id/pocket-id](https://github.com/pocket-id/pocket-id)

## Setup Pocket ID

1. Log into the admin interface and navigate to  *OIDC Clients* on the sidebar.
2. Click *Add OIDC Client*. Give it a name and provide a callback URL e.g. `https://my-app.mydomain.com/oidc/callback`.  Save.
3. Copy the client ID and client secret and use them below.

:::important
Please make sure you also provide the same callback URL as a *Logout Callback URL* in Pocket ID.
Otherwise logout will not work. See [here](https://github.com/pocket-id/pocket-id/issues/238) and [here](https://github.com/sevensolutions/traefik-oidc-auth/issues/153).
:::

## Middleware Configuration

```yml
http:
  middlewares:
    oidc-auth:
      plugin:
        gatepost:
          secret: "<your-random-32-character-secret>"
          provider:
            url: "https://pocket-id.mydomain.com/"
            clientId: "<YourClientId>"
            clientSecret: "<YourClientSecret>"
          scopes: ["openid", "profile", "email"]  # "groups" also supported
```

### With groups authorization

```yml
http:
  middlewares:
    oidc-auth:
      plugin:
        gatepost:
          secret: "<your-random-32-character-secret>"
          provider:
            url: "https://pocket-id.mydomain.com/"
            clientId: "<YourClientId>"
            clientSecret: "<YourClientSecret>"
          scopes: ["openid", "profile", "email", "groups"]
          authorization:
            assertClaims:
              - name: groups
                anyOf: ["name_of_the_group_you_want_to_authorize"]
```

## Token revocation

Pocket ID 3.5.0 and later advertise a `revocation_endpoint` in their discovery document, so [`revokeTokensOnLogout`](../getting-started/middleware-configuration.md#provider) works without extra configuration. Restart Traefik (or `gatepost-extauthz`) after upgrading Pocket ID, because Gatepost caches the discovery document.

Revoking the current refresh token ends the whole grant from that login, so copies of the session cookie stop working at their next token renewal. Logins on other devices have their own grants and are not affected.

:::warning
Each renewal replaces the refresh token, and Pocket ID accepts the old one for only one more minute. If a copied cookie was renewed more than a minute before the logout, the browser that logs out only holds the old token. The logout then clears its cookie but revokes nothing at Pocket ID, and the copy keeps renewing.
:::

To cut off a user reliably, remove their authorization for the client in Pocket ID. This revokes all of that user's grants for the client, whichever token a copied cookie holds.
