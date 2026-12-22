---
sidebar_position: 1
---

# Getting Started

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

## Configure the Plugin

Enable the plugin in your traefik configuration.

```yml
experimental:
  plugins:
    gatepost:
      moduleName: "github.com/BlackDark/gatepost"
      version: "v0.1.7"
```

## Configure Middleware

:::caution
You must set `secret` to your own random string of 32 ASCII characters: the plugin refuses to start with the built-in default.
You can generate one here: https://it-tools.tech/token-generator?length=32
:::

<Tabs>
  <TabItem value="yaml" label="YAML" default>

This is an example using [YAML file](https://doc.traefik.io/traefik/providers/file/) config

```yml
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
  # highlight-start
    oidc-auth:
      plugin:
        gatepost:
          secret: "<your-random-32-character-secret>"
          provider:
            url: "https://<YourIdentityProviderUrl>"
            clientId: "<YourClientId>"
            clientSecret: "<YourClientSecret>"
            #usePkce: false # PKCE is on by default
          scopes: ["openid", "profile", "email"]
    # highlight-end

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "HostRegexp(`.+`)"
      service: whoami
      # highlight-next-line
      middlewares: ["oidc-auth"]
```

  </TabItem>
  <TabItem value="k8s" label="Kubernetes">

This is an example using [Kubernetes IngressRoute CRD](https://doc.traefik.io/traefik/providers/kubernetes-crd/) config

```yml
apiVersion: v1
kind: Secret
metadata:
  name: oidc-secret
  namespace: traefik
type: Opaque
stringData:
  pluginSecret: "<your-random-32-character-secret>"
  providerClientSecret: "<YourClientSecret>"
---
apiVersion: traefik.io/v1alpha1
# highlight-next-line
kind: Middleware
metadata:
  name: oidc
  namespace: traefik
spec:
  # highlight-start
  plugin:
    gatepost: # same key as in the static configuration
      secret: "urn:k8s:secret:oidc-secret:pluginSecret"
      provider:
        # You could just write strings here for the values.
        clientId: "abcd-12345"
        # Or you can reference a Secret in the same namespace as the Middleware.
        # This will resolve to the value of the providerClientSecret key
        # in the secret named oidc-secret.
        clientSecret: "urn:k8s:secret:oidc-secret:providerClientSecret"
  # highlight-end
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: whoami
  namespace: traefik
spec:
  routes:
    - kind: Rule
      match: Host(`whoami.mycluster.com`)
      # highlight-start
      middlewares:
        - name: oidc
      # highlight-end
      services:
        - kind: Service
          name: whoami
          port: 80
```

  </TabItem>
</Tabs>
