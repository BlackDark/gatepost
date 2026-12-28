import * as fs from 'node:fs';
import * as path from 'node:path';

const ROUTERS_API = 'http://localhost:8080/api/http/routers';
const MIDDLEWARES_API = 'http://localhost:8080/api/http/middlewares';

// Bounded wait for Traefik to apply a rewritten file-provider config. Overridable so a
// debugging run can extend it without editing the file.
const CONFIG_WAIT_TIMEOUT_MS = Number(process.env.E2E_CONFIG_WAIT_MS ?? 90_000);

type TraefikRouter = { name?: string; provider?: string };
type TraefikMiddleware = {
  name?: string;
  provider?: string;
  plugin?: { gatepost?: { CookieNamePrefix?: string } };
};

function routerNamesFromYaml(yaml: string): string[] {
  const match = yaml.match(/(?:^|\n) {2}routers:\n([\s\S]*?)(?=\n {2}\w|\n*$)/);
  if (!match) return [];
  return [...match[1].matchAll(/^ {4}([\w-]+):/gm)].map((m) => m[1]);
}

async function fetchJson<T>(url: string): Promise<T | null> {
  try {
    const res = await fetch(url);
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  }
}

async function fileRouterNames(): Promise<string[] | null> {
  const routers = await fetchJson<TraefikRouter[]>(ROUTERS_API);
  if (!Array.isArray(routers)) return null;
  return routers.flatMap((r) => {
    if (r.provider !== 'file' || typeof r.name !== 'string') return [];
    return [r.name.replace(/@file$/, '')];
  });
}

async function fileOidcPrefixes(): Promise<string[] | null> {
  const middlewares = await fetchJson<TraefikMiddleware[]>(MIDDLEWARES_API);
  if (!Array.isArray(middlewares)) return null;
  return middlewares
    .filter((m) => m.provider === 'file' && m.plugin?.gatepost)
    .map((m) => m.plugin?.gatepost?.CookieNamePrefix ?? '');
}

/** Returns the CookieNamePrefix stamped into the config, which identifies it in responses. */
export async function configureTraefik(
  yaml: string,
  opts?: {
    /**
     * Filename under e2e/. A second suite must use its own, or it overwrites the
     * other's Traefik config.
     */
    file?: string;
    /**
     * Default true. Use false for configs the plugin rejects in New(), which Traefik
     * never applies.
     */
    wait?: boolean;
  },
): Promise<string> {
  const filePath = path.join(__dirname, opts?.file ?? '.http.yml');
  const marker = `e2e${Date.now()}`;
  // Anchored to a line start: `gatepost:` is short enough to appear inside an
  // image ref, URL, or comment, and a bare global replace would stamp a bogus
  // CookieNamePrefix into whatever it happened to match first.
  const stamped = yaml.replace(
    /^(\s*)gatepost:/gm,
    (_match, indent: string) => `${indent}gatepost:\n${indent}  CookieNamePrefix: "${marker}"`,
  );
  const expectedRouters = routerNamesFromYaml(stamped).sort();
  fs.writeFileSync(filePath, stamped);

  if (opts?.wait === false) {
    return marker;
  }

  // beforeAll writes config before Traefik is up — nothing to wait on.
  if ((await fileRouterNames()) === null) {
    return marker;
  }

  // Generous because a loaded CI runner can be slow to re-run OIDC discovery.
  const deadline = Date.now() + CONFIG_WAIT_TIMEOUT_MS;
  let last = '';
  while (Date.now() < deadline) {
    const routers = ((await fileRouterNames()) ?? []).sort();
    const prefixes = (await fileOidcPrefixes()) ?? [];
    last = `routers=[${routers.join(',')}] prefixes=[${prefixes.join(',')}]`;

    const routersReady =
      expectedRouters.length > 0 &&
      routers.length === expectedRouters.length &&
      expectedRouters.every((name, i) => name === routers[i]);

    const middlewaresReady = prefixes.length > 0 && prefixes.every((prefix) => prefix === marker);

    if (routersReady && middlewaresReady) {
      await new Promise((r) => setTimeout(r, 200));
      return marker;
    }
    await new Promise((r) => setTimeout(r, 200));
  }

  throw new Error(`Traefik config not ready. ${last}`);
}
