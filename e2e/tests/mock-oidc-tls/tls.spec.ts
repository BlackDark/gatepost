/**
 * provider.cABundle / cABundleFile against mock-oauth2-server behind an nginx
 * TLS terminator (see nginx.conf).
 */

// Module scope: read per TLS connection by Node's fetch, which ignoreHTTPSErrors
// (browser only) does not cover.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

import { X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { expect, type Page, type Response, test } from '@playwright/test';
import * as dockerCompose from 'docker-compose';
import { configureTraefik } from '../../utils';

const HTTP_URL = 'http://localhost:9180';
const HTTPS_URL = 'https://localhost:9543';
const IDP_HEALTH_URL = 'https://127.0.0.1:8443/isalive';
// The authorization endpoint the plugin must redirect to. Asserting on this
// rather than "we got some redirect" is what makes T1 meaningful.
const AUTHORIZE_PATH = '/default/authorize';
const PLUGIN_SECRET = '0123456789abcdef0123456789abcdef';
// Without it, unauthenticatedBehavior Auto answers 401 instead of a redirect.
const HTML_ACCEPT = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8';
const CERT_DIR = path.join(__dirname, 'certificates');

const X509_UNKNOWN_AUTHORITY = 'x509: certificate signed by unknown authority';
// Must match the -subj CN in gencerts.sh.
const CA_COMMON_NAME = 'Mock OIDC Test CA';

// Both targets are measured inside T2: CI retries run in a fresh worker and each
// test must be runnable alone with -g, so nothing can be borrowed from T1.

// The traefik log is shared by all tests, so negative cases only search past a
// mark taken before rewriting the config.
async function traefikLogMark(): Promise<number> {
  return (await traefikLogs()).length;
}

// Polls because the plugin logs asynchronously to the HTTP response.
async function waitForTraefikLog(
  mark: number,
  needle: string,
  timeoutMs = 15_000,
): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  let tail = '';
  while (Date.now() < deadline) {
    tail = (await traefikLogs()).slice(mark);
    if (tail.includes(needle)) {
      return tail;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for traefik to log ${JSON.stringify(needle)}.\n` +
      `--- traefik log since mark ---\n${tail.slice(-4000)}`,
  );
}

// logs() resolves to { out, err }; the plugin's lines can be in either.
async function traefikLogs(): Promise<string> {
  try {
    const result = await dockerCompose.logs('traefik', { cwd: __dirname });
    return `${result.out}${result.err}`;
  } catch (err) {
    // A diagnostics helper that throws would mask the failure being reported.
    return `(failed to read traefik logs: ${String(err)})`;
  }
}

/**
 * A valid Traefik HTTP config whose only variable is the provider block. The
 * default (no CA bundle) is the negative baseline, T3.
 */
function oidcConfig(providerExtra = ''): string {
  return `
http:
  services:
    whoami:
      loadBalancer:
        servers:
          - url: http://whoami:80

  middlewares:
    oidc-auth:
      plugin:
        gatepost:
          logLevel: DEBUG
          secret: "${PLUGIN_SECRET}"
          provider:
            url: "\${PROVIDER_URL_HTTPS}"
            clientId: "\${CLIENT_ID}"
            clientSecret: "\${CLIENT_SECRET}"
            usePkce: false
${providerExtra}

  routers:
    whoami:
      entryPoints: ["web"]
      rule: "PathPrefix(\`/\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
    whoami-secure:
      entryPoints: ["websecure"]
      tls: {}
      rule: "PathPrefix(\`/\`)"
      service: whoami
      middlewares: ["oidc-auth@file"]
`;
}

/**
 * wait: false because the default wait never succeeds for configs the plugin
 * rejects (T7-T9), and it polls localhost:8080, the other suite's dashboard.
 */
async function writeConfig(yaml: string): Promise<string> {
  return configureTraefik(yaml, { file: '.http-tls.yml', wait: false });
}

/**
 * A 302 to the authorization endpoint proves the CA loaded and discovery worked.
 * The cookie prefix proves the new config answered: the previous one can redirect to
 * the same endpoint, and a reload during the login then loses the CSRF cookie.
 */
async function waitForAuthorizeRedirect(cookiePrefix: string, timeoutMs = 30_000): Promise<string> {
  const url = `${HTTPS_URL}/`;
  const deadline = Date.now() + timeoutMs;
  let last = 'never attempted';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, {
        redirect: 'manual',
        signal: AbortSignal.timeout(5_000),
        headers: { accept: HTML_ACCEPT },
      });
      const location = res.headers.get('location') ?? '';
      const cookies = res.headers.getSetCookie();
      if (
        res.status >= 300 &&
        res.status < 400 &&
        location.includes(AUTHORIZE_PATH) &&
        cookies.some((cookie) => cookie.startsWith(cookiePrefix))
      ) {
        return location;
      }
      const cookieNames = cookies.map((cookie) => cookie.split('=')[0]).join(', ');
      last =
        `HTTP ${res.status} ${res.statusText}${location ? ` -> ${location}` : ' (no Location)'}, ` +
        `cookies [${cookieNames}], expected prefix ${cookiePrefix}`;
    } catch (err) {
      last = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for ${url} to redirect to the IdP authorize endpoint.\n` +
      `Last response: ${last}\n--- traefik log tail ---\n${(await traefikLogs()).slice(-4000)}`,
  );
}

/** Drops the per-request state and nonce so two authorize redirects can be compared. */
function authorizeTarget(location: string): string {
  const u = new URL(location);
  u.searchParams.delete('state');
  u.searchParams.delete('nonce');
  u.searchParams.sort();
  return `${u.origin}${u.pathname}?${u.searchParams.toString()}`;
}

/** Without this a dead IdP would make every negative test pass. */
async function expectIdpAlive(): Promise<void> {
  const res = await fetch(IDP_HEALTH_URL, { signal: AbortSignal.timeout(5_000) });
  expect(res.ok, `${IDP_HEALTH_URL} did not answer: HTTP ${res.status}`).toBeTruthy();
}

/**
 * A rejected config never becomes a router and Traefik's status for it (404/500)
 * is not a contract, so assert on the plugin's log line.
 */
async function expectPluginRejected(mark: number, needle: string): Promise<void> {
  await waitForTraefikLog(mark, needle);
  const res = await fetch(`${HTTP_URL}/`, { redirect: 'manual' });
  expect(res.status, `request unexpectedly succeeded (200) despite: ${needle}`).not.toBe(200);
}

/** A request through the plugin, returning the status Traefik answered with. */
async function statusThroughPlugin(): Promise<number> {
  const res = await fetch(`${HTTPS_URL}/`, {
    redirect: 'manual',
    headers: { accept: HTML_ACCEPT },
  });
  return res.status;
}

/**
 * Traefik applies the new file config asynchronously, so poll until the previous
 * test's working config stops answering. Discovery runs per request, so this also
 * produces the x509 log line.
 */
async function waitForFailedRequest(timeoutMs = 30_000): Promise<number> {
  const deadline = Date.now() + timeoutMs;
  let last = 0;
  while (Date.now() < deadline) {
    last = await statusThroughPlugin();
    if (last !== 302) {
      return last;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(
    `Timed out after ${timeoutMs}ms: ${HTTPS_URL}/ still redirects to the IdP, so the new ` +
      `Traefik config never took effect (last status ${last}).\n` +
      `--- traefik log tail ---\n${(await traefikLogs()).slice(-4000)}`,
  );
}

/** Separates a wrong served certificate from a plugin-side failure. */
async function peerCertificate(): Promise<X509Certificate> {
  return new Promise((resolve, reject) => {
    const req = https.request(
      { host: '127.0.0.1', port: 8443, path: '/isalive', rejectUnauthorized: false },
      (res) => {
        res.resume();
        const peer = res.socket.getPeerCertificate();
        if (!peer || Object.keys(peer).length === 0) {
          reject(new Error('the TLS terminator presented no certificate'));
          return;
        }
        resolve(peer);
      },
    );
    req.on('error', reject);
    req.end();
  });
}

/**
 * Checks the served leaf and runs discovery trusting only our CA, so a later
 * failure must be in the plugin's TLS setup.
 */
async function expectServedCertFromOurCa(): Promise<void> {
  const expected = new X509Certificate(fs.readFileSync(path.join(CERT_DIR, 'website.pem')));
  const peer = await peerCertificate();

  expect(
    peer.fingerprint256,
    `the TLS terminator served a different certificate than certificates/website.pem ` +
      `(served ${peer.fingerprint256}, generated ${expected.fingerprint256}). Either the ` +
      `certificates directory is stale for this run, or something else is bound to port 8443.`,
  ).toBe(expected.fingerprint256);

  expect((peer.issuer as { CN?: string } | undefined)?.CN).toBe(CA_COMMON_NAME);

  // The discovery call the plugin makes, with nothing but our CA trusted - the
  // same trust decision cABundle makes on the plugin's behalf.
  const caPem = fs.readFileSync(path.join(CERT_DIR, 'ca.pem'));
  const discovery = await new Promise<number>((resolve) => {
    const req = https.request(
      {
        host: '127.0.0.1',
        port: 8443,
        path: '/default/.well-known/openid-configuration',
        ca: [caPem],
        servername: 'localhost',
      },
      (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      },
    );
    req.on('error', () => resolve(-1));
    req.end();
  });
  expect(
    discovery,
    `a client trusting only our CA could not complete the discovery request (status ${discovery}). ` +
      `The certificate chain itself is therefore broken, independent of the plugin.`,
  ).toBe(200);
}

async function login(page: Page, username: string, password: string, waitForUrl: string) {
  await page.locator('#username').waitFor({ state: 'visible' });
  await page.locator('#username').fill(username);
  await page.locator('#password').fill(password);
  const responsePromise: Promise<Response> = page.waitForResponse(
    (r) => r.status() === 200 && r.url().startsWith(waitForUrl),
  );
  await page.locator('#kc-login').click();
  return responsePromise;
}

test.use({ ignoreHTTPSErrors: true });

test.beforeAll('Starting mock-oidc-tls stack', async () => {
  test.setTimeout(180_000);

  if (!fs.existsSync(path.join(CERT_DIR, 'ca.pem'))) {
    throw new Error(
      `${CERT_DIR} is missing. Run "bun run prepare:tls" (which runs ./gencerts.sh) before this suite.`,
    );
  }

  await writeConfig(oidcConfig());

  await dockerCompose.upAll({
    cwd: __dirname,
    log: true,
    // The mock has a healthcheck and boots in ~3s, so this is generous rather
    // than tuned. It exists to fail fast with a readable message rather than to
    // paper over a slow runner.
    commandOptions: ['--wait', '--wait-timeout', '60'],
  });
});

test.beforeEach(async ({ context }) => {
  await context.clearCookies();
});

// biome-ignore lint/correctness/noEmptyPattern: Playwright fixture API
test.afterEach('Traefik and mock IdP logs on failure', async ({}, testInfo) => {
  if (testInfo.status !== testInfo.expectedStatus) {
    console.log(`${testInfo.title} failed, here are Traefik logs:`);
    console.log(await traefikLogs());
    console.log(`${testInfo.title} failed, here are mock-oauth2-server logs:`);
    try {
      const mockLogs = await dockerCompose.logs('mock-oauth2-server', { cwd: __dirname });
      console.log(`${mockLogs.out}${mockLogs.err}`);
    } catch {
      console.log('(mock-oauth2-server logs unavailable)');
    }
  }
});

test.afterAll('Stopping mock-oidc-tls stack', async () => {
  await dockerCompose.downAll({ cwd: __dirname, log: true });
});

test('T1 cABundleFile with the CA that signed the IdP cert completes a login', async ({ page }) => {
  await expectServedCertFromOurCa();

  const mark = await traefikLogMark();
  const cookiePrefix = await writeConfig(
    oidcConfig(`
            cABundleFile: "/certificates/ca.pem"`),
  );

  await waitForTraefikLog(mark, 'Loaded CA bundle from /certificates/ca.pem');

  // Proves both that Traefik applied the rewrite and that cABundleFile let the
  // plugin finish discovery against the mock's HTTPS listener.
  await waitForAuthorizeRedirect(cookiePrefix);

  const goto = await page.goto(HTTPS_URL);
  expect(goto?.status()).toBe(200);
  const response = await login(page, 'admin', 'admin', HTTPS_URL);
  expect(response.status()).toBe(200);

  // The bundle must actually have been consumed, not merely tolerated.
  await waitForTraefikLog(mark, 'Loaded CA bundle');
});

test('T2 inline base64 cABundle behaves identically to cABundleFile', async ({ page }) => {
  // Equivalence, not just success: compare the authorize redirects of both forms.
  // Both configs are written here so the test does not depend on test order.
  const filePrefix = await writeConfig(
    oidcConfig(`
            cABundleFile: "/certificates/ca.pem"`),
  );
  const fileTarget = authorizeTarget(await waitForAuthorizeRedirect(filePrefix));

  const bundle = fs.readFileSync(path.join(CERT_DIR, 'ca.pem')).toString('base64');
  const inlinePrefix = await writeConfig(
    oidcConfig(`
            cABundle: "base64:${bundle}"`),
  );

  const inlineTarget = authorizeTarget(await waitForAuthorizeRedirect(inlinePrefix));

  const goto = await page.goto(HTTPS_URL);
  expect(goto?.status()).toBe(200);
  const response = await login(page, 'admin', 'admin', HTTPS_URL);
  expect(response.status()).toBe(200);

  // state and nonce are dropped by authorizeTarget as per-request noise;
  // everything else must match exactly.
  expect(inlineTarget).toBe(fileTarget);
  // Guard against comparing two empties, which would pass vacuously.
  expect(inlineTarget).toContain(AUTHORIZE_PATH);
});

test('T3 no CA bundle is rejected as an unknown authority', async ({ page }) => {
  await expectIdpAlive();

  const mark = await traefikLogMark();
  await writeConfig(oidcConfig());

  // Request before waiting for the log: discovery only runs on a request.
  const status = await waitForFailedRequest();

  // Proves that T1's success comes from the bundle.
  expect(status).toBe(500);
  await waitForTraefikLog(mark, X509_UNKNOWN_AUTHORITY);
  expect((await page.goto(HTTPS_URL))?.status()).toBe(500);
});

test('T4 a valid but unrelated CA bundle still fails, and is proved to have loaded', async () => {
  await expectIdpAlive();

  const mark = await traefikLogMark();
  await writeConfig(
    oidcConfig(`
            cABundleFile: "/certificates/other_ca.pem"`),
  );

  // "Loaded CA bundle" distinguishes a wrong bundle from no bundle (T3).
  // Request first: the x509 line needs discovery to have run.
  const status = await waitForFailedRequest();
  await waitForTraefikLog(mark, 'Loaded CA bundle');
  await waitForTraefikLog(mark, X509_UNKNOWN_AUTHORITY);

  expect(status).toBe(500);
});

test('T5 an empty cABundleFile is treated as unset', async () => {
  await expectIdpAlive();

  const mark = await traefikLogMark();
  await writeConfig(
    oidcConfig(`
            cABundleFile: ""`),
  );

  // An empty string must not reach os.ReadFile.
  const status = await waitForFailedRequest();
  await waitForTraefikLog(mark, X509_UNKNOWN_AUTHORITY);
  const tail = (await traefikLogs()).slice(mark);
  expect(tail).not.toContain('Failed to load CA bundle');

  expect(status).toBe(500);
});

test('T6 a bundle file containing garbage PEM is warned about and then fails TLS', async () => {
  await expectIdpAlive();

  // Written here rather than in gencerts.sh so the fixture lives next to the
  // one test that needs it. The /certificates bind mount is read-only inside
  // the container but this is a host-side write, and the mount is a live bind,
  // so Traefik sees the file immediately.
  const garbage = path.join(CERT_DIR, 'garbage.pem');
  fs.writeFileSync(garbage, 'this is not a PEM certificate\n');

  const mark = await traefikLogMark();
  await writeConfig(
    oidcConfig(`
            cABundleFile: "/certificates/garbage.pem"`),
  );

  // Only this WARN separates T6 from T3.
  const status = await waitForFailedRequest();
  await waitForTraefikLog(mark, 'Failed to append CA bundle');
  await waitForTraefikLog(mark, X509_UNKNOWN_AUTHORITY);

  expect(status).toBe(500);
  // Best-effort cleanup; gencerts.sh rm -rf's the whole directory anyway, so a
  // leak here cannot poison a later run.
  fs.rmSync(garbage, { force: true });
});

test('T7 an inline cABundle with invalid base64 fails plugin construction', async () => {
  await expectIdpAlive();

  const mark = await traefikLogMark();
  await writeConfig(
    oidcConfig(`
            cABundle: "base64:!!!not-base64!!!"`),
  );

  // Asserted on the log rather than on a status code on purpose - see
  // expectPluginRejected for why the exact status is not a stable contract.
  await expectPluginRejected(mark, 'Failed to base64-decode the inline CA bundle');
});

test('T8 a cABundleFile pointing at a nonexistent path fails plugin construction', async () => {
  await expectIdpAlive();

  const mark = await traefikLogMark();
  await writeConfig(
    oidcConfig(`
            cABundleFile: "/certificates/does-not-exist.pem"`),
  );

  await expectPluginRejected(mark, 'Failed to load CA bundle');
});

test('T9 setting both cABundle and cABundleFile fails plugin construction', async () => {
  await expectIdpAlive();

  const bundle = fs.readFileSync(path.join(CERT_DIR, 'ca.pem')).toString('base64');

  const mark = await traefikLogMark();
  await writeConfig(
    oidcConfig(`
            cABundle: "base64:${bundle}"
            cABundleFile: "/certificates/ca.pem"`),
  );

  // Capital "Y" matches the plugin's log line, not the error New() returns.
  await expectPluginRejected(mark, 'You can only use an inline CABundle OR CABundleFile');
});
