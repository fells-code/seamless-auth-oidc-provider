/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import type { AddressInfo } from 'node:net';

import express from 'express';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { OidcApiClient } from '../src/apiClient.js';
import { EdgeConfigCache } from '../src/configCache.js';
import {
  brandingStyle,
  contentSecurityPolicy,
  createHostedPagesRouter,
  inlineJson,
  renderIndex,
} from '../src/hostedPages.js';
import { FakeBrowser, sendToEdge } from './browser.js';
import {
  API_URL,
  createFakeApi,
  EDGE_CONFIG,
  json,
  SERVICE_SECRET,
  UI_FIXTURE_DIR,
} from './fakeApi.js';
import { firstParty, relyingParty, signIn, startAuthorization, startEdge } from './harness.js';

const servers: { close: () => void }[] = [];

afterEach(() => {
  servers.splice(0).forEach((server) => server.close());
  vi.unstubAllGlobals();
});

function nonceFrom(csp: string): string {
  const match = /'nonce-([^']+)'/.exec(csp);
  if (!match?.[1]) {
    throw new Error(`No nonce in ${csp}`);
  }
  return match[1];
}

describe('hosted pages', () => {
  it('serve the SPA with a strict CSP and a fresh nonce on every load', async () => {
    const { base } = await startEdge();
    const first = await sendToEdge(base, '/interaction/abc');
    const second = await sendToEdge(base, '/login');

    expect(first.status).toBe(200);
    expect(first.headers['content-type']).toMatch(/text\/html/);
    const csp = String(first.headers['content-security-policy']);
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("default-src 'none'");
    expect(csp).not.toContain('unsafe-inline');
    expect(first.headers['cache-control']).toBe('no-store');
    expect(first.headers['x-frame-options']).toBe('DENY');
    expect(first.headers['referrer-policy']).toBe('no-referrer');

    const nonce = nonceFrom(csp);
    expect(first.text).toContain(`<meta name="seamless-csp-nonce" content="${nonce}" />`);
    expect(nonceFrom(String(second.headers['content-security-policy']))).not.toBe(nonce);
    expect(first.text).toContain('<title>Sign in to Example</title>');
    expect(first.text).toContain('{"appName":"Example"}');
  });

  it('serve hashed assets as immutable, and nothing else under /assets', async () => {
    const { base } = await startEdge();
    const asset = await sendToEdge(base, '/assets/app.js');
    expect(asset.status).toBe(200);
    expect(asset.headers['cache-control']).toContain('immutable');
    expect(asset.headers['x-content-type-options']).toBe('nosniff');
    expect((await sendToEdge(base, '/assets/missing.js')).status).toBe(404);
  });

  it('take branding from config at serve time, so a config write changes them', async () => {
    const api = createFakeApi();
    let appName = 'Before';
    api.on(({ path }) =>
      path === '/oidc/config' ? json(200, { ...EDGE_CONFIG, appName }) : undefined,
    );
    const client = new OidcApiClient({
      apiUrl: API_URL,
      serviceSecret: SERVICE_SECRET,
      fetch: api.fetch,
    });
    const app = express();
    app.use(
      createHostedPagesRouter({
        uiDir: UI_FIXTURE_DIR,
        configCache: new EdgeConfigCache(client, { ...EDGE_CONFIG, appName }, { ttlMs: 0 }),
      }),
    );
    const server = app.listen(0);
    servers.push(server);
    await new Promise((resolve) => server.once('listening', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    expect((await sendToEdge(base, '/login')).text).toContain('Sign in to Before');
    appName = 'After </script><script>alert(1)</script>';
    const page = (await sendToEdge(base, '/login')).text;
    expect(page).toContain('Sign in to After &lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(page).not.toContain('<script>alert(1)');
    expect(page).toContain('\\u003c/script\\u003e');
  });

  it('apply hosted_ui branding: name, logo, palette and fonts', async () => {
    const hostedUi = {
      appName: 'Acme',
      logoUrl: 'https://cdn.example.com/brand/logo.svg',
      colors: { primary: '#123456', muted: '#5f6368' },
      fontFamily: "'Inter', system-ui",
    };
    const config = { ...EDGE_CONFIG, hostedUi };
    const { base } = await startEdge(config);
    const page = await sendToEdge(base, '/login');

    const csp = String(page.headers['content-security-policy']);
    expect(csp).toContain("img-src 'self' data: https://cdn.example.com;");
    expect(page.text).toContain('<title>Sign in to Acme</title>');
    expect(page.text).toContain(
      '{"appName":"Acme","logoUrl":"https://cdn.example.com/brand/logo.svg"}',
    );
    expect(page.text).toContain(
      `<style nonce="${nonceFrom(csp)}" id="seamless-palette">:root:root{--seamless-color-primary:#123456;--seamless-color-muted:#5f6368;color-scheme:light;--seamless-font-family:'Inter', system-ui}</style>`,
    );
  });

  it('refuse branding the API should never have sent, rather than inject it', async () => {
    const api = createFakeApi();
    api.on(({ path }) =>
      path === '/oidc/config'
        ? json(200, { ...EDGE_CONFIG, hostedUi: { colors: { primary: 'red}*{x:y' } } })
        : undefined,
    );
    const client = new OidcApiClient({
      apiUrl: API_URL,
      serviceSecret: SERVICE_SECRET,
      fetch: api.fetch,
    });
    await expect(client.config()).rejects.toThrow();
  });

  it('refuse a template without the head placeholder', () => {
    const client = new OidcApiClient({ apiUrl: API_URL, serviceSecret: SERVICE_SECRET });
    expect(() =>
      createHostedPagesRouter({
        uiDir: new URL('./fixtures/', import.meta.url).pathname,
        configCache: new EdgeConfigCache(client, EDGE_CONFIG),
      }),
    ).toThrow();
  });
});

describe('inlineJson', () => {
  it('cannot close the script element it sits in', () => {
    expect(inlineJson({ a: '</script>&\u2028\u2029' })).toBe(
      '{"a":"\\u003c/script\\u003e\\u0026\\u2028\\u2029"}',
    );
  });
});

describe('renderIndex', () => {
  it('puts reflected values in the page as written, never as replacement patterns', () => {
    const template = '<head><!--seamless:head--></head><body>tail</body>';
    const html = renderIndex(template, { appName: "$' $& $` $$" }, 'nonce', undefined, {
      view: 'device_input',
      userCode: "$'$&",
    });
    expect(html).toContain('{"appName":"$\' $\\u0026 $` $$"}');
    expect(html).toContain('"userCode":"$\'$\\u0026"');
    expect(html.match(/tail/g)).toHaveLength(1);
    expect(html).not.toContain('<!--seamless:head-->');
  });
});

describe('contentSecurityPolicy', () => {
  it('only lets styles with the nonce run inline', () => {
    expect(contentSecurityPolicy('n0nce')).toContain("style-src 'self' 'nonce-n0nce'");
  });

  it('allows images from the logo origin only', () => {
    expect(contentSecurityPolicy('n', 'https://cdn.example.com:8443/a/logo.png?v=1')).toContain(
      "img-src 'self' data: https://cdn.example.com:8443;",
    );
    expect(contentSecurityPolicy('n')).toContain("img-src 'self' data:;");
  });
});

describe('brandingStyle', () => {
  it('is absent without branding', () => {
    expect(brandingStyle(undefined)).toBeUndefined();
    expect(brandingStyle({ appName: 'Acme' })).toBeUndefined();
  });

  it('keeps the dark palette when only fonts are branded', () => {
    expect(brandingStyle({ fontFamily: 'Georgia, serif' })).toEqual({
      css: ':root:root{--seamless-font-family:Georgia, serif}',
      palette: false,
    });
  });
});

describe('the adapter routes', () => {
  it('refuse a cross-site or sibling-subdomain state change', async () => {
    const { base } = await startEdge();
    const browser = new FakeBrowser(base);
    const blocked = await browser.post('/auth/login', {
      origin: 'https://app.example.com',
      'sec-fetch-site': 'same-site',
    });
    expect(blocked.status).toBe(403);
    expect(blocked.json()).toEqual({ error: 'cross_origin_request_blocked' });

    const allowed = await browser.post('/auth/login');
    expect(allowed.status).not.toBe(403);
  });

  it('serve only the routes the hosted pages call', async () => {
    const { api, base } = await startEdge();
    // The adapter fetches the API through the global fetch, and an upstream it cannot reach is
    // a 502 rather than a 401, so route its calls to the fake API.
    vi.stubGlobal('fetch', api.fetch);
    api.on(({ method, path }) =>
      method === 'GET' && path === '/users/me'
        ? json(401, { error: 'unauthenticated' })
        : undefined,
    );
    const browser = new FakeBrowser(base);
    signIn(browser);
    const send = (method: string, path: string) =>
      method === 'POST'
        ? browser.post(path, { 'content-type': 'application/json' }, '{}')
        : sendToEdge(base, path, {
            method,
            headers: {
              cookie: [...browser.cookies].map(([n, v]) => `${n}=${v}`).join('; '),
              origin: 'https://login.example.com',
              'sec-fetch-site': 'same-origin',
            },
          });

    const refused: [string, string][] = [
      ['GET', '/auth/admin/users'],
      ['GET', '/auth/Admin/Users'],
      ['GET', '/auth//admin/users'],
      ['GET', '/auth/admin/applications'],
      ['POST', '/auth/admin/users'],
      ['GET', '/auth/internal/metrics/dashboard'],
      ['GET', '/auth/system-config/admin'],
      ['GET', '/auth/system-config/roles'],
      ['GET', '/auth/sessions'],
      ['DELETE', '/auth/sessions'],
      ['DELETE', '/auth/users/delete'],
      ['GET', '/auth/organizations'],
      ['POST', '/auth/totp/disable'],
      ['GET', '/auth/users/me/'],
      ['HEAD', '/auth/users/me'],
      ['GET', '/auth/magic-link/verify/..'],
      ['GET', '/auth/magic-link/verify/%2e%2e'],
      ['POST', '/auth/oauth/a%2Fb/start'],
    ];
    for (const [method, path] of refused) {
      const response = await send(method, path);
      expect(response.status, `${method} ${path}`).toBe(404);
      if (method !== 'HEAD') {
        expect(response.json(), `${method} ${path}`).toEqual({ error: 'not_found' });
      }
    }

    // A route the pages call reaches the adapter, which wants a session it can verify.
    const me = await send('GET', '/auth/users/me');
    expect(me.status).toBe(401);
    expect(me.json()).toEqual({ error: 'unauthenticated' });
    expect(api.requests.filter((request) => request.path === '/users/me')).toHaveLength(1);
  });
});

describe('the resume cookie', () => {
  it('is __Host- with Path=/, and only resumes the authorization it names', async () => {
    const { base } = await startEdge();
    const browser = new FakeBrowser(base);
    const config = await relyingParty(base, firstParty);

    const first = await startAuthorization(config, firstParty);
    const started = await browser.get(first.url.href);
    const setCookie = ([] as string[]).concat(started.headers['set-cookie'] ?? []);
    const resume = setCookie.filter((line) => line.startsWith('__Host-oidc_resume'));
    expect(resume).toHaveLength(2);
    for (const line of resume) {
      expect(line).toMatch(/; path=\/(;|$)/i);
      expect(line).toMatch(/; secure/i);
      expect(line).not.toMatch(/domain=/i);
    }
    const firstUid = new URL(String(started.headers.location), 'https://x').pathname.split('/')[2];

    const second = await startAuthorization(config, firstParty);
    await browser.get(second.url.href);

    const stale = await browser.get(`/authorize/${firstUid}`);
    expect(stale.status).toBe(400);
    expect(stale.text).toContain('authorization request has expired');
  });

  it('checks the uid on every spelling of the resume path the library routes', async () => {
    const { base } = await startEdge();
    const browser = new FakeBrowser(base);
    const config = await relyingParty(base, firstParty);

    const first = await startAuthorization(config, firstParty);
    const started = await browser.get(first.url.href);
    const firstUid = new URL(String(started.headers.location), 'https://x').pathname.split('/')[2];
    const second = await startAuthorization(config, firstParty);
    await browser.get(second.url.href);

    for (const path of [`/authorize/${firstUid}/`, `/AUTHORIZE/${firstUid}`]) {
      const stale = await browser.get(path);
      expect(stale.status, path).toBe(400);
      expect(stale.text, path).toContain('authorization request has expired');
    }
  });
});
