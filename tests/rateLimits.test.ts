/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { describe, expect, it } from 'vitest';

import { DEFAULT_RATE_LIMITS, type OidcEdgeOptions } from '../src/createOidcEdge.js';
import { parseEnv } from '../src/env.js';
import { clientAddressKey } from '../src/rateLimit.js';
import { sendToEdge } from './browser.js';
import { EDGE_CONFIG } from './fakeApi.js';
import { firstParty, startEdge } from './harness.js';

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

const ENDPOINTS = [
  { name: 'authorize', path: '/authorize', method: 'GET' },
  { name: 'deviceAuthorization', path: '/device/auth', method: 'POST' },
  { name: 'pushedAuthorization', path: '/request', method: 'POST' },
  { name: 'token', path: '/token', method: 'POST' },
] as const;

type Endpoint = (typeof ENDPOINTS)[number];

async function edgeWith(
  options: Partial<OidcEdgeOptions> = {},
  appTrustProxy: boolean | number = true,
) {
  const { base } = await startEdge(EDGE_CONFIG, options, appTrustProxy);
  return (endpoint: Endpoint, ip: string) =>
    sendToEdge(
      base,
      endpoint.method === 'GET'
        ? `${endpoint.path}?client_id=${firstParty.client_id}`
        : endpoint.path,
      {
        method: endpoint.method,
        headers: { ...FORM, 'x-forwarded-for': ip },
        ...(endpoint.method === 'POST'
          ? { body: new URLSearchParams({ client_id: firstParty.client_id }).toString() }
          : {}),
      },
    );
}

async function statuses(send: () => Promise<{ status: number }>, count: number) {
  const seen: number[] = [];
  for (let i = 0; i < count; i += 1) {
    seen.push((await send()).status);
  }
  return seen;
}

describe.each(ENDPOINTS)('$path', (endpoint) => {
  it('refuses one address past its limit and leaves the others alone', async () => {
    const send = await edgeWith({ rateLimits: { [endpoint.name]: 2 } });

    const seen = await statuses(() => send(endpoint, '203.0.113.7'), 3);
    expect(seen.slice(0, 2)).not.toContain(429);
    expect(seen[2]).toBe(429);

    const refused = await send(endpoint, '203.0.113.7');
    expect(refused.json()).toEqual({ error: 'rate_limited' });
    expect(Number(refused.headers['retry-after'])).toBeGreaterThan(0);

    expect((await send(endpoint, '198.51.100.9')).status).not.toBe(429);
  });

  it('turns off at 0', async () => {
    const send = await edgeWith({ rateLimits: { [endpoint.name]: 0 } });
    const seen = await statuses(() => send(endpoint, '203.0.113.7'), 5);
    expect(seen).not.toContain(429);
  });
});

describe('per-client limits', () => {
  it('applies the defaults when nothing overrides them', async () => {
    const send = await edgeWith();
    const device = ENDPOINTS[1];
    const seen = await statuses(
      () => send(device, '203.0.113.7'),
      DEFAULT_RATE_LIMITS.deviceAuthorization + 1,
    );
    expect(seen.slice(0, -1)).not.toContain(429);
    expect(seen.at(-1)).toBe(429);
  });

  it('counts one IPv6 /56 as one client', async () => {
    const send = await edgeWith({ rateLimits: { authorize: 1 } });
    expect((await send(ENDPOINTS[0], '2001:db8:0:ff00::1')).status).not.toBe(429);
    expect((await send(ENDPOINTS[0], '2001:db8:0:ffaa::2')).status).toBe(429);
    expect((await send(ENDPOINTS[0], '2001:db8:0:1200::1')).status).not.toBe(429);
  });

  it('reads the address through trust proxy, so a forged entry gets no fresh window', async () => {
    const send = await edgeWith({ rateLimits: { authorize: 1 } }, 1);
    expect((await send(ENDPOINTS[0], '198.51.100.9, 203.0.113.7')).status).not.toBe(429);
    expect((await send(ENDPOINTS[0], '192.0.2.44, 203.0.113.7')).status).toBe(429);
  });

  it('leaves the resume path and the token sub-paths to their own limits', async () => {
    const send = await edgeWith({ rateLimits: { authorize: 1, token: 1 } });
    await send(ENDPOINTS[0], '203.0.113.7');
    await send(ENDPOINTS[3], '203.0.113.7');
    for (const path of ['/authorize/abc', '/token/introspection']) {
      const response = await send({ ...ENDPOINTS[3], path } as unknown as Endpoint, '203.0.113.7');
      expect(response.status, path).not.toBe(429);
    }
  });
});

describe('clientAddressKey', () => {
  it('keeps IPv4 addresses and unwraps mapped ones', () => {
    expect(clientAddressKey('203.0.113.7')).toBe('203.0.113.7');
    expect(clientAddressKey('::ffff:203.0.113.7')).toBe('203.0.113.7');
    expect(clientAddressKey(undefined)).toBe('unknown');
  });

  it('keys IPv6 by its /56', () => {
    expect(clientAddressKey('2001:db8:0:ff42::9')).toBe('2001:db8:0:ff00::/56');
    expect(clientAddressKey('2001:db8::1')).toBe('2001:db8:0:0::/56');
    expect(clientAddressKey('::1')).toBe('0:0:0:0::/56');
    expect(clientAddressKey('64:ff9b::192.0.2.1')).toBe('64:ff9b:0:0::/56');
  });
});

describe('rate limit environment', () => {
  const valid = {
    SEAMLESS_API_URL: 'https://api.example.com',
    SEAMLESS_OIDC_SERVICE_TOKEN: 'x'.repeat(32),
    SEAMLESS_COOKIE_SECRET: 'y'.repeat(32),
    OIDC_COOKIE_KEYS: 'z'.repeat(32),
  };

  it('reads each limit as a whole number of requests a minute', () => {
    expect(
      parseEnv({
        ...valid,
        RATE_LIMIT_AUTHORIZE: '30',
        RATE_LIMIT_DEVICE_AUTHORIZATION: '0',
        RATE_LIMIT_PUSHED_AUTHORIZATION: '45',
        RATE_LIMIT_TOKEN: '900',
      }),
    ).toMatchObject({
      RATE_LIMIT_AUTHORIZE: 30,
      RATE_LIMIT_DEVICE_AUTHORIZATION: 0,
      RATE_LIMIT_PUSHED_AUTHORIZATION: 45,
      RATE_LIMIT_TOKEN: 900,
    });
    expect(parseEnv(valid).RATE_LIMIT_TOKEN).toBeUndefined();
  });

  it('refuses a negative or fractional limit', () => {
    for (const value of ['-1', '1.5', 'many']) {
      expect(() => parseEnv({ ...valid, RATE_LIMIT_TOKEN: value }), value).toThrow(
        /RATE_LIMIT_TOKEN/,
      );
    }
  });
});
