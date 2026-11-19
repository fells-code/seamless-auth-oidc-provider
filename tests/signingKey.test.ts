/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { createPublicKey, verify } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { OidcApiClient } from '../src/apiClient.js';
import { OidcSignRefusedError } from '../src/errors.js';
import { runWithRequestContext } from '../src/requestContext.js';
import {
  classifyToken,
  SigningKeyRing,
  signingKeysFrom,
  tokenRequestGrant,
  UnsignableTokenError,
} from '../src/signingKey.js';
import { API_URL, createFakeApi, json, rsaKey, SERVICE_SECRET } from './fakeApi.js';

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

function setup() {
  const api = createFakeApi();
  const client = new OidcApiClient({
    apiUrl: API_URL,
    serviceSecret: SERVICE_SECRET,
    fetch: api.fetch,
  });
  return { api, client };
}

describe('classifyToken', () => {
  it('classifies ID tokens by audience', () => {
    expect(classifyToken({ alg: 'RS256' }, { aud: 'app' }, 's1')).toEqual({
      kind: 'id_token',
      clientId: 'app',
    });
    expect(classifyToken({}, { aud: ['app', 'other'] }, 's1')).toEqual({
      kind: 'id_token',
      clientId: 'app',
    });
    expect(classifyToken({}, { aud: ['x'], azp: 'app' }, 's1')).toEqual({
      kind: 'id_token',
      clientId: 'app',
    });
  });

  it('classifies access tokens', () => {
    expect(classifyToken({ typ: 'at+jwt' }, { client_id: 'app', sub: 'u1' }, 's1')).toEqual({
      kind: 'access_token',
      clientId: 'app',
    });
    expect(classifyToken({ typ: 'at+jwt' }, { client_id: 'svc', sub: 'svc' }, undefined)).toEqual({
      kind: 'client_credentials',
      clientId: 'svc',
    });
  });

  it('refuses logout tokens, unknown types and missing clients', () => {
    expect(() => classifyToken({ typ: 'logout+jwt' }, {}, 's1')).toThrow(UnsignableTokenError);
    expect(() => classifyToken({ typ: 'JWT' }, {}, 's1')).toThrow(/unexpected typ/);
    expect(() => classifyToken({ typ: 'at+jwt' }, { sub: 'u1' }, 's1')).toThrow(/client_id/);
    expect(() => classifyToken({}, { aud: [] }, 's1')).toThrow(/audience/);
  });
});

describe('tokenRequestGrant', () => {
  it('names the sign-in grant outside a token request', () => {
    expect(tokenRequestGrant(false)).toEqual({ grantType: 'authorization_code' });
    expect(tokenRequestGrant(true)).toEqual({
      grantType: 'urn:ietf:params:oauth:grant-type:device_code',
    });
  });
});

describe('signingKeysFrom', () => {
  it('puts the active key first and marks the rest published only', async () => {
    const { api, client } = setup();
    const keys = signingKeysFrom(await client.jwks(), client);
    expect(keys.map((key) => [key.kid, key.active])).toEqual([
      ['active', true],
      ['previous', false],
    ]);
    expect(keys[0]?.alg).toBe('RS256');
    expect(keys[0]?.kty).toBe('RSA');
    expect(keys[0]?.n).toBe(api.active.jwk.n);
  });

  it('refuses a JWKS without its active key', () => {
    const { client } = setup();
    expect(() => signingKeysFrom({ activeKid: 'gone', keys: [] }, client)).toThrow(
      /not in its JWKS/,
    );
  });
});

describe('ApiSigningKey.sign', () => {
  it('signs through the API with the linked session', async () => {
    const { api, client } = setup();
    const [active] = signingKeysFrom(await client.jwks(), client);
    const input = `${b64({ alg: 'RS256' })}.${b64({ aud: 'app', sub: 'u1' })}`;

    const signature = await runWithRequestContext({ correlationId: 'c', sessionId: 's1' }, () =>
      active!.sign(Buffer.from(input)),
    );

    expect(api.requests.at(-1)?.body).toEqual({
      kind: 'id_token',
      kid: 'active',
      clientId: 'app',
      sessionId: 's1',
      grantType: 'authorization_code',
      signingInput: input,
    });
    const publicKey = createPublicKey({ key: api.active.jwk, format: 'jwk' });
    expect(verify('sha256', Buffer.from(input), publicKey, Buffer.from(signature))).toBe(true);
  });

  it('answers invalid_grant when the session ended mid-request, and passes other refusals on', async () => {
    const { api, client } = setup();
    const [active] = signingKeysFrom(await client.jwks(), client);
    const input = Buffer.from(`${b64({ alg: 'RS256' })}.${b64({ aud: 'app', sub: 'u1' })}`);
    const signWith = (error: string) => {
      api.on(({ path }) => (path === '/oidc/sign' ? json(403, { error }) : undefined));
      return runWithRequestContext({ correlationId: 'c', sessionId: 's1' }, () =>
        active!.sign(input),
      );
    };

    await expect(signWith('session_revoked')).rejects.toMatchObject({ error: 'invalid_grant' });
    await expect(signWith('auth_context_mismatch')).rejects.toBeInstanceOf(OidcSignRefusedError);
  });

  it('refuses to sign with a key that is not active', async () => {
    const { client } = setup();
    const [, previous] = signingKeysFrom(await client.jwks(), client);
    await expect(previous!.sign(Buffer.from('a.b'))).rejects.toThrow(/not active/);
  });

  it('refuses malformed input and a mismatched alg before calling the API', async () => {
    const { api, client } = setup();
    const [active] = signingKeysFrom(await client.jwks(), client);
    const calls = api.requests.length;
    await expect(active!.sign(Buffer.from('a.b.c'))).rejects.toThrow(/malformed/);
    await expect(active!.sign(Buffer.from(b64({ alg: 'RS256' })))).rejects.toThrow(/malformed/);
    await expect(active!.sign(Buffer.from(`${b64([1])}.${b64({})}`))).rejects.toThrow(/malformed/);
    await expect(active!.sign(Buffer.from(`${b64({ alg: 'PS256' })}.${b64({})}`))).rejects.toThrow(
      /does not match/,
    );
    expect(api.requests.length).toBe(calls);
  });
});

describe('SigningKeyRing', () => {
  const next = rsaKey('next');

  function rotated(api: ReturnType<typeof createFakeApi>, alg = 'RS256') {
    api.on(({ path }) =>
      path === '/oidc/jwks'
        ? json(200, { activeKid: 'next', keys: [{ ...next.jwk, alg }, api.active.jwk] })
        : undefined,
    );
  }

  it('hands the library fixed slots that follow a reload', async () => {
    const { api, client } = setup();
    const ring = new SigningKeyRing(await client.jwks(), client);
    const [slot, published] = ring.providerKeys;
    expect([slot?.kid, published?.kid]).toEqual(['active', 'previous']);

    rotated(api);
    await ring.reload();
    expect([slot?.kid, published?.kid]).toEqual(['next', 'active']);
    expect((await slot!.keyObject()).export({ format: 'jwk' }).n).toBe(next.jwk.n);
    expect(ring.publicJwks.map((key) => key.kid)).toEqual(['next', 'active']);
    expect(ring.publicJwks[0]).not.toHaveProperty('d');
  });

  it('reloads once at a time, and keeps its keys when a reload fails', async () => {
    const { api, client } = setup();
    const ring = new SigningKeyRing(await client.jwks(), client);
    const before = api.requests.length;
    await Promise.all([ring.reload(), ring.reload()]);
    expect(api.requests.length - before).toBe(1);

    api.on(({ path }) => (path === '/oidc/jwks' ? json(503) : undefined));
    await expect(ring.reload()).rejects.toThrow();
    expect(ring.keys[0]?.kid).toBe('active');
  });

  it('refuses a rotation to another algorithm, which needs a restart', async () => {
    const { api, client } = setup();
    const ring = new SigningKeyRing(await client.jwks(), client);
    rotated(api, 'PS256');
    await expect(ring.reload()).rejects.toThrow(/restart/);
    expect(ring.keys[0]?.kid).toBe('active');
  });

  it('reloads on a timer', async () => {
    const { api, client } = setup();
    const ring = new SigningKeyRing(await client.jwks(), client);
    rotated(api);
    const stop = ring.startRefresh(5);
    await expect.poll(() => ring.keys[0]?.kid).toBe('next');
    stop();
  });

  it('reloads when the API refuses the key as unknown, and still fails that request', async () => {
    const { api, client } = setup();
    const ring = new SigningKeyRing(await client.jwks(), client);
    rotated(api);
    api.on(({ path }) => (path === '/oidc/sign' ? json(403, { error: 'unknown_key' }) : undefined));
    const input = `${b64({ alg: 'RS256', kid: 'active' })}.${b64({ aud: 'app', sub: 'u1' })}`;

    await expect(
      runWithRequestContext({ correlationId: 'c', sessionId: 's1' }, () =>
        ring.providerKeys[0]!.sign(Buffer.from(input)),
      ),
    ).rejects.toMatchObject({ code: 'unknown_key' });
    expect(ring.keys[0]?.kid).toBe('next');
  });

  it('refuses to sign a header that names another key', async () => {
    const { api, client } = setup();
    const ring = new SigningKeyRing(await client.jwks(), client);
    const calls = api.requests.length;
    const input = `${b64({ alg: 'RS256', kid: 'previous' })}.${b64({ aud: 'app' })}`;
    await expect(ring.providerKeys[0]!.sign(Buffer.from(input))).rejects.toThrow(
      /kid previous does not match key active/,
    );
    expect(api.requests.length).toBe(calls);
  });
});
