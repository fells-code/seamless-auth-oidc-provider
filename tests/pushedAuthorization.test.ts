/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import * as oidc from 'openid-client';
import { beforeEach, describe, expect, it } from 'vitest';

import { FakeBrowser, sendToEdge } from './browser.js';
import { ISSUER } from './fakeApi.js';
import {
  firstParty,
  follow,
  interactionUid,
  otherFirstParty,
  REDIRECT,
  relyingParty,
  signIn,
  startEdge,
} from './harness.js';

/** Pushes a request for a public client the way an RP library does, form-encoded. */
function push(base: string, params: Record<string, string>) {
  return sendToEdge(base, '/request', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params).toString(),
  });
}

async function pkce() {
  const verifier = oidc.randomPKCECodeVerifier();
  return { verifier, challenge: await oidc.calculatePKCECodeChallenge(verifier) };
}

/**
 * Pushed authorization requests (RFC 9126) are on, and run every check `/authorize` does:
 * client authentication, PKCE, exact redirect URIs. The request URI is single use and bound to
 * the client that pushed it.
 */
describe('pushed authorization requests', () => {
  let started: Awaited<ReturnType<typeof startEdge>>;
  let browser: FakeBrowser;

  beforeEach(async () => {
    started = await startEdge();
    browser = new FakeBrowser(started.base);
  });

  it('are advertised, and optional', async () => {
    const config = await relyingParty(started.base, firstParty);
    expect(config.serverMetadata()).toMatchObject({
      pushed_authorization_request_endpoint: `${ISSUER}/request`,
    });
    expect(config.serverMetadata().require_pushed_authorization_requests).not.toBe(true);
  });

  it('sign a user in through a generic RP', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { verifier, challenge } = await pkce();
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const url = await oidc.buildAuthorizationUrlWithPAR(config, {
      redirect_uri: REDIRECT,
      scope: 'openid email',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state,
      nonce,
    });
    expect(url.searchParams.get('request_uri')).toMatch(/^urn:ietf:params:oauth:request_uri:/);

    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    const login = await browser.post(`/interaction/${uid}/login`);
    const callback = await follow(browser, login.json<{ redirectTo: string }>().redirectTo);
    const tokens = await oidc.authorizationCodeGrant(config, callback, {
      pkceCodeVerifier: verifier,
      expectedState: state,
      expectedNonce: nonce,
    });
    expect(tokens.claims()).toMatchObject({ aud: firstParty.client_id });
  });

  it('refuse a public client that sends no PKCE challenge', async () => {
    const response = await push(started.base, {
      client_id: firstParty.client_id,
      response_type: 'code',
      redirect_uri: REDIRECT,
      scope: 'openid',
    });
    expect(response.status).toBe(400);
    expect(response.json()).toMatchObject({ error: 'invalid_request' });
  });

  it('refuse a redirect URI the client did not register', async () => {
    const { challenge } = await pkce();
    const response = await push(started.base, {
      client_id: firstParty.client_id,
      response_type: 'code',
      redirect_uri: 'https://attacker.example/callback',
      scope: 'openid',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    expect(response.status).toBe(400);
    expect(response.json()).toMatchObject({
      error: 'invalid_request',
      error_description: expect.stringContaining('redirect_uri'),
    });
  });

  it('refuse an implicit or hybrid response type', async () => {
    const { challenge } = await pkce();
    const response = await push(started.base, {
      client_id: firstParty.client_id,
      response_type: 'code id_token',
      redirect_uri: REDIRECT,
      scope: 'openid',
      nonce: 'n',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    expect(response.status).toBe(400);
  });

  it('refuse a confidential client that does not authenticate', async () => {
    started.store.addClient({
      ...firstParty,
      client_id: 'backend',
      token_endpoint_auth_method: 'private_key_jwt',
      jwks: { keys: [] },
    });
    const { challenge } = await pkce();
    const response = await push(started.base, {
      client_id: 'backend',
      response_type: 'code',
      redirect_uri: REDIRECT,
      scope: 'openid',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    expect(response.status).toBe(401);
    expect(response.json()).toMatchObject({ error: 'invalid_client' });
  });

  it('give a request URI that only the pushing client can use, for one code', async () => {
    const { challenge } = await pkce();
    const pushed = await push(started.base, {
      client_id: firstParty.client_id,
      response_type: 'code',
      redirect_uri: REDIRECT,
      scope: 'openid',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    expect(pushed.status).toBe(201);
    const { request_uri: requestUri } = pushed.json<{ request_uri: string }>();
    const authorize = (clientId: string) =>
      `/authorize?${new URLSearchParams({ client_id: clientId, request_uri: requestUri })}`;

    // Refused at the other client's own registered redirect, never at the pushed one.
    const other = await browser.get(authorize(otherFirstParty.client_id));
    const refused = new URL(String(other.headers.location));
    expect(refused.origin + refused.pathname).toBe(otherFirstParty.redirect_uris[0]);
    expect(refused.searchParams.get('error')).toBe('invalid_request_object');

    const first = await follow(browser, `${ISSUER}${authorize(firstParty.client_id)}`);
    signIn(browser);
    const login = await browser.post(`/interaction/${interactionUid(first)}/login`);
    const callback = await follow(browser, login.json<{ redirectTo: string }>().redirectTo);
    expect(callback.searchParams.get('code')).toBeTruthy();

    // Spent once a code is issued: a replay cannot get a second one, even riding the session.
    const again = await browser.get(authorize(firstParty.client_id));
    expect(String(again.headers.location ?? '')).not.toContain('code=');
    expect(`${again.headers.location ?? ''} ${again.text}`).toContain('invalid_request_uri');
  });
});
