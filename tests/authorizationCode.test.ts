/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import * as oidc from 'openid-client';
import { beforeEach, describe, expect, it } from 'vitest';

import { FakeBrowser } from './browser.js';
import { EDGE_CONFIG, ISSUER, json } from './fakeApi.js';
import {
  ACCESS_COOKIE,
  firstParty,
  follow,
  interactionUid,
  otherFirstParty,
  REDIRECT,
  relyingParty,
  SESSION,
  signIn,
  startAuthorization,
  startEdge,
  thirdParty,
  USER,
} from './harness.js';

describe('authorization code with PKCE', () => {
  let browser: FakeBrowser;
  let started: Awaited<ReturnType<typeof startEdge>>;

  beforeEach(async () => {
    started = await startEdge();
    browser = new FakeBrowser(started.base);
  });

  it('publishes discovery for the locked configuration', async () => {
    const config = await relyingParty(started.base, firstParty);
    const metadata = config.serverMetadata();
    expect(metadata).toMatchObject({
      issuer: ISSUER,
      authorization_endpoint: `${ISSUER}/authorize`,
      token_endpoint: `${ISSUER}/token`,
      userinfo_endpoint: `${ISSUER}/userinfo`,
      jwks_uri: `${ISSUER}/jwks`,
      response_types_supported: ['code'],
      code_challenge_methods_supported: ['S256'],
      acr_values_supported: ['phr', 'phrh'],
      id_token_signing_alg_values_supported: ['RS256'],
    });
    expect(metadata.token_endpoint_auth_methods_supported).not.toContain('client_secret_jwt');
  });

  it('signs a first-party user in through a generic RP', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { url, codeVerifier, state, nonce } = await startAuthorization(config, firstParty);

    const interaction = await follow(browser, url.href);
    const uid = interactionUid(interaction);

    const details = await browser.get(`/interaction/${uid}/details`);
    expect(details.json()).toMatchObject({
      prompt: { name: 'login' },
      client: { id: firstParty.client_id, firstParty: true, redirectHost: 'app.example.com' },
      scopes: ['openid', 'email'],
    });

    expect((await browser.post(`/interaction/${uid}/login`)).status).toBe(401);
    signIn(browser);
    const login = await browser.post(`/interaction/${uid}/login`);
    expect(login.status).toBe(200);

    const callback = await follow(browser, login.json<{ redirectTo: string }>().redirectTo);
    expect(callback.origin + callback.pathname).toBe(REDIRECT);

    const tokens = await oidc.authorizationCodeGrant(config, callback, {
      pkceCodeVerifier: codeVerifier,
      expectedState: state,
      expectedNonce: nonce,
    });
    const claims = tokens.claims();
    expect(claims).toMatchObject({
      iss: ISSUER,
      sub: USER,
      aud: firstParty.client_id,
      email: 'ada@example.com',
      email_verified: true,
      acr: 'phrh',
      amr: ['hwk', 'user', 'mfa'],
    });
    expect(claims?.roles).toBeUndefined();

    const userinfo = await oidc.fetchUserInfo(config, tokens.access_token, USER);
    expect(userinfo).toMatchObject({ sub: USER, email: 'ada@example.com' });

    // Every record the flow wrote and every token the API signed names the session.
    expect(started.store.signed).toEqual([
      {
        kind: 'id_token',
        clientId: firstParty.client_id,
        sessionId: SESSION,
        grantType: 'authorization_code',
      },
    ]);
    const bound = [...started.store.records.values()].filter((r) =>
      ['Grant', 'Session', 'AuthorizationCode', 'AccessToken'].includes(r.model),
    );
    expect(bound.length).toBeGreaterThanOrEqual(4);
    expect(bound.every((record) => record.sessionId === SESSION)).toBe(true);

    // A second authorization rides the provider session with no interaction.
    const again = await startAuthorization(config, firstParty);
    const silent = await follow(browser, again.url.href);
    expect(silent.origin + silent.pathname).toBe(REDIRECT);
  });

  it('signs the same browser in to a second first-party app with no interaction', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    const login = await browser.post(`/interaction/${uid}/login`);
    await follow(browser, login.json<{ redirectTo: string }>().redirectTo);

    const otherConfig = await relyingParty(started.base, otherFirstParty);
    const other = await startAuthorization(otherConfig, otherFirstParty);
    const callback = await follow(browser, other.url.href);
    expect(callback.origin + callback.pathname).toBe(otherFirstParty.redirect_uris[0]);
    const tokens = await oidc.authorizationCodeGrant(otherConfig, callback, {
      pkceCodeVerifier: other.codeVerifier,
      expectedState: other.state,
      expectedNonce: other.nonce,
    });
    expect(tokens.claims()).toMatchObject({
      sub: USER,
      aud: otherFirstParty.client_id,
      email: 'ada@example.com',
      acr: 'phrh',
    });
    const grants = [...started.store.records.values()].filter((r) => r.model === 'Grant');
    expect(new Set(grants.map((g) => g.payload.clientId))).toEqual(
      new Set([firstParty.client_id, otherFirstParty.client_id]),
    );
    expect(grants.every((g) => g.sessionId === SESSION)).toBe(true);
  });

  it('binds the session to the client with the access token the user signed in with', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    await browser.post(`/interaction/${uid}/login`);

    const bind = started.api.requests.find((r) => r.path === `/oidc/sessions/${SESSION}/bind`);
    const accessToken = (bind?.body as { accessToken?: string } | undefined)?.accessToken;
    expect(bind?.body).toMatchObject({ clientId: firstParty.client_id });
    expect(JSON.parse(Buffer.from(accessToken!.split('.')[1]!, 'base64url').toString())).toEqual({
      sub: USER,
      typ: 'access',
      sid: SESSION,
    });
    expect([...started.store.bindings]).toEqual([`${SESSION}:${firstParty.client_id}`]);
  });

  it('sends the user back to sign in when the API will not bind the session', async () => {
    started.api.on((request) =>
      request.path.endsWith('/bind') ? json(403, { error: 'invalid_access_token' }) : undefined,
    );
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);

    const login = await browser.post(`/interaction/${uid}/login`);
    expect(login.status).toBe(401);
    expect(login.json()).toMatchObject({ error: 'login_required' });
    expect([...started.store.records.values()].some((r) => r.model === 'Grant')).toBe(false);
  });

  it('asks a second app to sign in again when the browser has no access token to bind with', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    const login = await browser.post(`/interaction/${uid}/login`);
    await follow(browser, login.json<{ redirectTo: string }>().redirectTo);
    browser.cookies.delete(ACCESS_COOKIE);

    const otherConfig = await relyingParty(started.base, otherFirstParty);
    const other = await startAuthorization(otherConfig, otherFirstParty);
    const next = await follow(browser, other.url.href);
    expect(next.pathname.startsWith('/interaction/')).toBe(true);
    expect(started.store.bindings.has(`${SESSION}:${otherFirstParty.client_id}`)).toBe(false);

    signIn(browser);
    const again = await browser.post(`/interaction/${interactionUid(next)}/login`);
    const callback = await follow(browser, again.json<{ redirectTo: string }>().redirectTo);
    expect(callback.origin + callback.pathname).toBe(otherFirstParty.redirect_uris[0]);
    expect(started.store.bindings.has(`${SESSION}:${otherFirstParty.client_id}`)).toBe(true);
  });

  it('refuses PKCE-less requests', async () => {
    const config = await relyingParty(started.base, firstParty);
    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri: REDIRECT,
      scope: 'openid',
      state: 'x',
    });
    const response = await browser.get(url.href);
    const location = new URL(String(response.headers.location));
    expect(location.searchParams.get('error')).toBe('invalid_request');
  });

  it('refuses a recovery session', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser, SESSION, true);
    const login = await browser.post(`/interaction/${uid}/login`);
    expect(login.status).toBe(403);
    expect(login.json()).toEqual({ error: 'enrollment_required' });
  });

  it('leaves no grant behind when the API refuses the session', async () => {
    started.store.addAccount({
      sessionId: SESSION,
      claims: { sub: USER, roles: [], org_id: null },
      context: { recovery: true },
    });
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    const login = await browser.post(`/interaction/${uid}/login`);
    expect(login.json()).toEqual({ error: 'enrollment_required' });
    const grants = [...started.store.records.values()].filter((r) => r.model === 'Grant');
    expect(grants).toEqual([]);
  });

  it('refuses a cross-origin or sibling-subdomain request', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    const crossOrigin: Record<string, string>[] = [
      { origin: 'https://app.example.com', 'sec-fetch-site': 'same-site' },
      { origin: 'https://evil.example.net', 'sec-fetch-site': 'cross-site' },
      { origin: 'https://app.example.com' },
      { 'sec-fetch-site': 'same-site' },
    ];
    for (const headers of crossOrigin) {
      const blocked = await browser.post(`/interaction/${uid}/login`, headers);
      expect(blocked.status).toBe(403);
    }
    const noSignals = await browser.post(`/interaction/${uid}/login`, {
      origin: '',
      'sec-fetch-site': '',
    });
    expect(noSignals.status).toBe(403);
  });

  it('refuses a page acting on another interaction', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    await follow(browser, url.href);
    signIn(browser);
    const stale = await browser.post('/interaction/not-this-one/login');
    expect(stale.status).toBe(409);
    expect(stale.json()).toEqual({ error: 'interaction_mismatch' });
  });

  it('asks for a step-up when prompt=login', async () => {
    started.store.addAccount({
      sessionId: SESSION,
      claims: { sub: USER, roles: [], org_id: null },
      context: { authTime: Math.floor(Date.now() / 1000) - 3600 },
    });
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty, { prompt: 'login' });
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    const login = await browser.post(`/interaction/${uid}/login`);
    expect(login.status).toBe(409);
    expect(login.json()).toEqual({ error: 'step_up_required', methods: ['passkey'] });
  });

  it('lets the user abort', async () => {
    const config = await relyingParty(started.base, firstParty);
    const { url } = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, url.href));
    const abort = await browser.post(`/interaction/${uid}/abort`);
    const callback = await follow(browser, abort.json<{ redirectTo: string }>().redirectTo);
    expect(callback.searchParams.get('error')).toBe('access_denied');
  });

  it('answers an expired interaction plainly', async () => {
    const details = await browser.get('/interaction/gone/details');
    expect(details.status).toBe(404);
    expect(details.json()).toEqual({ error: 'interaction_expired' });
  });
});

describe('third-party clients', () => {
  it('do not exist while the instance has them off', async () => {
    const { base } = await startEdge();
    const browser = new FakeBrowser(base);
    const response = await browser.get(
      `/authorize?client_id=${thirdParty.client_id}&response_type=code&scope=openid`,
    );
    expect(response.status).toBe(400);
    expect(response.text).toContain('invalid_client');
  });

  it('show consent after sign-in, and again on the next authorization', async () => {
    const { base } = await startEdge({ ...EDGE_CONFIG, thirdPartyClientsEnabled: true });
    const browser = new FakeBrowser(base);
    const config = await relyingParty(base, thirdParty);
    const { url, codeVerifier, state, nonce } = await startAuthorization(config, thirdParty);

    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    const login = await browser.post(`/interaction/${uid}/login`);
    const consentPage = await follow(browser, login.json<{ redirectTo: string }>().redirectTo);
    const consentUid = interactionUid(consentPage);

    const details = await browser.get(`/interaction/${consentUid}/details`);
    expect(details.json()).toMatchObject({
      prompt: { name: 'consent', missingScopes: ['openid', 'email'] },
      client: { name: 'Partner App', firstParty: false, redirectHost: 'partner.example.net' },
    });

    expect((await browser.post(`/interaction/${uid}/consent`)).status).toBe(409);
    const consent = await browser.post(`/interaction/${consentUid}/consent`);
    const callback = await follow(browser, consent.json<{ redirectTo: string }>().redirectTo);
    const tokens = await oidc.authorizationCodeGrant(config, callback, {
      pkceCodeVerifier: codeVerifier,
      expectedState: state,
      expectedNonce: nonce,
    });
    expect(tokens.claims()).toMatchObject({ sub: USER, email: 'ada@example.com' });

    const again = await startAuthorization(config, thirdParty);
    const next = await follow(browser, again.url.href);
    const nextDetails = await browser.get(`/interaction/${interactionUid(next)}/details`);
    expect(nextDetails.json()).toMatchObject({ prompt: { name: 'consent' } });
  });

  function grantsFor(store: Awaited<ReturnType<typeof startEdge>>['store'], clientId: string) {
    return [...store.records.values()].filter(
      (record) =>
        record.model === 'Grant' &&
        record.payload.clientId === clientId &&
        record.expiresAt > Date.now(),
    );
  }

  async function atConsent() {
    const started = await startEdge({ ...EDGE_CONFIG, thirdPartyClientsEnabled: true });
    const browser = new FakeBrowser(started.base);
    const config = await relyingParty(started.base, thirdParty);
    const { url } = await startAuthorization(config, thirdParty);
    const uid = interactionUid(await follow(browser, url.href));
    signIn(browser);
    const login = await browser.post(`/interaction/${uid}/login`);
    const consentPage = await follow(browser, login.json<{ redirectTo: string }>().redirectTo);
    return { started, browser, consentUid: interactionUid(consentPage) };
  }

  it('keep the grant made at sign-in only as long as the consent page', async () => {
    const { started, browser, consentUid } = await atConsent();
    const [pending] = grantsFor(started.store, thirdParty.client_id);
    expect(pending!.expiresAt - Date.now()).toBeLessThanOrEqual(600_000);

    await browser.post(`/interaction/${consentUid}/consent`);
    const [consented] = grantsFor(started.store, thirdParty.client_id);
    expect(consented!.id).toBe(pending!.id);
    expect(consented!.expiresAt - Date.now()).toBeGreaterThan(600_000);
  });

  it('remove the grant when the user declines consent', async () => {
    const { started, browser, consentUid } = await atConsent();
    expect(grantsFor(started.store, thirdParty.client_id)).toHaveLength(1);

    const abort = await browser.post(`/interaction/${consentUid}/abort`);
    const callback = await follow(browser, abort.json<{ redirectTo: string }>().redirectTo);
    expect(callback.searchParams.get('error')).toBe('access_denied');
    expect(grantsFor(started.store, thirdParty.client_id)).toHaveLength(0);
  });
});

describe('consent for a first-party web client', () => {
  it('does not extend the grant the client already holds', async () => {
    const started = await startEdge();
    const browser = new FakeBrowser(started.base);
    const config = await relyingParty(started.base, firstParty);
    signIn(browser);
    const first = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, first.url.href));
    const login = await browser.post(`/interaction/${uid}/login`);
    await follow(browser, login.json<{ redirectTo: string }>().redirectTo);
    const [held] = [...started.store.records.values()].filter((r) => r.model === 'Grant');
    const expiresAt = held!.expiresAt;

    await new Promise((resolve) => setTimeout(resolve, 2100));
    const again = await startAuthorization(config, firstParty, { prompt: 'consent' });
    const consentUid = interactionUid(await follow(browser, again.url.href));
    const consent = await browser.post(`/interaction/${consentUid}/consent`);
    expect(consent.status).toBe(200);
    // The store counts from whole seconds left, so a kept expiry moves by under a second.
    const after = started.store.records.get(`Grant/${held!.id}`)!.expiresAt;
    expect(Math.abs(after - expiresAt)).toBeLessThan(1000);
  });
});

describe('a declined sign-in for a first-party web client', () => {
  it('keeps the grant the client already holds', async () => {
    const started = await startEdge();
    const browser = new FakeBrowser(started.base);
    const config = await relyingParty(started.base, firstParty);
    signIn(browser);
    const first = await startAuthorization(config, firstParty);
    const uid = interactionUid(await follow(browser, first.url.href));
    const login = await browser.post(`/interaction/${uid}/login`);
    await follow(browser, login.json<{ redirectTo: string }>().redirectTo);
    const held = [...started.store.records.values()].filter((r) => r.model === 'Grant');
    expect(held).toHaveLength(1);

    const again = await startAuthorization(config, firstParty, { prompt: 'login' });
    const againUid = interactionUid(await follow(browser, again.url.href));
    const abort = await browser.post(`/interaction/${againUid}/abort`);
    expect(abort.status).toBe(200);
    expect(started.store.records.has(`Grant/${held[0]!.id}`)).toBe(true);
  });
});
