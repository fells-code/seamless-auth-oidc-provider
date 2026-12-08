/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { createSeamlessAuthServer } from '@seamless-auth/express';
import type { OidcEdgeConfigResponse } from '@seamless-auth/types';
import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import Provider from 'oidc-provider';

import { releaseAuthorizationClaims } from './accountClaims.js';
import { OidcApiClient } from './apiClient.js';
import { retryOnClaimsMismatch } from './claimsMismatch.js';
import { verifyClientSecrets } from './clientSecrets.js';
import { EdgeConfigCache } from './configCache.js';
import { deviceFlowMiddleware } from './deviceFlow.js';
import { hostedAuthRoutesOnly } from './hostedAuthRoutes.js';
import { createHostedPageRenderer, createHostedPagesRouter } from './hostedPages.js';
import { createInteractionRouter } from './interactions.js';
import { acceptJwtAccessTokens, createJwtAccessTokenLookup } from './jwtAccessTokens.js';
import { endFirstPartySessionOnLogout, leaveBackchannelLogoutToApi } from './logout.js';
import { createSameOriginGuard } from './originGuard.js';
import { buildProviderConfiguration, PROVIDER_COOKIE_NAMES } from './providerConfig.js';
import { createRateLimiter } from './rateLimit.js';
import { revokeSessionOnRefreshReuse } from './refreshReuse.js';
import { runWithRequestContext } from './requestContext.js';
import { formPostRefusedRequestObjects } from './requestObjectErrors.js';
import { hostOnlyResumeCookie } from './resumeCookie.js';
import { SigningKeyRing } from './signingKey.js';
import { checkApiCompatibility } from './startup.js';
import { auditRevocations } from './tokenAudit.js';

export const ADAPTER_COOKIE_NAMES = {
  access: '__Host-seamless-access',
  registration: '__Host-seamless-ephemeral',
  refresh: '__Host-seamless-refresh',
  preAuth: '__Host-seamless-pre-auth',
} as const;

/**
 * Requests a minute from one client address, per instance, on the endpoints that answer a
 * caller nobody has signed in yet. `0` turns one off.
 */
export interface EdgeRateLimits {
  authorize: number;
  deviceAuthorization: number;
  pushedAuthorization: number;
  token: number;
}

export const DEFAULT_RATE_LIMITS: EdgeRateLimits = {
  authorize: 120,
  deviceAuthorization: 30,
  pushedAuthorization: 120,
  token: 600,
};

export interface OidcEdgeOptions {
  /** The private Seamless Auth API, as this service reaches it. */
  apiUrl: string;
  /** The API's `ISSUER`, when it differs from `apiUrl`. */
  apiIssuer?: string;
  /**
   * This service's own service token secret (`SEAMLESS_OIDC_SERVICE_TOKEN` on the API), used
   * for `/oidc/*` and for the adapter's first-party calls. Never the adapters' secret.
   */
  serviceSecret: string;
  serviceTokenKid?: string;
  /** Signs the provider's cookies. The first key signs, the rest still verify. */
  cookieKeys: string[];
  /** Signs the first-party session cookies the hosted UI uses. */
  adapterCookieSecret: string;
  /**
   * Set when TLS ends at a proxy in front of this service. The host Express app needs
   * `trust proxy` set to match.
   */
  trustProxy?: boolean;
  /**
   * How often to re-read the API's provider keys, so a rotation is picked up. A key the API
   * refuses as unknown reloads them at once as well. `0` turns the timer off.
   */
  signingKeyRefreshMs?: number;
  /** Overrides for `DEFAULT_RATE_LIMITS`. */
  rateLimits?: { [K in keyof EdgeRateLimits]?: number | undefined };
  /** `false` keeps the adapter on its bundled route manifest. */
  fetchAdapterManifest?: boolean;
  /** The built hosted pages. Defaults to the copy this package ships in `dist/ui`. */
  uiDir?: string;
  fetch?: typeof fetch;
}

export interface OidcEdge {
  /** Mount at the root of the app that serves the issuer's origin. */
  router: Router;
  provider: Provider;
  issuer: string;
  config: OidcEdgeConfigResponse;
  client: OidcApiClient;
}

export async function createOidcEdge(options: OidcEdgeOptions): Promise<OidcEdge> {
  const client = new OidcApiClient({
    apiUrl: options.apiUrl,
    serviceSecret: options.serviceSecret,
    ...(options.serviceTokenKid ? { serviceTokenKid: options.serviceTokenKid } : {}),
    ...(options.fetch ? { fetch: options.fetch } : {}),
  });

  const config = await checkApiCompatibility(client);
  const configCache = new EdgeConfigCache(client, config);
  const signingKeys = new SigningKeyRing(await client.jwks(), client);
  if (options.signingKeyRefreshMs !== 0) {
    signingKeys.startRefresh(options.signingKeyRefreshMs);
  }
  const hostedPages = {
    uiDir: options.uiDir ?? fileURLToPath(new URL('./ui/', import.meta.url)),
    configCache,
  };
  const renderPage = createHostedPageRenderer(hostedPages);

  const provider = new Provider(
    config.issuer,
    buildProviderConfiguration({
      client,
      config,
      configCache,
      signingKeys: signingKeys.providerKeys,
      cookieKeys: options.cookieKeys,
      renderPage,
      adapterCookieSecret: options.adapterCookieSecret,
      accessCookieName: ADAPTER_COOKIE_NAMES.access,
    }),
  );
  leaveBackchannelLogoutToApi(provider);
  releaseAuthorizationClaims(provider);
  retryOnClaimsMismatch(provider, client);
  formPostRefusedRequestObjects(provider);
  provider.proxy = options.trustProxy === true;
  provider.use(hostOnlyResumeCookie(PROVIDER_COOKIE_NAMES.resume, '/authorize'));
  provider.use(verifyClientSecrets(client));
  provider.use(revokeSessionOnRefreshReuse(client));
  provider.use(auditRevocations(client));
  provider.use(endFirstPartySessionOnLogout(client, Object.values(ADAPTER_COOKIE_NAMES)));
  provider.use(
    acceptJwtAccessTokens(
      createJwtAccessTokenLookup(() => signingKeys.keys, config.issuer),
      ['/token/introspection', '/token/revocation'],
    ),
  );
  // The library publishes the keys it was started with; this serves the API's current set.
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.oidc?.route === 'jwks' && ctx.status === 200) {
      ctx.body = { keys: signingKeys.publicJwks };
    }
  });
  // The library answers a bare server_error and logs nothing, so this is the only trace.
  provider.on('server_error', (_ctx, error: Error) => {
    console.error(`[oidc-provider] ${error.name}: ${error.message}`);
  });

  const issuerUrl = new URL(config.issuer);
  const issuerBase = issuerUrl.pathname.replace(/\/$/, '');
  provider.use(deviceFlowMiddleware());
  const router = express.Router();

  // The library builds endpoint URLs from the request's scheme and host, so a request for
  // any other origin could put a foreign one into discovery or a redirect. Behind a TLS
  // proxy the host app must set Express's `trust proxy` for the scheme to read as https.
  const issuerScheme = issuerUrl.protocol.slice(0, -1);
  router.use((req, res, next) => {
    if (req.host !== issuerUrl.host || req.protocol !== issuerScheme) {
      res.status(421).json({ error: 'misdirected_request' });
      return;
    }
    next();
  });

  router.use((req, _res, next) => {
    const userAgent = req.get('user-agent');
    runWithRequestContext(
      {
        correlationId: randomUUID(),
        ...(req.ip ? { clientIp: req.ip } : {}),
        ...(userAgent ? { userAgent } : {}),
      },
      next,
    );
  });

  const sameOrigin = createSameOriginGuard(issuerUrl.origin);

  // Only the routes the hosted pages call. The adapter's admin, internal and account
  // management routes stay with the adopter's own backends.
  router.use(
    '/auth',
    sameOrigin,
    hostedAuthRoutesOnly,
    createSeamlessAuthServer({
      authServerUrl: options.apiUrl,
      audience: options.apiIssuer ?? options.apiUrl,
      ...(options.apiIssuer ? { authServerIssuer: options.apiIssuer } : {}),
      cookieSecret: options.adapterCookieSecret,
      serviceSecret: options.serviceSecret,
      ...(options.serviceTokenKid ? { jwksKid: options.serviceTokenKid } : {}),
      cookieSecure: true,
      cookieSameSite: 'lax',
      allowedOrigins: [issuerUrl.origin],
      accessCookieName: ADAPTER_COOKIE_NAMES.access,
      registrationCookieName: ADAPTER_COOKIE_NAMES.registration,
      refreshCookieName: ADAPTER_COOKIE_NAMES.refresh,
      preAuthCookieName: ADAPTER_COOKIE_NAMES.preAuth,
      ...(options.fetchAdapterManifest === false ? { fetchManifest: false } : {}),
    }),
  );

  router.use(
    createInteractionRouter({
      provider,
      client,
      issuerOrigin: issuerUrl.origin,
      adapterCookieSecret: options.adapterCookieSecret,
      accessCookieName: ADAPTER_COOKIE_NAMES.access,
    }),
  );

  router.use(createHostedPagesRouter(hostedPages, renderPage));

  const tokenStatusLimiter = createRateLimiter({ limit: 1200, windowMs: 60_000 });
  router.use(
    [`${issuerBase}/token/introspection`, `${issuerBase}/token/revocation`],
    tokenStatusLimiter,
  );

  // User code entry (RFC 8628 section 5.1). Per IP for a guesser at one address, and across
  // all of them for one spread over many, per instance.
  const userCodeLimiters = [
    createRateLimiter({ limit: 10, windowMs: 60_000 }),
    createRateLimiter({ limit: 600, windowMs: 60_000, key: () => 'all' }),
  ];
  router.post(`${issuerBase}/device`, ...userCodeLimiters);

  // Each of these can store a record through the API for a caller that has proved nothing,
  // and the API's ceilings on those writes are shared by every client, so no one address
  // may reach them alone. The address is the one Express reads through `trust proxy`.
  const perClientLimits: [string, keyof EdgeRateLimits][] = [
    ['/authorize', 'authorize'],
    ['/device/auth', 'deviceAuthorization'],
    ['/request', 'pushedAuthorization'],
    ['/token', 'token'],
  ];
  for (const [path, name] of perClientLimits) {
    const limit = options.rateLimits?.[name] ?? DEFAULT_RATE_LIMITS[name];
    if (limit > 0) {
      router.all(`${issuerBase}${path}`, createRateLimiter({ limit, windowMs: 60_000 }));
    }
  }

  router.use(issuerUrl.pathname, provider.callback());
  router.use(jsonErrorHandler);

  return { router, provider, issuer: config.issuer, config, client };
}

/**
 * Express's own handler answers HTML, with a stack trace whenever `NODE_ENV` is not
 * production. A client error from a body parser keeps its status; anything else is logged
 * by name and message only, and answered as a bare `server_error`.
 */
function jsonErrorHandler(error: unknown, _req: Request, res: Response, next: NextFunction) {
  if (res.headersSent) {
    next(error);
    return;
  }
  const status =
    typeof error === 'object' && error !== null && 'status' in error
      ? Number(error.status)
      : undefined;
  if (status !== undefined && status >= 400 && status < 500) {
    res.status(status).json({ error: 'invalid_request' });
    return;
  }
  const name = error instanceof Error ? error.name : 'Error';
  const message = error instanceof Error ? error.message : String(error);
  console.error(`[oidc-provider] ${name}: ${message}`);
  res.status(500).json({ error: 'server_error' });
}
