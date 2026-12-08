/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import type { OidcAuthContext } from '@seamless-auth/types';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import type Provider from 'oidc-provider';
import { errors, type InteractionResults, type KoaContextWithOIDC } from 'oidc-provider';

import type { OidcApiClient } from './apiClient.js';
import { authRequirements, stepUpMethods, unmetRequirements } from './authRequirements.js';
import { OidcApiError } from './errors.js';
import { type FirstPartySession, readFirstPartySession } from './firstPartySession.js';
import { createSameOriginGuard } from './originGuard.js';
import { bindSession, currentRequestContext } from './requestContext.js';
import { grantLifetime } from './tokenLifetimes.js';

export const FIRST_PARTY_CLIENT_PROPERTY = 'urn:seamless:first_party';

/** How long a hosted sign-in or consent page has to finish. */
export const INTERACTION_TTL_SECONDS = 600;

type ProviderClient = NonNullable<KoaContextWithOIDC['oidc']['client']>;

/**
 * Whether one grant serves every authorization of the client. Any other client's grant belongs
 * to the one authorization that made it, so an authorization that ends without consent leaves
 * nothing behind.
 */
export function remembersGrant(client: ProviderClient): boolean {
  return client[FIRST_PARTY_CLIENT_PROPERTY] === true && client.applicationType !== 'native';
}

export interface InteractionRouterOptions {
  provider: Provider;
  client: OidcApiClient;
  issuerOrigin: string;
  adapterCookieSecret: string;
  accessCookieName: string;
}

type Interaction = Awaited<ReturnType<Provider['interactionDetails']>>;

interface PromptDetails {
  missingOIDCScope?: string[];
  missingOIDCClaims?: string[];
  missingResourceScopes?: Record<string, string[]>;
}

class InteractionRefusal extends Error {
  constructor(
    readonly status: number,
    readonly error: string,
    readonly extra: Record<string, unknown> = {},
  ) {
    super(error);
    this.name = 'InteractionRefusal';
  }
}

function stringParam(params: Record<string, unknown>, name: string): string | undefined {
  const value = params[name];
  return typeof value === 'string' && value ? value : undefined;
}

function promptDetails(interaction: Interaction): PromptDetails {
  return interaction.prompt.details as PromptDetails;
}

function loginResult(accountId: string, context: OidcAuthContext): InteractionResults['login'] {
  return {
    accountId,
    ts: context.authTime,
    ...(context.amr.length > 0 ? { amr: [...context.amr] } : {}),
    ...(context.acr ? { acr: context.acr } : {}),
  };
}

/**
 * The JSON routes the hosted pages use to finish an OIDC interaction. They never sign anyone
 * in: the pages do that through this service's first-party adapter routes, and these routes
 * only read the resulting session.
 */
export function createInteractionRouter(options: InteractionRouterOptions): Router {
  const { provider, client } = options;
  const router = express.Router();

  router.use('/interaction', cookieParser(), createSameOriginGuard(options.issuerOrigin));

  async function load(req: Request, res: Response): Promise<Interaction> {
    const interaction = await provider.interactionDetails(req, res);
    // The cookie names the browser's current interaction. A page left open from an earlier
    // one must not act on this one.
    if (interaction.uid !== req.params.uid) {
      throw new InteractionRefusal(409, 'interaction_mismatch');
    }
    return interaction;
  }

  async function clientFor(interaction: Interaction) {
    const clientId = stringParam(interaction.params, 'client_id');
    const found = clientId ? await provider.Client.find(clientId) : undefined;
    if (!found) {
      throw new InteractionRefusal(400, 'invalid_client');
    }
    return found;
  }

  function firstPartySession(req: Request) {
    const cookies = req.cookies as Record<string, string | undefined>;
    const result = readFirstPartySession(
      cookies[options.accessCookieName],
      options.adapterCookieSecret,
    );
    if (result.rejection) {
      throw new InteractionRefusal(result.rejection.status, result.rejection.error);
    }
    return result.session;
  }

  async function bindToClient(session: FirstPartySession, clientId: string) {
    try {
      await client.bindSession(session.sessionId, { clientId, accessToken: session.accessToken });
    } catch (error) {
      if (error instanceof OidcApiError && error.status < 500) {
        throw new InteractionRefusal(401, 'login_required');
      }
      throw error;
    }
  }

  /**
   * What the confirmation shows as the account, or null when the page must not offer to
   * continue. A browser only gets it while signed in as the account the interaction is for,
   * which is what the consent route will require of the click.
   */
  async function accountIdentifier(req: Request, interaction: Interaction, clientId: string) {
    const accountId = interaction.session?.accountId;
    if (!accountId) {
      return null;
    }
    const cookies = req.cookies as Record<string, string | undefined>;
    const { session } = readFirstPartySession(
      cookies[options.accessCookieName],
      options.adapterCookieSecret,
    );
    if (session?.userId !== accountId) {
      return null;
    }
    try {
      // The interaction's session, which holds the grant. A refreshed cookie can name a newer one.
      const sessionId = currentRequestContext()?.sessionId ?? session.sessionId;
      const claims = await client.account(accountId, { clientId, sessionId });
      return claims?.sub === accountId ? claims.email || claims.phone_number || null : null;
    } catch (error) {
      console.error(`[oidc-provider] could not read the account to confirm: ${String(error)}`);
      return null;
    }
  }

  /**
   * A grant made for this authorization alone goes with it when the user declines, so the
   * API no longer counts the client as one the user signed in to. A remembered grant may back
   * tokens the client already holds, and stays.
   */
  async function dropUnconsentedGrant(interaction: Interaction) {
    if (!interaction.grantId) {
      return;
    }
    try {
      const found = await clientFor(interaction);
      if (remembersGrant(found)) {
        return;
      }
      const grant = await provider.Grant.find(interaction.grantId);
      if (
        grant?.clientId === found.clientId &&
        grant.accountId === interaction.session?.accountId
      ) {
        await grant.destroy();
      }
    } catch (error) {
      console.error(`[oidc-provider] could not remove a declined grant: ${String(error)}`);
    }
  }

  router.get(
    '/interaction/:uid/details',
    handle(async (req, res) => {
      const interaction = await load(req, res);
      const found = await clientFor(interaction);
      const details = promptDetails(interaction);
      const redirectUri = stringParam(interaction.params, 'redirect_uri');
      const identifier = await accountIdentifier(req, interaction, found.clientId);
      res.set('cache-control', 'no-store');
      res.json({
        uid: interaction.uid,
        prompt: {
          name: interaction.prompt.name,
          reasons: interaction.prompt.reasons,
          missingScopes: details.missingOIDCScope ?? [],
          missingClaims: details.missingOIDCClaims ?? [],
          missingResourceScopes: Object.entries(details.missingResourceScopes ?? {}).map(
            ([resource, scopes]) => ({ resource, scopes }),
          ),
        },
        client: {
          id: found.clientId,
          name: found.clientName ?? found.clientId,
          firstParty: found[FIRST_PARTY_CLIENT_PROPERTY] === true,
          redirectHost: redirectUri ? new URL(redirectUri).host : null,
        },
        scopes: (stringParam(interaction.params, 'scope') ?? '').split(' ').filter(Boolean),
        loginHint: stringParam(interaction.params, 'login_hint') ?? null,
        account: identifier ? { identifier } : null,
      });
    }),
  );

  router.post(
    '/interaction/:uid/login',
    express.json({ limit: '1kb' }),
    handle(async (req, res) => {
      const afterStepUp =
        typeof req.body === 'object' && req.body !== null && req.body.afterStepUp === true;
      const session = firstPartySession(req);
      const interaction = await load(req, res);
      if (interaction.prompt.name !== 'login') {
        throw new InteractionRefusal(409, 'login_not_requested');
      }
      // Switching accounts would need the provider session ended first, which is
      // RP-initiated logout's job, so the hosted pages sign out of the old one instead.
      if (interaction.session?.accountId && interaction.session.accountId !== session.userId) {
        throw new InteractionRefusal(409, 'account_mismatch');
      }
      const found = await clientFor(interaction);

      bindSession(session.sessionId);
      await bindToClient(session, found.clientId);

      // The API answers the auth context only for a session holding a grant for the client,
      // so the grant is saved first. It starts empty: the consent step fills it. A third-party
      // client's grant outlives the consent page only once the user consents, so one left
      // unanswered does not tie the user to the client.
      const grant = new provider.Grant({ accountId: session.userId, clientId: found.clientId });
      const consentPending = found[FIRST_PARTY_CLIENT_PROPERTY] !== true;
      // Saved outside a provider request, where the ttl.Grant function cannot see the client.
      Object.assign(grant, {
        expiresIn: consentPending ? INTERACTION_TTL_SECONDS : grantLifetime(found),
      });
      const grantId = await grant.save();
      // A grant left behind would bind the session to the client without a sign-in, so only
      // a finished login keeps it, whatever else ends the request.
      let keepGrant = false;
      try {
        const context = await client.authContext(session.sessionId, found.clientId);
        if (!context || !context.active || context.userId !== session.userId) {
          throw new InteractionRefusal(401, 'login_required');
        }
        if (context.recovery) {
          throw new InteractionRefusal(403, 'enrollment_required');
        }

        const unmet = unmetRequirements(
          authRequirements(interaction.params),
          context,
          interaction.iat,
        );
        if (unmet) {
          if (!afterStepUp) {
            throw new InteractionRefusal(409, 'step_up_required', {
              methods: stepUpMethods(unmet, context),
            });
          }
          // A weaker step-up than the request needs (a synced passkey for phrh, say) ends the
          // request instead of issuing a lower acr.
          const redirectTo = await provider.interactionResult(
            req,
            res,
            {
              error: 'unmet_authentication_requirements',
              error_description: 'the requested authentication could not be obtained',
            },
            { mergeWithLastSubmission: false },
          );
          res.json({ redirectTo });
          return;
        }

        // RFC 8252 section 8.6: anything on the device can claim a native client's redirect,
        // so its consent prompt must still run and be confirmed by the user, first-party or
        // not. A device approval is confirmed on the device pages, after the user code is
        // entered.
        if (found.applicationType === 'native' && !interaction.deviceCode) {
          const redirectTo = await provider.interactionResult(req, res, {
            login: loginResult(session.userId, context),
          });
          res.json({ redirectTo });
          return;
        }

        const redirectTo = await provider.interactionResult(req, res, {
          login: loginResult(session.userId, context),
          consent: { grantId },
        });
        keepGrant = true;
        res.json({ redirectTo });
      } finally {
        if (!keepGrant) {
          await grant.destroy().catch((error: unknown) => {
            console.error(`[oidc-provider] could not remove an unused grant: ${String(error)}`);
          });
        }
      }
    }),
  );

  router.post(
    '/interaction/:uid/consent',
    express.json({ limit: '1kb' }),
    handle(async (req, res) => {
      const session = firstPartySession(req);
      const interaction = await load(req, res);
      if (interaction.prompt.name !== 'consent') {
        throw new InteractionRefusal(409, 'consent_not_requested');
      }
      // The hosted pages consent for a first-party client on their own, which a native
      // client's prompt must never get: only a click on the confirmation sends `confirmed`.
      const confirmed =
        typeof req.body === 'object' && req.body !== null && req.body.confirmed === true;
      if (interaction.prompt.reasons.includes('native_client_prompt') && !confirmed) {
        throw new InteractionRefusal(403, 'confirmation_required');
      }
      const accountId = interaction.session?.accountId;
      if (!accountId || accountId !== session.userId) {
        throw new InteractionRefusal(409, 'account_mismatch');
      }
      const found = await clientFor(interaction);

      const existing = interaction.grantId
        ? await provider.Grant.find(interaction.grantId)
        : undefined;
      const grant =
        existing && existing.accountId === accountId && existing.clientId === found.clientId
          ? existing
          : new provider.Grant({ accountId, clientId: found.clientId });

      const details = promptDetails(interaction);
      if (details.missingOIDCScope?.length) {
        grant.addOIDCScope(details.missingOIDCScope.join(' '));
      }
      if (details.missingOIDCClaims?.length) {
        grant.addOIDCClaims(details.missingOIDCClaims);
      }
      for (const [indicator, scopes] of Object.entries(details.missingResourceScopes ?? {})) {
        grant.addResourceScope(indicator, scopes.join(' '));
      }
      // A grant made for this authorization alone is counted from the consent, replacing the
      // short life it had while it waited. A remembered grant keeps its expiry.
      Object.assign(
        grant,
        remembersGrant(found)
          ? { expiresIn: grantLifetime(found) }
          : { expiresIn: grantLifetime(found), exp: undefined },
      );
      const grantId = await grant.save();

      const redirectTo = await provider.interactionResult(
        req,
        res,
        { consent: { grantId } },
        { mergeWithLastSubmission: true },
      );
      res.json({ redirectTo });
    }),
  );

  router.post(
    '/interaction/:uid/abort',
    handle(async (req, res) => {
      const interaction = await load(req, res);
      await dropUnconsentedGrant(interaction);
      const redirectTo = await provider.interactionResult(
        req,
        res,
        { error: 'access_denied', error_description: 'End-User aborted interaction' },
        { mergeWithLastSubmission: false },
      );
      res.json({ redirectTo });
    }),
  );

  return router;
}

function handle(fn: (req: Request, res: Response) => Promise<void>) {
  return (req: Request, res: Response, next: NextFunction) => {
    fn(req, res).catch((error: unknown) => {
      if (error instanceof InteractionRefusal) {
        res.status(error.status).json({ ...error.extra, error: error.error });
        return;
      }
      if (error instanceof errors.SessionNotFound) {
        res.status(404).json({ error: 'interaction_expired' });
        return;
      }
      next(error);
    });
  };
}
