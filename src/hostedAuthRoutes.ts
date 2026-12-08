/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import type { NextFunction, Request, Response } from 'express';

/**
 * The first-party adapter routes the hosted pages call, relative to `/auth`. The adapter also
 * proxies admin, internal and account management routes, and any route the API's manifest adds,
 * none of which belong on the public issuer origin. `:param` stands for one path segment.
 */
export const HOSTED_AUTH_ROUTES: readonly string[] = [
  // Session and the instance's public sign-in settings.
  'GET /users/me',
  'POST /refresh',
  'GET /system-config/public',
  // Passkey, identifier and registration.
  'POST /login',
  'POST /webauthn/login/start',
  'POST /webauthn/login/finish',
  'GET /webauthn/register/start',
  'POST /webauthn/register/finish',
  'POST /registration/register',
  // One-time codes.
  'POST /otp/generate-email-otp',
  'POST /otp/verify-email-otp',
  'POST /otp/generate-login-email-otp',
  'POST /otp/verify-login-email-otp',
  'POST /otp/generate-phone-otp',
  'POST /otp/verify-phone-otp',
  'POST /otp/generate-login-phone-otp',
  'POST /otp/verify-login-phone-otp',
  // Magic links.
  'POST /magic-link',
  'GET /magic-link/check',
  'GET /magic-link/verify/:param',
  'POST /magic-link/verify/:param/confirm',
  // Social sign-in.
  'GET /oauth/providers',
  'POST /oauth/:param/start',
  'POST /oauth/:param/callback',
  // Step-up and authenticator apps.
  'POST /step-up/webauthn/start',
  'POST /step-up/webauthn/finish',
  'GET /totp/status',
  'POST /totp/verify-mfa',
  'POST /totp/verify-login',
  'POST /totp/enroll/start',
  'POST /totp/enroll/verify',
  // Recovery codes and account recovery.
  'GET /recovery-codes',
  'POST /recovery-codes',
  'POST /recovery-codes/redeem',
  'POST /recovery/start',
  'POST /recovery/verify',
  'GET /recovery/status',
  'POST /recovery/complete',
  'POST /recovery/cancel',
];

const PARAM = ':param';

interface AllowedRoute {
  method: string;
  segments: string[];
}

const ALLOWED: AllowedRoute[] = HOSTED_AUTH_ROUTES.map((route) => {
  const [method, path] = route.split(' ') as [string, string];
  return { method, segments: path.slice(1).split('/') };
});

/** One path segment a parameter may take: no dot segment, and nothing that decodes to a slash. */
function isParamSegment(segment: string): boolean {
  let decoded: string;
  try {
    decoded = decodeURIComponent(segment);
  } catch {
    return false;
  }
  return decoded !== '.' && decoded !== '..' && !/[/\\]/.test(decoded);
}

/**
 * Whether the hosted pages call this adapter route. Matching is no looser than the adapter's own
 * (case-insensitive, like Express and the manifest matcher), and refuses empty segments and a
 * trailing slash, which the adapter would otherwise fold into another route.
 */
export function isHostedAuthRoute(method: string, path: string): boolean {
  if (!path.startsWith('/') || path.length === 1) {
    return false;
  }
  const segments = path.slice(1).split('/');
  if (segments.some((segment) => segment === '')) {
    return false;
  }
  return ALLOWED.some(
    (route) =>
      route.method === method &&
      route.segments.length === segments.length &&
      route.segments.every((allowed, i) =>
        allowed === PARAM ? isParamSegment(segments[i]!) : allowed === segments[i]!.toLowerCase(),
      ),
  );
}

/** Sits in front of the adapter, so a route the hosted pages never call is not found. */
export function hostedAuthRoutesOnly(req: Request, res: Response, next: NextFunction): void {
  if (isHostedAuthRoute(req.method, req.path)) {
    next();
    return;
  }
  res.status(404).json({ error: 'not_found' });
}
