/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { isIP } from 'node:net';

import type { NextFunction, Request, Response } from 'express';

export interface RateLimitOptions {
  limit: number;
  windowMs: number;
  /** Defaults to the client address, an IPv6 one by its /56. */
  key?: (req: Request) => string;
}

/**
 * A fixed window per client IP, per instance. Each call reaches the API's store, which has no
 * limit of its own on reads, so this keeps one caller from turning these endpoints into a
 * load generator against it.
 */
export function createRateLimiter({ limit, windowMs, key: keyOf }: RateLimitOptions) {
  const windows = new Map<string, { count: number; resetAt: number }>();

  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    if (windows.size > 10_000) {
      for (const [key, window] of windows) {
        if (window.resetAt <= now) windows.delete(key);
      }
    }
    const key = keyOf ? keyOf(req) : clientAddressKey(req.ip);
    let window = windows.get(key);
    if (!window || window.resetAt <= now) {
      window = { count: 0, resetAt: now + windowMs };
      windows.set(key, window);
    }
    window.count += 1;
    if (window.count > limit) {
      res.set('retry-after', String(Math.ceil((window.resetAt - now) / 1000)));
      res.status(429).json({ error: 'rate_limited' });
      return;
    }
    next();
  };
}

function ipv6Groups(address: string): number[] {
  let text = address.split('%')[0] ?? '';
  const ipv4 = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(text);
  if (ipv4) {
    const [a, b, c, d] = ipv4.slice(1).map(Number) as [number, number, number, number];
    text = `${text.slice(0, ipv4.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head = '', tail] = text.split('::');
  const parse = (part: string) => (part ? part.split(':').map((group) => parseInt(group, 16)) : []);
  const before = parse(head);
  const after = tail === undefined ? [] : parse(tail);
  return [...before, ...Array<number>(8 - before.length - after.length).fill(0), ...after];
}

/**
 * An IPv6 client counts by its /56, as the API counts it. A single host typically holds a
 * whole /64, so keyed per address it could take a fresh window for every request.
 */
export function clientAddressKey(address: string | undefined): string {
  if (!address) {
    return 'unknown';
  }
  if (isIP(address) !== 6) {
    return address;
  }
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
  if (mapped?.[1]) {
    return mapped[1];
  }
  const groups = ipv6Groups(address);
  const prefix = [...groups.slice(0, 3), (groups[3] ?? 0) & 0xff00];
  return `${prefix.map((group) => group.toString(16)).join(':')}::/56`;
}
