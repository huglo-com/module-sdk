import { randomUUID } from "node:crypto";
import type { KeyObject } from "node:crypto";
import type { DirectoryClient } from "./directory.js";
import type {
  GrantRefreshPayload,
  SignedGrant,
  SignedGrantRefreshPayload,
} from "./envelope.js";
import { canonicalizeObject } from "./canonical.js";
import { authError } from "./errors.js";
import { signObject } from "./signing.js";
import type { GrantStore } from "./store.js";
import {
  verifyGrantSignature,
  verifyGrantValidityWindow,
} from "./verify.js";

/** Default remaining lifetime at which a grant is refreshed: 60 seconds. */
export const DEFAULT_GRANT_REFRESH_THRESHOLD_MS = 60_000;

export interface RefreshGrantOptions {
  directory: DirectoryClient;
  moduleId: string;
  privateKey: KeyObject;
  grant: SignedGrant;
}

export interface RefreshGrantIfNeededOptions extends RefreshGrantOptions {
  grantStore: GrantStore;
  /**
   * Remaining lifetime in milliseconds at which refresh runs.
   * Default: {@link DEFAULT_GRANT_REFRESH_THRESHOLD_MS} (60 seconds).
   */
  thresholdMs?: number;
  /** Clock used for the expiry-threshold check. Default: `Date.now()`. */
  now?: number;
}

function requireNonEmpty(value: string, field: string): string {
  if (value.trim().length === 0) {
    throw authError("invalid_request", `${field} is required`);
  }
  return value;
}

function assertGrantRequester(grant: SignedGrant, moduleId: string): void {
  if (grant.grant.requester !== moduleId) {
    throw authError(
      "grant_requester_mismatch",
      "Grant requester does not match this module",
    );
  }
}

function remainingLifetimeMs(grant: SignedGrant, now: number): number {
  const expiresAt = Date.parse(grant.grant.expires_at);
  if (Number.isNaN(expiresAt)) {
    throw authError("invalid_grant_dates", "Grant dates are not valid ISO 8601");
  }
  return expiresAt - now;
}

function resolveThresholdMs(thresholdMs: number | undefined): number {
  if (thresholdMs === undefined) {
    return DEFAULT_GRANT_REFRESH_THRESHOLD_MS;
  }
  if (!Number.isFinite(thresholdMs) || thresholdMs < 0) {
    throw authError(
      "invalid_request",
      "thresholdMs must be a finite number greater than or equal to 0",
    );
  }
  return thresholdMs;
}

function resolveNow(now: number | undefined): number {
  if (now === undefined) {
    return Date.now();
  }
  if (!Number.isFinite(now)) {
    throw authError("invalid_request", "now must be a finite timestamp");
  }
  return now;
}

function assertSuccessorPreservesGrant(
  predecessor: SignedGrant,
  successor: SignedGrant,
): void {
  const previous = predecessor.grant;
  const next = successor.grant;
  if (
    next.holder !== previous.holder ||
    next.scope !== previous.scope ||
    next.subject !== previous.subject ||
    next.requester !== previous.requester ||
    next.author !== previous.author ||
    canonicalizeObject(next.constraints) !== canonicalizeObject(previous.constraints)
  ) {
    throw authError(
      "grant_refresh_mismatch",
      "Refreshed grant does not match the original grant",
    );
  }
}

async function verifyRefreshSuccessor(
  successor: SignedGrant,
  predecessor: SignedGrant,
  directory: DirectoryClient,
): Promise<void> {
  await verifyGrantSignature(successor, directory);
  verifyGrantValidityWindow(successor.grant);
  assertSuccessorPreservesGrant(predecessor, successor);
}

/** Build and sign a grant refresh request with the requester module key. */
export function signGrantRefreshRequest(
  moduleId: string,
  grantId: string,
  privateKey: KeyObject,
): SignedGrantRefreshPayload {
  const payload: GrantRefreshPayload = {
    moduleId: requireNonEmpty(moduleId, "moduleId"),
    grant_id: requireNonEmpty(grantId, "grant_id"),
    iat: new Date().toISOString(),
    nonce: randomUUID(),
  };
  return {
    payload,
    signature: signObject(payload, privateKey),
  };
}

/**
 * Sign a refresh request and exchange it at the Huglo directory
 * (`POST /directory/grants/refresh`, default `https://account.huglo.com`).
 */
export async function refreshGrant(
  options: RefreshGrantOptions,
): Promise<SignedGrant> {
  assertGrantRequester(options.grant, options.moduleId);
  const signed = signGrantRefreshRequest(
    options.moduleId,
    options.grant.grant.grant_id,
    options.privateKey,
  );
  const successor = await options.directory.refreshGrant(signed);
  await verifyRefreshSuccessor(successor, options.grant, options.directory);
  return successor;
}

/**
 * Return the stored grant when remaining lifetime is above the threshold.
 * Otherwise refresh it, persist the successor, and return the wire to use.
 */
export async function refreshGrantIfNeeded(
  options: RefreshGrantIfNeededOptions,
): Promise<SignedGrant> {
  const thresholdMs = resolveThresholdMs(options.thresholdMs);
  const now = resolveNow(options.now);
  if (remainingLifetimeMs(options.grant, now) > thresholdMs) {
    return options.grant;
  }

  const successor = await refreshGrant(options);
  await options.grantStore.save(successor);
  if (
    options.grantStore.delete !== undefined &&
    successor.grant.grant_id !== options.grant.grant.grant_id
  ) {
    await options.grantStore.delete(options.grant.grant.grant_id);
  }
  return successor;
}
