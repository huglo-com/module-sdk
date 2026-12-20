import type { KeyObject } from "node:crypto";
import { importPublicKeyBase64 } from "./keys.js";
import { parseHugloSubject } from "./huglo-subject.js";
import { infraError, ModuleError } from "./errors.js";
import type {
  CreateInviteResponse,
  SignedGrant,
  SignedGrantRefreshPayload,
  SignedInvitePayload,
} from "./envelope.js";
import {
  CreateInviteResponseSchema,
  GrantExchangeResponseSchema,
  SignedGrantSchema,
} from "./envelope.js";
import type { z } from "zod";

async function directoryErrorMessage(response: Response): Promise<string> {
  const base = `Directory returned ${response.status}`;
  try {
    const text = await response.text();
    try {
      const body = JSON.parse(text) as { error?: unknown };
      if (typeof body.error === "string" && body.error.length > 0) {
        return `${base} (${body.error})`;
      }
    } catch {
      // non-JSON error body
    }
  } catch {
    // unable to read body
  }
  return base;
}

function subjectKeyUrl(baseUrl: string, subject: string): string {
  return `${baseUrl}/directory/subjects/${encodeURIComponent(subject)}/key`;
}

function importDirectoryPublicKey(b64: string): KeyObject {
  try {
    return importPublicKeyBase64(b64);
  } catch (err) {
    if (err instanceof ModuleError) throw err;
    throw infraError(
      "invalid_response",
      "Directory public key is malformed",
      err,
    );
  }
}

function readSubjectKeyPublicKey(body: unknown, requestedSubject: string): string {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw infraError("invalid_response", "Directory subject key response is malformed");
  }
  const subject = "subject" in body ? body.subject : undefined;
  const publicKey = "publicKey" in body ? body.publicKey : undefined;
  if (typeof publicKey !== "string" || publicKey.length === 0) {
    throw infraError("invalid_response", "Directory subject key response is malformed");
  }
  if (typeof subject !== "string" || subject !== requestedSubject) {
    throw infraError(
      "invalid_response",
      "Directory subject key does not match requested subject",
    );
  }
  return publicKey;
}

export interface DirectoryClient {
  /** Fetch a module's Ed25519 public key (cached). */
  getModuleKey(moduleId: string, keyId?: string): Promise<KeyObject>;
  /**
   * Fetch the Ed25519 public key registered for a Huglo subject (cached).
   * `subject` is the full identifier (`huglo:user:<id>`, `huglo:agent:<id>`, …).
   * Lookup is `GET /directory/subjects/{encodeURIComponent(subject)}/key`.
   */
  getSubjectKey(subject: string): Promise<KeyObject>;
  /** Fetch a module's base endpoint URL (cached). */
  getEndpoint(moduleId: string): Promise<string>;
  /** Check whether a grant_id is on the revocation list. */
  isRevoked(grantId: string): Promise<boolean>;
  /** Create a grant invite at Huglo (requester module signs the payload). */
  createInvite(
    moduleId: string,
    signed: SignedInvitePayload,
  ): Promise<CreateInviteResponse>;
  /** Exchange a single-use code for signed grants. */
  exchangeGrants(code: string): Promise<SignedGrant[]>;
  /**
   * Refresh a stored grant. The requester module signs the payload.
   * `POST /directory/grants/refresh` on the Huglo directory
   * (default `https://account.huglo.com`).
   */
  refreshGrant(signed: SignedGrantRefreshPayload): Promise<SignedGrant>;
}

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

export interface HttpDirectoryClientOptions {
  directoryUrl: string;
  /** Cache TTL in milliseconds. Default: 5 minutes. */
  ttlMs?: number;
  /** Revocation list refresh interval in milliseconds. Default: 1 minute. */
  revocationRefreshMs?: number;
  /** Custom fetch implementation (for testing). */
  fetch?: typeof globalThis.fetch;
}

interface ModuleDirectoryEntry {
  moduleId: string;
  endpoint: string;
  publicKey: string;
}

interface RevocationList {
  grantIds: string[];
}

/**
 * Default HTTP-backed directory client with TTL caching.
 * Fail-closed: on cache miss + unreachable Huglo, throws so callers reject the request.
 */
export class HttpDirectoryClient implements DirectoryClient {
  private readonly baseUrl: string;
  private readonly ttlMs: number;
  private readonly revocationRefreshMs: number;
  private readonly fetchFn: typeof globalThis.fetch;

  private readonly moduleKeyCache = new Map<string, CacheEntry<KeyObject>>();
  private readonly subjectKeyCache = new Map<string, CacheEntry<KeyObject>>();
  private readonly endpointCache = new Map<string, CacheEntry<string>>();
  private revocationSet: Set<string> = new Set();
  private revocationLastFetch = 0;

  constructor(options: HttpDirectoryClientOptions) {
    this.baseUrl = options.directoryUrl.replaceAll(/\/$/g, "");
    this.ttlMs = options.ttlMs ?? 5 * 60 * 1000;
    this.revocationRefreshMs = options.revocationRefreshMs ?? 60 * 1000;
    this.fetchFn = options.fetch ?? globalThis.fetch;
  }

  async getModuleKey(moduleId: string, keyId?: string): Promise<KeyObject> {
    const cacheKey = keyId ? `${moduleId}:${keyId}` : moduleId;
    const cached = this.getCached(this.moduleKeyCache, cacheKey);
    if (cached) return cached;

    const url = keyId
      ? `${this.baseUrl}/directory/modules/${encodeURIComponent(moduleId)}/keys/${encodeURIComponent(keyId)}`
      : `${this.baseUrl}/directory/modules/${encodeURIComponent(moduleId)}`;

    const entry = await this.fetchJson<ModuleDirectoryEntry>(url);
    const key = importDirectoryPublicKey(entry.publicKey);
    this.setCached(this.moduleKeyCache, cacheKey, key);
    if (!keyId) {
      this.setCached(this.endpointCache, moduleId, entry.endpoint.replaceAll(/\/$/g, ""));
    }
    return key;
  }

  /**
   * Fetch the public key bound to `subject` from the directory subject-key registry.
   * The request path encodes the full subject; `huglo:agent:` is never rewritten as a user id.
   */
  async getSubjectKey(subject: string): Promise<KeyObject> {
    const parsed = parseHugloSubject(subject);
    const cached = this.getCached(this.subjectKeyCache, parsed.subject);
    if (cached) return cached;

    const url = subjectKeyUrl(this.baseUrl, parsed.subject);
    const body: unknown = await this.fetchSubjectKeyJson(url);
    const publicKey = readSubjectKeyPublicKey(body, parsed.subject);
    const key = importDirectoryPublicKey(publicKey);
    this.setCached(this.subjectKeyCache, parsed.subject, key);
    return key;
  }

  async getEndpoint(moduleId: string): Promise<string> {
    const cached = this.getCached(this.endpointCache, moduleId);
    if (cached) return cached;

    const url = `${this.baseUrl}/directory/modules/${encodeURIComponent(moduleId)}`;
    const entry = await this.fetchJson<ModuleDirectoryEntry>(url);
    const endpoint = entry.endpoint.replaceAll(/\/$/g, "");
    this.setCached(this.endpointCache, moduleId, endpoint);
    this.setCached(this.moduleKeyCache, moduleId, importDirectoryPublicKey(entry.publicKey));
    return endpoint;
  }

  async isRevoked(grantId: string): Promise<boolean> {
    await this.refreshRevocationList();
    return this.revocationSet.has(grantId);
  }

  async createInvite(
    moduleId: string,
    signed: SignedInvitePayload,
  ): Promise<CreateInviteResponse> {
    const url = `${this.baseUrl}/directory/modules/${encodeURIComponent(moduleId)}/invites`;
    return this.postJson(url, signed, CreateInviteResponseSchema);
  }

  async exchangeGrants(code: string): Promise<SignedGrant[]> {
    const url = `${this.baseUrl}/directory/grants/exchange`;
    const response = await this.postJson(
      url,
      { code },
      GrantExchangeResponseSchema,
    );
    return response.grants;
  }

  async refreshGrant(signed: SignedGrantRefreshPayload): Promise<SignedGrant> {
    const url = `${this.baseUrl}/directory/grants/refresh`;
    return this.postJson(url, signed, SignedGrantSchema);
  }

  private async refreshRevocationList(): Promise<void> {
    const now = Date.now();
    if (now - this.revocationLastFetch < this.revocationRefreshMs) {
      return;
    }
    const url = `${this.baseUrl}/directory/revocations`;
    const list = await this.fetchJson<RevocationList>(url);
    this.revocationSet = new Set(list.grantIds);
    this.revocationLastFetch = now;
  }

  private getCached<T>(cache: Map<string, CacheEntry<T>>, key: string): T | undefined {
    const entry = cache.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      cache.delete(key);
      return undefined;
    }
    return entry.value;
  }

  private setCached<T>(cache: Map<string, CacheEntry<T>>, key: string, value: T): void {
    cache.set(key, { value, expiresAt: Date.now() + this.ttlMs });
  }

  private async fetchSubjectKeyJson(url: string): Promise<unknown> {
    let response: Response;
    try {
      response = await this.fetchFn(url, {
        headers: { Accept: "application/json" },
      });
    } catch (err) {
      throw infraError(
        "directory_unreachable",
        "Unable to reach Huglo directory",
        err,
      );
    }
    if (response.status === 404) {
      throw infraError("subject_not_found", "Subject not found in directory");
    }
    if (!response.ok) {
      throw infraError(
        "directory_error",
        `Directory returned ${response.status}`,
      );
    }
    try {
      return (await response.json()) as unknown;
    } catch (err) {
      throw infraError(
        "invalid_response",
        "Directory returned non-JSON response",
        err,
      );
    }
  }

  private async fetchJson<T>(url: string): Promise<T> {
    let response: Response;
    try {
      response = await this.fetchFn(url, {
        headers: { Accept: "application/json" },
      });
    } catch (err) {
      throw infraError(
        "directory_unreachable",
        "Unable to reach Huglo directory",
        err,
      );
    }
    if (!response.ok) {
      throw infraError(
        "directory_error",
        `Directory returned ${response.status}`,
      );
    }
    return (await response.json()) as T;
  }

  private async postJson<T>(
    url: string,
    body: unknown,
    schema: z.ZodType<T>,
  ): Promise<T> {
    let response: Response;
    try {
      response = await this.fetchFn(url, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
      });
    } catch (err) {
      throw infraError(
        "directory_unreachable",
        "Unable to reach Huglo directory",
        err,
      );
    }
    if (!response.ok) {
      throw infraError("directory_error", await directoryErrorMessage(response));
    }
    let json: unknown;
    try {
      json = await response.json();
    } catch (err) {
      throw infraError(
        "invalid_response",
        "Directory returned non-JSON response",
        err,
      );
    }
    try {
      return schema.parse(json);
    } catch (err) {
      throw infraError(
        "invalid_response",
        "Directory response is malformed",
        err,
      );
    }
  }
}

/** In-memory directory client for testing. */
export class InMemoryDirectoryClient implements DirectoryClient {
  private readonly modules = new Map<
    string,
    { endpoint: string; publicKey: KeyObject; publicKeyBase64: string }
  >();
  private readonly subjects = new Map<string, KeyObject>();
  private readonly revoked = new Set<string>();
  private readonly inviteResponses = new Map<string, CreateInviteResponse>();
  private readonly exchangeGrantsByCode = new Map<string, SignedGrant[]>();
  private readonly refreshGrantsById = new Map<string, SignedGrant>();

  registerModule(
    moduleId: string,
    endpoint: string,
    publicKey: KeyObject,
    publicKeyBase64: string,
  ): void {
    this.modules.set(moduleId, { endpoint, publicKey, publicKeyBase64 });
  }

  /** Register a `huglo:user:<id>` subject key (test helper). */
  registerUser(subject: string, publicKey: KeyObject): void {
    this.subjects.set(subject, publicKey);
  }

  /** Register a Huglo subject key (`huglo:agent:<id>`, claimed namespaces, …). */
  registerSubject(subject: string, publicKey: KeyObject): void {
    this.subjects.set(subject, publicKey);
  }

  revokeGrant(grantId: string): void {
    this.revoked.add(grantId);
  }

  /** Seed createInvite response for tests. */
  setInviteResponse(moduleId: string, response: CreateInviteResponse): void {
    this.inviteResponses.set(moduleId, response);
  }

  /** Seed exchangeGrants response for tests. */
  setExchangeGrants(code: string, grants: SignedGrant[]): void {
    this.exchangeGrantsByCode.set(code, grants);
  }

  /** Seed refreshGrant response for tests. */
  setRefreshGrant(grantId: string, grant: SignedGrant): void {
    this.refreshGrantsById.set(grantId, grant);
  }

  /** Clear all registered modules, users, and revocations (for tests). */
  clear(): void {
    this.modules.clear();
    this.subjects.clear();
    this.revoked.clear();
    this.inviteResponses.clear();
    this.exchangeGrantsByCode.clear();
    this.refreshGrantsById.clear();
  }

  async getModuleKey(moduleId: string, _keyId?: string): Promise<KeyObject> {
    const entry = this.modules.get(moduleId);
    if (!entry) {
      throw infraError("module_not_found", `Module ${moduleId} not in directory`);
    }
    return entry.publicKey;
  }

  async getSubjectKey(subject: string): Promise<KeyObject> {
    const parsed = parseHugloSubject(subject);
    const key = this.subjects.get(parsed.subject);
    if (!key) {
      throw infraError("subject_not_found", "Subject not found in directory");
    }
    return key;
  }

  async getEndpoint(moduleId: string): Promise<string> {
    const entry = this.modules.get(moduleId);
    if (!entry) {
      throw infraError("module_not_found", `Module ${moduleId} not in directory`);
    }
    return entry.endpoint;
  }

  async isRevoked(grantId: string): Promise<boolean> {
    return this.revoked.has(grantId);
  }

  async createInvite(
    moduleId: string,
    _signed: SignedInvitePayload,
  ): Promise<CreateInviteResponse> {
    const response = this.inviteResponses.get(moduleId);
    if (!response) {
      throw infraError("invite_not_configured", `No invite response for ${moduleId}`);
    }
    return response;
  }

  async exchangeGrants(code: string): Promise<SignedGrant[]> {
    const grants = this.exchangeGrantsByCode.get(code);
    if (!grants) {
      throw infraError("code_not_found", `No grants configured for code ${code}`);
    }
    return grants;
  }

  async refreshGrant(signed: SignedGrantRefreshPayload): Promise<SignedGrant> {
    const grant = this.refreshGrantsById.get(signed.payload.grant_id);
    if (!grant) {
      throw infraError(
        "refresh_not_configured",
        `No refresh grant configured for ${signed.payload.grant_id}`,
      );
    }
    return grant;
  }
}
