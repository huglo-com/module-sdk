import { describe, it, expect, vi } from "vitest";
import { generateKeyPair } from "../src/keys.js";
import { signObject, verifyObject } from "../src/signing.js";
import { HttpDirectoryClient, InMemoryDirectoryClient } from "../src/directory.js";
import { InMemoryGrantStore } from "../src/store.js";
import {
  DEFAULT_GRANT_REFRESH_THRESHOLD_MS,
  refreshGrant,
  refreshGrantIfNeeded,
  signGrantRefreshRequest,
} from "../src/grant-refresh.js";
import type { SignedGrant } from "../src/envelope.js";
import type { GrantStore } from "../src/store.js";

describe("grant refresh", () => {
  const requesterKeys = generateKeyPair();
  const authorKeys = generateKeyPair();
  const moduleId = "billing";

  function buildGrant(
    overrides: Partial<SignedGrant["grant"]> = {},
  ): SignedGrant {
    const grant = {
      grant_id: "g-original",
      holder: "trovi",
      scope: "invoices:write",
      subject: "huglo:user:user-1",
      requester: moduleId,
      author: "huglo:user:user-1",
      constraints: {},
      issued_at: new Date(Date.now() - 60_000).toISOString(),
      expires_at: new Date(Date.now() + 30_000).toISOString(),
      ...overrides,
    };
    return { grant, signature: signObject(grant, authorKeys.privateKey) };
  }

  function successorOf(
    original: SignedGrant,
    overrides: Partial<SignedGrant["grant"]> = {},
  ): SignedGrant {
    const grant = {
      ...original.grant,
      grant_id: "g-successor",
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 30 * 24 * 3600_000).toISOString(),
      ...overrides,
    };
    return { grant, signature: signObject(grant, authorKeys.privateKey) };
  }

  function directoryWithAuthor(): InMemoryDirectoryClient {
    const directory = new InMemoryDirectoryClient();
    directory.registerUser("huglo:user:user-1", authorKeys.publicKey);
    return directory;
  }

  async function expectPredecessorIntact(
    grantStore: InMemoryGrantStore,
    original: SignedGrant,
  ): Promise<void> {
    expect(grantStore.size()).toBe(1);
    expect(
      await grantStore.find({
        subject: original.grant.subject,
        holder: original.grant.holder,
        scope: original.grant.scope,
        requester: original.grant.requester,
      }),
    ).toEqual(original);
  }

  it("signGrantRefreshRequest covers moduleId, grant_id, iat, and nonce", () => {
    const signed = signGrantRefreshRequest(
      moduleId,
      "g-original",
      requesterKeys.privateKey,
    );

    expect(signed.payload).toMatchObject({
      moduleId,
      grant_id: "g-original",
    });
    expect(signed.payload.iat).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(signed.payload.nonce).toBeTruthy();
    expect(
      verifyObject(signed.payload, signed.signature, requesterKeys.publicKey),
    ).toBe(true);
  });

  it("signGrantRefreshRequest generates a distinct nonce per call", () => {
    const first = signGrantRefreshRequest(
      moduleId,
      "g-original",
      requesterKeys.privateKey,
    );
    const second = signGrantRefreshRequest(
      moduleId,
      "g-original",
      requesterKeys.privateKey,
    );
    expect(first.payload.nonce).not.toBe(second.payload.nonce);
  });

  it("signature fails verification when nonce is altered", () => {
    const signed = signGrantRefreshRequest(
      moduleId,
      "g-original",
      requesterKeys.privateKey,
    );
    const tampered = { ...signed.payload, nonce: "tampered-nonce" };
    expect(
      verifyObject(tampered, signed.signature, requesterKeys.publicKey),
    ).toBe(false);
  });

  it("refreshGrant posts a signed payload and returns the successor", async () => {
    const original = buildGrant();
    const successor = successorOf(original);
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);

    let captured: { payload: unknown; signature: string } | undefined;
    const originalRefresh = directory.refreshGrant.bind(directory);
    directory.refreshGrant = async (signed) => {
      captured = signed;
      return originalRefresh(signed);
    };

    const result = await refreshGrant({
      directory,
      moduleId,
      privateKey: requesterKeys.privateKey,
      grant: original,
    });

    expect(result).toEqual(successor);
    expect(captured).toBeDefined();
    expect(captured!.payload).toMatchObject({
      moduleId,
      grant_id: original.grant.grant_id,
    });
    expect(
      verifyObject(captured!.payload, captured!.signature, requesterKeys.publicKey),
    ).toBe(true);
  });

  it("refreshGrant rejects a grant whose requester does not match moduleId", async () => {
    const directory = new InMemoryDirectoryClient();
    await expect(
      refreshGrant({
        directory,
        moduleId,
        privateKey: requesterKeys.privateKey,
        grant: buildGrant({ requester: "other-module" }),
      }),
    ).rejects.toMatchObject({ code: "grant_requester_mismatch" });
  });

  it("refreshGrantIfNeeded skips refresh when remaining lifetime is above the default threshold", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const grant = buildGrant({
      expires_at: new Date(now + DEFAULT_GRANT_REFRESH_THRESHOLD_MS + 1).toISOString(),
    });
    const directory = new InMemoryDirectoryClient();
    const grantStore = new InMemoryGrantStore();
    await grantStore.save(grant);

    const result = await refreshGrantIfNeeded({
      directory,
      grantStore,
      moduleId,
      privateKey: requesterKeys.privateKey,
      grant,
      now,
    });

    expect(result).toBe(grant);
    expect(await grantStore.find({
      subject: grant.grant.subject,
      holder: grant.grant.holder,
      scope: grant.grant.scope,
      requester: grant.grant.requester,
    })).toEqual(grant);
  });

  it("refreshGrantIfNeeded refreshes when remaining lifetime equals the default 60 second threshold", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const original = buildGrant({
      expires_at: new Date(now + DEFAULT_GRANT_REFRESH_THRESHOLD_MS).toISOString(),
    });
    const successor = successorOf(original);
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);
    const grantStore = new InMemoryGrantStore();
    await grantStore.save(original);

    const result = await refreshGrantIfNeeded({
      directory,
      grantStore,
      moduleId,
      privateKey: requesterKeys.privateKey,
      grant: original,
      now,
    });

    expect(result).toEqual(successor);
    expect(grantStore.size()).toBe(1);
    expect(
      await grantStore.find({
        subject: original.grant.subject,
        holder: original.grant.holder,
        scope: original.grant.scope,
        requester: original.grant.requester,
      }),
    ).toEqual(successor);
  });

  it("refreshGrantIfNeeded uses a caller-supplied threshold", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const grant = buildGrant({
      expires_at: new Date(now + 90_000).toISOString(),
    });
    const directory = new InMemoryDirectoryClient();
    const grantStore = new InMemoryGrantStore();

    const skipped = await refreshGrantIfNeeded({
      directory,
      grantStore,
      moduleId,
      privateKey: requesterKeys.privateKey,
      grant,
      now,
      thresholdMs: 60_000,
    });
    expect(skipped).toBe(grant);

    directory.registerUser("huglo:user:user-1", authorKeys.publicKey);
    const successor = successorOf(grant);
    directory.setRefreshGrant(grant.grant.grant_id, successor);
    const refreshed = await refreshGrantIfNeeded({
      directory,
      grantStore,
      moduleId,
      privateKey: requesterKeys.privateKey,
      grant,
      now,
      thresholdMs: 120_000,
    });
    expect(refreshed).toEqual(successor);
  });

  it("refreshGrantIfNeeded refreshes an already expired grant", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const original = buildGrant({
      expires_at: new Date(now - 1_000).toISOString(),
    });
    const successor = successorOf(original);
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);
    const grantStore = new InMemoryGrantStore();
    await grantStore.save(original);

    const result = await refreshGrantIfNeeded({
      directory,
      grantStore,
      moduleId,
      privateKey: requesterKeys.privateKey,
      grant: original,
      now,
    });

    expect(result).toEqual(successor);
  });

  it("refreshGrantIfNeeded rejects invalid expires_at", async () => {
    const directory = new InMemoryDirectoryClient();
    const grantStore = new InMemoryGrantStore();
    await expect(
      refreshGrantIfNeeded({
        directory,
        grantStore,
        moduleId,
        privateKey: requesterKeys.privateKey,
        grant: buildGrant({ expires_at: "not-a-date" }),
      }),
    ).rejects.toMatchObject({ code: "invalid_grant_dates" });
  });

  it("refreshGrantIfNeeded rejects a negative threshold", async () => {
    const directory = new InMemoryDirectoryClient();
    const grantStore = new InMemoryGrantStore();
    await expect(
      refreshGrantIfNeeded({
        directory,
        grantStore,
        moduleId,
        privateKey: requesterKeys.privateKey,
        grant: buildGrant(),
        thresholdMs: -1,
      }),
    ).rejects.toMatchObject({ code: "invalid_request" });
  });

  it("refreshGrantIfNeeded leaves the previous grant when the store has no delete", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const original = buildGrant({
      expires_at: new Date(now + 1_000).toISOString(),
    });
    const successor = successorOf(original);
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);

    const saved: SignedGrant[] = [];
    const grantStore: GrantStore = {
      async save(grant) {
        saved.push(grant);
      },
      async find() {
        return null;
      },
    };

    const result = await refreshGrantIfNeeded({
      directory,
      grantStore,
      moduleId,
      privateKey: requesterKeys.privateKey,
      grant: original,
      now,
    });

    expect(result).toEqual(successor);
    expect(saved).toEqual([successor]);
  });

  it("refreshGrant rejects a successor with an invalid author signature", async () => {
    const original = buildGrant();
    const successor = successorOf(original);
    successor.signature = signObject(successor.grant, requesterKeys.privateKey);
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);

    await expect(
      refreshGrant({
        directory,
        moduleId,
        privateKey: requesterKeys.privateKey,
        grant: original,
      }),
    ).rejects.toMatchObject({ code: "invalid_grant_signature" });
  });

  it("refreshGrantIfNeeded leaves the store intact when the successor signature is invalid", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const original = buildGrant({
      expires_at: new Date(now + 1_000).toISOString(),
    });
    const successor = successorOf(original);
    successor.signature = signObject(successor.grant, requesterKeys.privateKey);
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);
    const grantStore = new InMemoryGrantStore();
    await grantStore.save(original);

    await expect(
      refreshGrantIfNeeded({
        directory,
        grantStore,
        moduleId,
        privateKey: requesterKeys.privateKey,
        grant: original,
        now,
      }),
    ).rejects.toMatchObject({ code: "invalid_grant_signature" });
    await expectPredecessorIntact(grantStore, original);
  });

  it("refreshGrantIfNeeded leaves the store intact when copied grant fields change", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const original = buildGrant({
      expires_at: new Date(now + 1_000).toISOString(),
    });
    const successor = successorOf(original, { scope: "invoices:read" });
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);
    const grantStore = new InMemoryGrantStore();
    await grantStore.save(original);

    await expect(
      refreshGrantIfNeeded({
        directory,
        grantStore,
        moduleId,
        privateKey: requesterKeys.privateKey,
        grant: original,
        now,
      }),
    ).rejects.toMatchObject({ code: "grant_refresh_mismatch" });
    await expectPredecessorIntact(grantStore, original);
  });

  it("refreshGrantIfNeeded leaves the store intact when the successor window is expired", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const original = buildGrant({
      expires_at: new Date(now + 1_000).toISOString(),
    });
    const successor = successorOf(original, {
      issued_at: new Date(Date.now() - 120_000).toISOString(),
      expires_at: new Date(Date.now() - 1_000).toISOString(),
    });
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);
    const grantStore = new InMemoryGrantStore();
    await grantStore.save(original);

    await expect(
      refreshGrantIfNeeded({
        directory,
        grantStore,
        moduleId,
        privateKey: requesterKeys.privateKey,
        grant: original,
        now,
      }),
    ).rejects.toMatchObject({ code: "grant_expired" });
    await expectPredecessorIntact(grantStore, original);
  });

  it("refreshGrantIfNeeded leaves the store intact when successor dates are invalid", async () => {
    const now = Date.parse("2026-06-01T00:00:00.000Z");
    const original = buildGrant({
      expires_at: new Date(now + 1_000).toISOString(),
    });
    const successor = successorOf(original, { expires_at: "not-a-date" });
    const directory = directoryWithAuthor();
    directory.setRefreshGrant(original.grant.grant_id, successor);
    const grantStore = new InMemoryGrantStore();
    await grantStore.save(original);

    await expect(
      refreshGrantIfNeeded({
        directory,
        grantStore,
        moduleId,
        privateKey: requesterKeys.privateKey,
        grant: original,
        now,
      }),
    ).rejects.toMatchObject({ code: "invalid_grant_dates" });
    await expectPredecessorIntact(grantStore, original);
  });
});

describe("HttpDirectoryClient refresh endpoint", () => {
  const baseUrl = "https://account.huglo.com";

  it("refreshGrant POSTs to /directory/grants/refresh with the signed payload", async () => {
    const signed = {
      payload: {
        moduleId: "billing",
        grant_id: "g-original",
        iat: "2026-05-29T22:00:00.000Z",
        nonce: "00000000-0000-4000-8000-000000000001",
      },
      signature: "ed25519:abc123",
    };
    const successor = {
      grant: {
        grant_id: "g-successor",
        holder: "trovi",
        scope: "invoices:write",
        subject: "huglo:user:user-1",
        requester: "billing",
        author: "huglo:user:user-1",
        constraints: {},
        issued_at: "2026-05-29T22:00:43.343Z",
        expires_at: "2026-06-28T22:00:43.343Z",
      },
      signature: "ed25519:xyz789",
    };

    let capturedUrl = "";
    let capturedInit: RequestInit | undefined;
    const fetchFn = async (url: string | URL | Request, init?: RequestInit) => {
      capturedUrl = String(url);
      capturedInit = init;
      return new Response(JSON.stringify(successor), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const client = new HttpDirectoryClient({ directoryUrl: baseUrl, fetch: fetchFn });
    const result = await client.refreshGrant(signed);

    expect(capturedUrl).toBe(`${baseUrl}/directory/grants/refresh`);
    expect(capturedInit?.method).toBe("POST");
    expect(JSON.parse(String(capturedInit?.body))).toEqual(signed);
    expect(result).toEqual(successor);
  });

  it("refreshGrant throws invalid_response on a malformed body", async () => {
    const fetchFn = vi.fn().mockResolvedValue(
      Response.json({ notAGrant: true }, { status: 200 }),
    );
    const client = new HttpDirectoryClient({ directoryUrl: baseUrl, fetch: fetchFn });

    await expect(
      client.refreshGrant({
        payload: {
          moduleId: "billing",
          grant_id: "g-original",
          iat: "2026-05-29T22:00:00.000Z",
          nonce: "00000000-0000-4000-8000-000000000001",
        },
        signature: "ed25519:abc123",
      }),
    ).rejects.toMatchObject({ code: "invalid_response" });
  });
});
