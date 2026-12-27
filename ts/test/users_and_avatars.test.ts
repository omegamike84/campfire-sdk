import assert from "node:assert/strict";
import test from "node:test";
import { CampfireClient, CampfirePortableClient, createNodeCryptoProvider } from "../src/index.ts";

test("listUsers, getUserAvatar (ETag 304), uploadAvatar, deleteAvatar", async () => {
  const samplePng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const entry = {
    id: "u-1",
    username: "alice",
    home_domain: "fam.test",
    handle: "alice@fam.test",
    display_name: "Alice",
    role: "admin",
    is_bot: false,
    is_remote: false,
    has_avatar: true,
    avatar_sha256: "abc123",
    presence: "online",
  };

  const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    if (method === "GET" && url.pathname === "/api/v1/users") {
      if (url.searchParams.get("paginated") === "true") {
        return new Response(JSON.stringify({ items: [entry], has_more: false, next_cursor: null }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify([entry]), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (method === "GET" && url.pathname === "/api/v1/users/u-1/avatar") {
      if (headers.get("if-none-match") === '"abc123"') {
        return new Response(null, { status: 304, headers: { etag: '"abc123"' } });
      }
      return new Response(samplePng, { status: 200, headers: { etag: '"abc123"', "content-type": "image/png" } });
    }
    if (method === "PUT" && url.pathname === "/api/v1/users/me/avatar") {
      return new Response(JSON.stringify(entry), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (method === "DELETE" && url.pathname === "/api/v1/users/me/avatar") {
      return new Response(JSON.stringify({ ...entry, has_avatar: false, avatar_sha256: null }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;

  const client = new CampfireClient("https://fam.test", { accessToken: "tok", fetchImpl: mockFetch });
  const users = await client.listUsers();
  assert.equal(users[0].username, "alice");
  const page = await client.listUsers({ paginated: true, limit: 25 });
  assert.equal(page.items.length, 1);
  const av = await client.getUserAvatar("u-1");
  assert.equal(av.notModified, false);
  assert.deepEqual(av.data, samplePng);
  const av304 = await client.getUserAvatar("u-1", { ifNoneMatch: '"abc123"' });
  assert.equal(av304.notModified, true);
  assert.equal(av304.data, null);
  assert.equal((await client.uploadAvatar(samplePng)).has_avatar, true);
  assert.equal((await client.deleteAvatar()).has_avatar, false);

  const portable = new CampfirePortableClient("https://fam.test", {
    cryptoProvider: createNodeCryptoProvider(),
    accessToken: "tok",
    fetchImpl: mockFetch,
  });
  const pAv = await portable.getUserAvatar("u-1");
  assert.equal(pAv.notModified, false);
  assert.deepEqual(pAv.data, samplePng);
  const p304 = await portable.getUserAvatar("u-1", { ifNoneMatch: '"abc123"' });
  assert.equal(p304.notModified, true);
});
