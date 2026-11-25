import assert from "node:assert/strict";
import test from "node:test";
import { ApiClient, ApiError } from "../public/js/api-client.mjs";
import { ConversationState } from "../public/js/conversation-state.mjs";

function response(data, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => data,
  };
}

test("API client checks actual backend readiness", async () => {
  const client = new ApiClient(async (url) => {
    assert.equal(url, "/health");
    return response({ status: "ok", worker: "ready" });
  });

  assert.deepEqual(await client.getHealth(), {
    status: "ok",
    worker: "ready",
  });
});

test("API client calls fetch with the global receiver", async () => {
  const client = new ApiClient(function (url) {
    assert.equal(this, globalThis);
    assert.equal(url, "/health");
    return Promise.resolve(response({ status: "ok", worker: "ready" }));
  });

  await client.getHealth();
});

test("chat client sends bearer auth and temporary context", async () => {
  const client = new ApiClient(async (url, options) => {
    assert.equal(url, "/api/chat");
    assert.equal(options.method, "POST");
    assert.equal(options.headers.Authorization, "Bearer test-token");
    assert.deepEqual(JSON.parse(options.body), {
      message: "server.example.com",
      context: { pending: { request: "Check TLS certificate" } },
    });
    return response({ route: "network_assessment", reply: "Complete." });
  });

  const data = await client.sendChat({
    message: "server.example.com",
    token: "test-token",
    context: { pending: { request: "Check TLS certificate" } },
  });
  assert.equal(data.reply, "Complete.");
});

test("chat client returns an actionable authentication error", async () => {
  const client = new ApiClient(async () =>
    response(
      { error: { type: "Unauthorized", message: "Unauthorized." } },
      401,
    ),
  );

  await assert.rejects(
    client.sendChat({ message: "Look up a CVE", token: "bad-token" }),
    (error) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.status, 401);
      assert.match(error.message, /API_TOKEN/);
      assert.equal(error.retryable, false);
      return true;
    },
  );
});

test("conversation state exposes prompt for missing target and clears", () => {
  const conversation = new ConversationState();
  conversation.update({
    context: { pending: { awaiting: "target_range" } },
  });
  assert.match(conversation.inputPlaceholder, /CIDR range/);

  conversation.clear();
  assert.match(conversation.inputPlaceholder, /CVE/);
  assert.equal(conversation.requestContext, undefined);
});
