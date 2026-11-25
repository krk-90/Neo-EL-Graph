const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");
const { once } = require("node:events");
const { createApp } = require("../index");
const { PythonWorker } = require("../python-worker");

const pythonExecutable = process.env.PYTHON_EXECUTABLE || "python";

test("persistent worker and HTTP API", async (t) => {
  const worker = new PythonWorker({ requestTimeoutMs: 10000 });
  await worker.start();
  const app = createApp(worker, {
    apiToken: "test-token",
    authorizedTargets: ["192.0.2.0/24"],
  });
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await worker.shutdown();
  });

  assert.deepEqual(await worker.request("ping", { echo: "ready" }), {
    pong: true,
    echo: "ready",
  });

  const echoes = await Promise.all(
    Array.from({ length: 12 }, (_, index) =>
      worker.request("ping", { echo: index }),
    ),
  );
  assert.deepEqual(
    echoes.map((response) => response.echo),
    Array.from({ length: 12 }, (_, index) => index),
  );

  const health = await fetch(`${baseUrl}/health`);
  assert.equal(health.status, 200);
  assert.equal((await health.json()).worker, "ready");

  const queryPage = await fetch(`${baseUrl}/`);
  assert.equal(queryPage.status, 200);
  const pageHtml = await queryPage.text();
  assert.match(pageHtml, /\/styles\.css/);
  assert.match(pageHtml, /\/js\/app\.mjs/);
  assert.doesNotMatch(pageHtml, /<script>[\s\S]*<\/script>/);
  assert.match(queryPage.headers.get("content-security-policy"), /script-src 'self'/);
  assert.equal(queryPage.headers.get("x-content-type-options"), "nosniff");

  const styles = await fetch(`${baseUrl}/styles.css`);
  assert.equal(styles.status, 200);
  assert.match(styles.headers.get("content-type"), /text\/css/);
  const appModule = await fetch(`${baseUrl}/js/app.mjs`);
  assert.equal(appModule.status, 200);
  assert.match(appModule.headers.get("content-type"), /javascript/);

  const unauthenticatedNvd = await fetch(`${baseUrl}/api/nvd`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ query: "CVE-2024-12345" }),
  });
  assert.equal(unauthenticatedNvd.status, 401);

  const unauthenticatedChat = await fetch(`${baseUrl}/api/chat`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ message: "Check TLS certificate" }),
  });
  assert.equal(unauthenticatedChat.status, 401);

  const missingChatTarget = await fetch(`${baseUrl}/api/chat`, {
    method: "POST",
    headers: {
      authorization: "Bearer test-token",
      "content-type": "application/json",
    },
    body: JSON.stringify({ message: "Check TLS certificate" }),
  });
  assert.equal(missingChatTarget.status, 200);
  const chatReply = await missingChatTarget.json();
  assert.equal(chatReply.route, "network_assessment");
  assert.equal(chatReply.needs_input, true);

  const continuedChat = await fetch(`${baseUrl}/api/chat`, {
    method: "POST",
    headers: {
      authorization: "Bearer test-token",
      "content-type": "application/json",
    },
    body: JSON.stringify({
      message: "I do not know the target yet",
      context: chatReply.context,
    }),
  });
  assert.equal(continuedChat.status, 200);
  assert.equal((await continuedChat.json()).needs_input, true);

  const unauthorized = await fetch(`${baseUrl}/api/assessment`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ request: "Assess", authorized_targets: ["0.0.0.0/0"] }),
  });
  assert.equal(unauthorized.status, 401);

  const callerScopes = await fetch(`${baseUrl}/api/assessment`, {
    method: "POST",
    headers: {
      authorization: "Bearer test-token",
      "content-type": "application/json",
    },
    body: JSON.stringify({
      request: "Assess",
      target: "192.0.2.1",
      authorized_targets: ["0.0.0.0/0"],
    }),
  });
  assert.equal(callerScopes.status, 400);

  const workflowError = await fetch(`${baseUrl}/api/assessment`, {
    method: "POST",
    headers: {
      authorization: "Bearer test-token",
      "content-type": "application/json",
    },
    body: JSON.stringify({ request: "Check DNS", target: "not a hostname" }),
  });
  assert.equal(workflowError.status, 400);
  assert.equal((await workflowError.json()).error.type, "ValueError");

  await worker.shutdown();
  assert.equal(worker.exited, true);
  await assert.rejects(worker.request("ping"), { type: "WorkerUnavailable" });
});

test("worker crash rejects outstanding requests", async () => {
  const worker = new PythonWorker({
    executable: pythonExecutable,
    workerPath: path.join(__dirname, "fixtures", "worker-wait.py"),
  });
  await worker.start();
  const pendingRequest = worker.request("ping");
  worker.kill();
  await assert.rejects(pendingRequest, { type: "WorkerExited" });
  await worker.exitPromise;
});

test("worker request timeouts are reported", async () => {
  const worker = new PythonWorker({
    executable: pythonExecutable,
    workerPath: path.join(__dirname, "fixtures", "worker-wait.py"),
  });
  await worker.start();
  await assert.rejects(worker.request("ping", {}, 25), {
    type: "WorkerTimeout",
  });
  worker.kill();
  await worker.exitPromise;
});

