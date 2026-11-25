const express = require("express");
const { timingSafeEqual } = require("node:crypto");
const { existsSync } = require("node:fs");
const path = require("node:path");
const { PythonWorker, PythonWorkerError } = require("./python-worker");

const envPath = path.join(__dirname, ".env");
if (existsSync(envPath)) {
  process.loadEnvFile(envPath);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validateAssessment(body) {
  return (
    isObject(body) &&
    Object.keys(body).every((key) =>
      ["request", "target", "target_range", "ports", "keywords"].includes(key),
    ) &&
    typeof body.request === "string" &&
    body.request.trim().length > 0 &&
    (body.target === undefined || typeof body.target === "string") &&
    (body.target_range === undefined ||
      typeof body.target_range === "string") &&
    (body.ports === undefined ||
      (Array.isArray(body.ports) &&
        body.ports.every(Number.isInteger))) &&
    (body.keywords === undefined ||
      (Array.isArray(body.keywords) &&
        body.keywords.every((keyword) => typeof keyword === "string")))
  );
}

function validateChat(body) {
  return (
    isObject(body) &&
    Object.keys(body).every((key) => ["message", "context"].includes(key)) &&
    typeof body.message === "string" &&
    body.message.trim().length > 0 &&
    body.message.length <= 2000 &&
    (body.context === undefined ||
      (isObject(body.context) &&
        Object.keys(body.context).every((key) =>
          ["pending", "last_target", "last_target_range", "last_report"].includes(key),
        ) &&
        Buffer.byteLength(JSON.stringify(body.context), "utf8") <= 12000))
  );
}

function assessmentConfiguration(options = {}) {
  const apiToken = options.apiToken ?? process.env.API_TOKEN ?? "";
  const authorizedTargets =
    options.authorizedTargets ??
    (process.env.AUTHORIZED_TARGETS || "")
      .split(",")
      .map((target) => target.trim())
      .filter(Boolean);
  return { apiToken, authorizedTargets };
}

function hasValidToken(req, apiToken) {
  const supplied = req.get("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(supplied);
  if (!match || !apiToken) {
    return false;
  }
  const expectedBuffer = Buffer.from(apiToken);
  const suppliedBuffer = Buffer.from(match[1]);
  return (
    expectedBuffer.length === suppliedBuffer.length &&
    timingSafeEqual(expectedBuffer, suppliedBuffer)
  );
}

function errorStatus(error) {
  if (error instanceof SyntaxError) {
    return 400;
  }
  if (!(error instanceof PythonWorkerError)) {
    return 500;
  }
  if (error.type === "ValueError") {
    return 400;
  }
  if (error.type === "PermissionError") {
    return 403;
  }
  if (error.type === "WorkerTimeout") {
    return 504;
  }
  if (error.type === "WorkerUnavailable" || error.type === "WorkerExited") {
    return 503;
  }
  return 502;
}

function asyncRoute(handler) {
  return (req, res) => {
    Promise.resolve(handler(req, res)).catch((error) => {
      process.stderr.write(
        `${JSON.stringify({
          level: "error",
          event: "http_request_failed",
          error_type: error.name,
          message: error.message,
        })}\n`,
      );
      if (!res.headersSent) {
        res
          .status(500)
          .json({ error: { type: "InternalError", message: "Request failed." } });
      }
    });
  };
}

function createApp(worker, options = {}) {
  const auth = assessmentConfiguration(options);
  const app = express();
  app.disable("x-powered-by");
  app.use((_req, res, next) => {
    res.set({
      "Content-Security-Policy":
        "default-src 'self'; base-uri 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self'; style-src 'self'",
      "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    });
    next();
  });
  app.use(
    express.static(path.join(__dirname, "public"), {
      etag: true,
      index: "index.html",
      maxAge: 0,
    }),
  );
  app.use(express.json({ limit: "1mb" }));

  app.get("/health", (_req, res) => {
    const ready = worker.started && !worker.exited;
    res.status(ready ? 200 : 503).json({
      status: ready ? "ok" : "unavailable",
      worker: ready ? "ready" : "unavailable",
    });
  });

  app.post(
    "/api/assessment",
    asyncRoute(async (req, res) => {
      if (!auth.apiToken || auth.authorizedTargets.length === 0) {
        res.status(503).json({
          error: {
            type: "AssessmentUnavailable",
            message:
              "Server-side API_TOKEN and AUTHORIZED_TARGETS must be configured.",
          },
        });
        return;
      }
      if (!hasValidToken(req, auth.apiToken)) {
        res.status(401).json({
          error: {
            type: "Unauthorized",
            message: "A valid bearer token is required.",
          },
        });
        return;
      }
      if (!validateAssessment(req.body)) {
        res.status(400).json({
          error: {
            type: "InvalidInput",
            message:
              "Provide request text; authorization scopes are configured by the server.",
          },
        });
        return;
      }
      try {
        const result = await worker.request("assessment", {
          ...req.body,
          authorized_targets: auth.authorizedTargets,
        });
        res.json(result);
      } catch (error) {
        res.status(errorStatus(error)).json({
          error: { type: error.type || error.name, message: error.message },
        });
      }
    }),
  );

  app.post(
    "/api/nvd",
    asyncRoute(async (req, res) => {
      if (!auth.apiToken) {
        res.status(503).json({
          error: {
            type: "ApiUnavailable",
            message: "Server-side API_TOKEN must be configured.",
          },
        });
        return;
      }
      if (!hasValidToken(req, auth.apiToken)) {
        res.status(401).json({
          error: {
            type: "Unauthorized",
            message: "A valid bearer token is required.",
          },
        });
        return;
      }
      const body = req.body;
      if (
        !isObject(body) ||
        typeof body.query !== "string" ||
        !body.query.trim() ||
        (body.limit !== undefined &&
          (!Number.isInteger(body.limit) || body.limit < 1 || body.limit > 200)) ||
        (body.severity !== undefined && typeof body.severity !== "string")
      ) {
        res.status(400).json({
          error: {
            type: "InvalidInput",
            message: "Provide a query and valid optional limit and severity.",
          },
        });
        return;
      }
      try {
        const result = await worker.request("nvd_lookup", body);
        res.json(result);
      } catch (error) {
        res.status(errorStatus(error)).json({
          error: { type: error.type || error.name, message: error.message },
        });
      }
    }),
  );

  app.post(
    "/api/chat",
    asyncRoute(async (req, res) => {
      if (!auth.apiToken) {
        res.status(503).json({
          error: {
            type: "ApiUnavailable",
            message: "Server-side API_TOKEN must be configured.",
          },
        });
        return;
      }
      if (!hasValidToken(req, auth.apiToken)) {
        res.status(401).json({
          error: {
            type: "Unauthorized",
            message: "A valid bearer token is required.",
          },
        });
        return;
      }
      if (!validateChat(req.body)) {
        res.status(400).json({
          error: {
            type: "InvalidInput",
            message: "Provide one chat message of at most 2000 characters and valid context.",
          },
        });
        return;
      }
      try {
        const result = await worker.request("chat", {
          message: req.body.message,
          authorized_targets: auth.authorizedTargets,
          context: req.body.context,
        });
        res.json(result);
      } catch (error) {
        res.status(errorStatus(error)).json({
          error: { type: error.type || error.name, message: error.message },
        });
      }
    }),
  );

  app.use((error, _req, res, _next) => {
    const status =
      error.status === 413 ? 413 : error.status === 400 ? 400 : 500;
    if (status === 500) {
      process.stderr.write(
        `${JSON.stringify({
          level: "error",
          event: "http_body_error",
          error_type: error.name,
          message: error.message,
        })}\n`,
      );
    }
    res.status(status).json({
      error: {
        type:
          status === 413
            ? "PayloadTooLarge"
            : status === 400
              ? "InvalidJson"
              : "InternalError",
        message:
          status === 413
            ? "Request body exceeds the 1 MB limit."
            : status === 400
              ? "Request body must contain valid JSON."
              : "Request failed.",
      },
    });
  });

  return app;
}

function configuredPort() {
  const rawPort = process.env.PORT || "3000";
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("PORT must be an integer between 1 and 65535.");
  }
  return port;
}

async function startServer() {
  const port = configuredPort();
  const worker = new PythonWorker();
  await worker.start();
  const app = createApp(worker);
  let server;
  try {
    server = await new Promise((resolve, reject) => {
      const listener = app.listen(port, "0.0.0.0", () => {
        resolve(listener);
      });
      listener.once("error", reject);
    });
  } catch (error) {
    await worker.shutdown();
    throw error;
  }
  process.stderr.write(
    `${JSON.stringify({
      level: "info",
      event: "http_server_started",
      port: server.address().port,
    })}\n`,
  );

  let shutdownPromise;
  const shutdown = () => {
    if (shutdownPromise) {
      return shutdownPromise;
    }
    shutdownPromise = new Promise((resolve) => {
      const forced = setTimeout(() => {
        worker.kill();
        server.closeAllConnections();
      }, 30000);
      forced.unref();
      server.close(async (error) => {
        try {
          await worker.shutdown();
          if (error) {
            throw error;
          }
          process.exitCode = 0;
        } catch (shutdownError) {
          process.stderr.write(
            `${JSON.stringify({
              level: "error",
              event: "shutdown_failed",
              message: shutdownError.message,
            })}\n`,
          );
          process.exitCode = 1;
        } finally {
          clearTimeout(forced);
          resolve();
        }
      });
    });
    return shutdownPromise;
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
  return { app, server, worker, shutdown };
}

if (require.main === module) {
  startServer().catch((error) => {
    process.stderr.write(
      `${JSON.stringify({
        level: "error",
        event: "startup_failed",
        error_type: error.name,
        message: error.message,
      })}\n`,
    );
    process.exitCode = 1;
  });
}

module.exports = { createApp, startServer };
