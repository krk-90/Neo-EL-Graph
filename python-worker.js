const { spawn } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const path = require("node:path");

class PythonWorkerError extends Error {
  constructor(type, message) {
    super(message);
    this.name = "PythonWorkerError";
    this.type = type;
  }
}

class PythonWorker {
  constructor(options = {}) {
    this.executable =
      options.executable || process.env.PYTHON_EXECUTABLE || "python";
    this.workerPath =
      options.workerPath || path.join(__dirname, "agent", "worker.py");
    this.requestTimeoutMs =
      options.requestTimeoutMs ||
      Number(process.env.PYTHON_REQUEST_TIMEOUT_MS) ||
      120000;
    this.startupTimeoutMs = options.startupTimeoutMs || 30000;
    this.pending = new Map();
    this.stdoutBuffer = "";
    this.started = false;
    this.exited = false;
    this.closing = false;
    this.startPromise = null;
    this.exitPromise = null;
  }

  start() {
    if (this.startPromise) {
      return this.startPromise;
    }

    this.child = spawn(this.executable, ["-u", this.workerPath], {
      cwd: __dirname,
      env: { ...process.env, PYTHONUNBUFFERED: "1" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child.stderr.pipe(process.stderr);

    this.startPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new PythonWorkerError("StartupTimeout", "Python worker did not become ready."));
        this.child.kill();
      }, this.startupTimeoutMs);
      timer.unref();
      this.startResolve = () => {
        clearTimeout(timer);
        this.started = true;
        resolve();
      };
      this.startReject = (error) => {
        clearTimeout(timer);
        reject(error);
      };
    });

    this.exitPromise = new Promise((resolve) => {
      this.child.once("exit", (code, signal) => {
        const wasStarted = this.started;
        this.exited = true;
        this.started = false;
        const error = new PythonWorkerError(
          "WorkerExited",
          `Python worker exited (code=${code}, signal=${signal}).`,
        );
        this._rejectPending(error);
        if (!wasStarted) {
          this.startReject(error);
        }
        resolve({ code, signal });
      });
    });

    this.child.on("error", (error) => {
      const workerError = new PythonWorkerError(
        "WorkerStartError",
        `Could not start Python worker: ${error.message}`,
      );
      this._rejectPending(workerError);
      if (!this.started) {
        this.startReject(workerError);
      }
    });
    this.child.stdout.on("data", (chunk) => this._handleStdout(chunk));
    this.child.stdin.on("error", (error) => {
      this._rejectPending(
        new PythonWorkerError("WorkerStdinError", error.message),
      );
    });

    return this.startPromise;
  }

  _handleStdout(chunk) {
    this.stdoutBuffer += chunk.toString("utf8");
    let newline;
    while ((newline = this.stdoutBuffer.indexOf("\n")) !== -1) {
      const line = this.stdoutBuffer.slice(0, newline);
      this.stdoutBuffer = this.stdoutBuffer.slice(newline + 1);
      if (!line.trim()) {
        continue;
      }
      let message;
      try {
        message = JSON.parse(line);
      } catch (error) {
        this._log("worker_protocol_error", { message: error.message });
        continue;
      }
      if (message.type === "ready") {
        this.startResolve();
        continue;
      }
      const pending = this.pending.get(message.id);
      if (!pending) {
        this._log("worker_unmatched_response", { request_id: message.id });
        continue;
      }
      clearTimeout(pending.timer);
      this.pending.delete(message.id);
      if (message.ok) {
        pending.resolve(message.result);
      } else {
        pending.reject(
          new PythonWorkerError(
            message.error?.type || "WorkerRequestError",
            message.error?.message || "Python worker request failed.",
          ),
        );
      }
    }
  }

  _log(event, fields = {}) {
    process.stderr.write(
      `${JSON.stringify({ level: "error", event, ...fields })}\n`,
    );
  }

  _rejectPending(error) {
    for (const [id, pending] of this.pending) {
      clearTimeout(pending.timer);
      pending.reject(error);
      this.pending.delete(id);
    }
  }

  request(type, payload = {}, timeoutMs = this.requestTimeoutMs) {
    if (!this.started || this.exited || this.closing) {
      return Promise.reject(
        new PythonWorkerError("WorkerUnavailable", "Python worker is not available."),
      );
    }
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new PythonWorkerError("WorkerTimeout", "Python worker request timed out."));
      }, timeoutMs);
      timer.unref();
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(
        `${JSON.stringify({ id, type, payload })}\n`,
        (error) => {
          if (!error) {
            return;
          }
          const pending = this.pending.get(id);
          if (pending) {
            clearTimeout(pending.timer);
            this.pending.delete(id);
            pending.reject(
              new PythonWorkerError("WorkerStdinError", error.message),
            );
          }
        },
      );
    });
  }

  async shutdown() {
    if (!this.child || this.exited) {
      return;
    }
    if (!this.started) {
      this.child.kill();
      await this.exitPromise;
      return;
    }
    try {
      await this.request("shutdown", {});
      this.closing = true;
      this.child.stdin.end();
      await this.exitPromise;
    } catch (error) {
      this.closing = true;
      this.child.kill();
      await this.exitPromise;
      throw error;
    }
  }

  kill() {
    if (this.child && !this.exited) {
      this.closing = true;
      this.child.kill();
    }
  }
}

module.exports = { PythonWorker, PythonWorkerError };
