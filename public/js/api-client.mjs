const CHAT_REQUEST_TIMEOUT_MS = 130_000;
const HEALTH_REQUEST_TIMEOUT_MS = 7_000;

export class ApiError extends Error {
  constructor(message, { status = 0, code = "api_error", retryable = false } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.retryable = retryable;
  }
}

function messageForStatus(status, serverMessage) {
  if (status === 401) {
    return "The API token was rejected. Check the API_TOKEN in your .env file.";
  }
  if (status === 403) {
    return serverMessage || "That target is outside the server's authorized scope.";
  }
  if (status === 503) {
    return serverMessage || "The API or Python worker is unavailable.";
  }
  if (status === 504) {
    return "The request timed out. Check the server logs before retrying.";
  }
  return serverMessage || `The API returned an error (${status}).`;
}

export class ApiClient {
  constructor(fetchImpl = globalThis.fetch) {
    if (typeof fetchImpl !== "function") {
      throw new TypeError("A fetch implementation is required.");
    }
    this.fetchImpl = fetchImpl.bind(globalThis);
  }

  async getHealth() {
    const data = await this.#request("/health", {
      timeoutMs: HEALTH_REQUEST_TIMEOUT_MS,
    });
    if (data.status !== "ok" || data.worker !== "ready") {
      throw new ApiError("The API or Python worker is not ready.", {
        status: 503,
        code: "service_unavailable",
        retryable: true,
      });
    }
    return data;
  }

  sendChat({ message, token, context }) {
    if (typeof message !== "string" || !message.trim()) {
      throw new TypeError("A chat message is required.");
    }
    if (typeof token !== "string" || !token.trim()) {
      throw new ApiError("Enter the API token before sending a message.", {
        code: "missing_token",
      });
    }

    return this.#request("/api/chat", {
      method: "POST",
      token,
      body: {
        message,
        ...(context ? { context } : {}),
      },
      timeoutMs: CHAT_REQUEST_TIMEOUT_MS,
    });
  }

  async #request(url, { method = "GET", token, body, timeoutMs }) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    const headers = { Accept: "application/json" };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    let response;
    let data;
    try {
      response = await this.fetchImpl(url, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      try {
        data = await response.json();
      } catch {
        throw new ApiError("The server returned an invalid response.", {
          status: response.status,
          code: "invalid_response",
          retryable: response.status >= 500,
        });
      }
    } catch (error) {
      if (error instanceof ApiError) {
        throw error;
      }
      if (controller.signal.aborted) {
        throw new ApiError(
          "The request timed out. Check the server logs, then retry.",
          {
            code: "timeout",
            retryable: true,
          },
        );
      }
      throw new ApiError(
        "Could not reach the API. Check that the app is running, then retry.",
        {
          code: "network_error",
          retryable: true,
        },
      );
    } finally {
      clearTimeout(timeout);
    }

    if (!response.ok) {
      const serverMessage = data?.error?.message;
      throw new ApiError(messageForStatus(response.status, serverMessage), {
        status: response.status,
        code: data?.error?.type || "api_error",
        retryable: response.status >= 500,
      });
    }
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new ApiError("The server returned an unexpected response.", {
        status: response.status,
        code: "invalid_response",
      });
    }
    return data;
  }
}
