const AGENT_LABELS = {
  nvd_api_agent: "NVD lookup",
  dns_intelligence: "DNS intelligence",
  port_service_analysis: "Port and service analysis",
  tls_security: "TLS security",
  network_diagnostics: "Network diagnostics",
  network_discovery: "Network discovery",
};

const ROUTE_LABELS = {
  network_assessment: "Network assessment",
  nvd_lookup: "NVD lookup",
  follow_up: "Follow-up",
  clarification: "Clarification",
  conversation: "Conversation",
};

const WELCOME_MESSAGE =
  "I can look up CVEs or route checks to DNS, ports and services, TLS, diagnostics, " +
  "or network discovery. Describe the task; if a target is missing, I will ask for it.";

function createElement(document, tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined && text !== null) {
    element.textContent = String(text);
  }
  if (className) {
    element.className = className;
  }
  return element;
}

function safeHttpsUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
}

function addNvdReport(document, message, report) {
  const vulnerabilities = Array.isArray(report?.vulnerabilities)
    ? report.vulnerabilities
    : [];
  message.append(createElement(document, "h3", `NVD results (${vulnerabilities.length})`));
  if (!vulnerabilities.length) {
    message.append(
      createElement(document, "p", "No vulnerabilities matched the query."),
    );
    return;
  }

  for (const vulnerability of vulnerabilities) {
    const finding = createElement(document, "section", undefined, "finding");
    const cvss =
      vulnerability.cvss && typeof vulnerability.cvss === "object"
        ? vulnerability.cvss
        : {};
    finding.append(
      createElement(
        document,
        "h4",
        vulnerability.cve_id || "Vulnerability",
      ),
    );
    const cvssLabel = cvss.score === null || cvss.score === undefined
      ? cvss.severity || "Unknown severity"
      : `${cvss.severity || "Unknown severity"} | CVSS ${cvss.score}`;
    finding.append(createElement(document, "p", cvssLabel, "finding-meta"));
    finding.append(
      createElement(
        document,
        "p",
        vulnerability.description || "No description provided.",
      ),
    );
    if (vulnerability.published) {
      finding.append(
        createElement(document, "p", `Published: ${vulnerability.published}`, "finding-meta"),
      );
    }

    const references = Array.isArray(vulnerability.references)
      ? vulnerability.references.slice(0, 3)
      : [];
    const links = references
      .map((reference) => safeHttpsUrl(reference))
      .filter(Boolean);
    if (links.length) {
      const list = createElement(document, "ul");
      for (const href of links) {
        const item = createElement(document, "li");
        const link = createElement(document, "a", href);
        link.href = href;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        item.append(link);
        list.append(item);
      }
      finding.append(list);
    }
    message.append(finding);
  }
}

function addAssessmentReport(document, message, report) {
  const assessment =
    report?.assessment && typeof report.assessment === "object"
      ? report.assessment
      : {};
  message.append(
    createElement(
      document,
      "p",
      assessment.summary || "Assessment completed.",
      "report-summary",
    ),
  );
  if (assessment.partial_results) {
    message.append(
      createElement(
        document,
        "p",
        "Some specialist checks failed; this report may be partial.",
        "report-warning",
      ),
    );
  }

  const findings = Array.isArray(assessment.findings) ? assessment.findings : [];
  message.append(createElement(document, "h3", `Findings (${findings.length})`));
  if (!findings.length) {
    message.append(
      createElement(document, "p", "No findings were reported by the orchestrator."),
    );
  }
  for (const findingData of findings) {
    const finding = createElement(document, "section", undefined, "finding");
    finding.append(
      createElement(
        document,
        "h4",
        `${findingData.finding_id || "Finding"}: ${findingData.severity || "Unknown severity"}`,
      ),
    );
    finding.append(
      createElement(
        document,
        "p",
        findingData.observation || "No observation provided.",
      ),
    );
    const metadata = [
      findingData.evidence_source && `Source: ${findingData.evidence_source}`,
      findingData.confidence && `Confidence: ${findingData.confidence}`,
      findingData.cvss_score !== null &&
        findingData.cvss_score !== undefined &&
        `CVSS: ${findingData.cvss_score}`,
      Array.isArray(findingData.related_cve_ids) &&
        findingData.related_cve_ids.length > 0 &&
        `Related CVEs: ${findingData.related_cve_ids.join(", ")}`,
    ].filter(Boolean);
    if (metadata.length) {
      finding.append(
        createElement(document, "p", metadata.join(" | "), "finding-meta"),
      );
    }
    if (findingData.recommended_remediation) {
      finding.append(
        createElement(
          document,
          "p",
          `Recommended next step: ${findingData.recommended_remediation}`,
        ),
      );
    }
    message.append(finding);
  }

  if (report?.results && Object.keys(report.results).length > 0) {
    const details = createElement(document, "details", undefined, "technical-details");
    details.append(createElement(document, "summary", "Technical results by specialist"));
    details.append(
      createElement(
        document,
        "pre",
        JSON.stringify(report.results, null, 2),
      ),
    );
    message.append(details);
  }
}

export function createChatView(document = globalThis.document) {
  const elements = {
    token: document.querySelector("#api-token"),
    health: document.querySelector("#health-status"),
    refreshHealth: document.querySelector("#refresh-health"),
    messages: document.querySelector("#chat-messages"),
    loading: document.querySelector("#loading-status"),
    error: document.querySelector("#request-error"),
    errorMessage: document.querySelector("#request-error-message"),
    retry: document.querySelector("#retry-request"),
    form: document.querySelector("#chat-form"),
    input: document.querySelector("#chat-input"),
    send: document.querySelector("#send-button"),
    clear: document.querySelector("#clear-chat"),
    clearDialog: document.querySelector("#clear-dialog"),
  };
  if (Object.values(elements).some((element) => !element)) {
    throw new Error("Chat page is missing a required element.");
  }

  function appendMessage(role, text, route, agents) {
    const message = createElement(
      document,
      "article",
      undefined,
      `message message-${role}`,
    );
    message.append(
      createElement(
        document,
        "p",
        role === "user" ? "You" : "Assistant",
        "message-label",
      ),
    );

    if (route) {
      message.append(
        createElement(
          document,
          "p",
          `Route: ${ROUTE_LABELS[route] || "Assistant"}`,
          "message-meta",
        ),
      );
    }
    if (Array.isArray(agents) && agents.length > 0) {
      const tags = createElement(document, "div", undefined, "message-tags");
      for (const agent of agents) {
        tags.append(
          createElement(
            document,
            "span",
            AGENT_LABELS[agent] || "Agent",
            "agent-tag",
          ),
        );
      }
      message.append(tags);
    }
    if (text) {
      message.append(createElement(document, "p", text, "message-copy"));
    }
    elements.messages.append(message);
    message.scrollIntoView({ block: "nearest" });
    return message;
  }

  return {
    get token() {
      return elements.token.value;
    },
    get message() {
      return elements.input.value;
    },

    bind({ onSend, onRefreshHealth, onRetry, onClear, onInput }) {
      elements.form.addEventListener("submit", (event) => {
        event.preventDefault();
        onSend(elements.input.value.trim());
      });
      elements.input.addEventListener("input", onInput);
      elements.input.addEventListener("keydown", (event) => {
        if (event.key === "Enter" && !event.shiftKey) {
          event.preventDefault();
          elements.form.requestSubmit();
        }
      });
      elements.refreshHealth.addEventListener("click", onRefreshHealth);
      elements.retry.addEventListener("click", onRetry);
      elements.clear.addEventListener("click", () => {
        if (!elements.clear.disabled) {
          elements.clearDialog.showModal();
        }
      });
      elements.clearDialog.addEventListener("close", () => {
        if (elements.clearDialog.returnValue === "clear") {
          onClear();
        }
      });
    },

    appendUserMessage(text) {
      appendMessage("user", text);
    },

    appendResponse(data) {
      const message = appendMessage(
        "assistant",
        typeof data.reply === "string" ? data.reply : "The request completed.",
        data.route,
        data.agents,
      );
      if (data.route === "nvd_lookup" && data.report) {
        addNvdReport(document, message, data.report);
      } else if (data.route === "network_assessment" && data.report) {
        addAssessmentReport(document, message, data.report);
      }
    },

    appendError(message) {
      appendMessage("assistant", message);
    },

    showError(message, canRetry) {
      elements.errorMessage.textContent = message;
      elements.retry.hidden = !canRetry;
      elements.error.hidden = false;
    },

    clearError() {
      elements.error.hidden = true;
      elements.errorMessage.textContent = "";
      elements.retry.hidden = true;
    },

    setHealth(state, message) {
      elements.health.dataset.state = state;
      elements.health.textContent = message;
      elements.refreshHealth.disabled = state === "checking";
    },

    setBusy(isBusy) {
      elements.input.disabled = isBusy;
      elements.send.disabled = isBusy;
      elements.clear.disabled = isBusy;
      elements.token.disabled = isBusy;
      elements.retry.disabled = isBusy;
      elements.loading.hidden = !isBusy;
    },

    setInputPrompt(placeholder) {
      elements.input.placeholder = placeholder;
    },

    setRetryEnabled(enabled) {
      elements.retry.disabled = !enabled;
    },

    setInputError(message) {
      elements.input.setAttribute("aria-invalid", message ? "true" : "false");
      if (message) {
        elements.input.setCustomValidity(message);
      } else {
        elements.input.setCustomValidity("");
      }
    },

    showEmptyConversation() {
      elements.messages.replaceChildren();
      appendMessage("assistant", WELCOME_MESSAGE);
      elements.input.focus();
    },

    clearInput() {
      elements.input.value = "";
    },

    focusInput() {
      elements.input.focus();
    },

    focusToken() {
      elements.token.focus();
    },
  };
}
