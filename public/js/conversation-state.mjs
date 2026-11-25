const DEFAULT_PLACEHOLDER = "Ask about a CVE or describe an authorized network check.";

export class ConversationState {
  #context = null;

  get requestContext() {
    return this.#context ? structuredClone(this.#context) : undefined;
  }

  get inputPlaceholder() {
    const awaiting = this.#context?.pending?.awaiting;
    if (awaiting === "target_range") {
      return "Reply with an authorized CIDR range, or say 'cancel'.";
    }
    if (awaiting === "target") {
      return "Reply with one authorized hostname or IP, or say 'cancel'.";
    }
    return DEFAULT_PLACEHOLDER;
  }

  update(response) {
    const context = response?.context;
    this.#context =
      context && typeof context === "object" && !Array.isArray(context)
        ? context
        : null;
  }

  clear() {
    this.#context = null;
  }
}
