import { ApiClient, ApiError } from "./api-client.mjs";
import { ConversationState } from "./conversation-state.mjs";
import { createChatView } from "./chat-view.mjs";

const api = new ApiClient();
const conversation = new ConversationState();
const view = createChatView();
let activeRequest = false;
let healthCheckRunning = false;
let lastRequest = null;

async function refreshHealth() {
  if (healthCheckRunning) {
    return;
  }
  healthCheckRunning = true;
  view.setHealth("checking", "Checking service status...");
  try {
    await api.getHealth();
    view.setHealth("ready", "API and Python worker are ready");
  } catch (error) {
    view.setHealth("error", error.message);
  } finally {
    healthCheckRunning = false;
  }
}

async function submitMessage(message, retry = false) {
  if (activeRequest) {
    return;
  }

  const submittedMessage = retry ? lastRequest?.message : message;
  if (!submittedMessage) {
    view.setInputError("Enter a message before sending.");
    view.showError("Enter a message before sending.", false);
    view.focusInput();
    return;
  }

  const token = view.token.trim();
  if (!token) {
    view.showError("Enter the API token from .env before sending a message.", false);
    view.focusToken();
    return;
  }

  view.clearError();
  view.setInputError("");
  if (!retry) {
    lastRequest = {
      message: submittedMessage,
      context: conversation.requestContext,
    };
    view.appendUserMessage(submittedMessage);
    view.clearInput();
  }

  activeRequest = true;
  view.setBusy(true);
  try {
    const data = await api.sendChat({
      message: lastRequest.message,
      token,
      context: lastRequest.context,
    });
    conversation.update(data);
    view.setInputPrompt(conversation.inputPlaceholder);
    view.appendResponse(data);
    lastRequest = null;
  } catch (error) {
    const canRetry =
      error instanceof ApiError && (error.retryable || error.status === 401);
    view.showError(error.message, canRetry);
  } finally {
    activeRequest = false;
    view.setBusy(false);
    view.focusInput();
  }
}

function clearConversation() {
  conversation.clear();
  lastRequest = null;
  view.clearError();
  view.setInputError("");
  view.setInputPrompt(conversation.inputPlaceholder);
  view.showEmptyConversation();
}

view.bind({
  onSend: (message) => submitMessage(message),
  onRefreshHealth: refreshHealth,
  onRetry: () => submitMessage("", true),
  onClear: clearConversation,
  onInput: () => {
    view.setInputError("");
  },
});

view.setInputPrompt(conversation.inputPlaceholder);
refreshHealth();
