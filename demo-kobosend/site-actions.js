// Registers KoboSend's operations with the agent runtime. Each wraps a method on
// App.page, the page object js/app.js exports, which the page's own buttons use too.
import { App } from "./js/app.js";

class SiteActions {
  static registerActions(actions) {
    actions.register({
      name: "get_inbox",
      description: "Read the demo balance and every payment request: id, sender, amount, the request's note, status, and any Scam Shield result already shown on it. Call it before answering about requests.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.getState(),
    });
    actions.register({
      name: "show_scam_check",
      description: "Show Scam Shield's answer on one request's card: the level and score exactly as Scam Shield gave them, and a one-sentence summary. Call it after Scam Shield answers about that request. Never call it with a level Scam Shield did not give.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id", "level", "summary"],
        properties: {
          id: { type: "string", enum: App.page.requests.map((r) => r.id), description: "The request id from website_get_inbox." },
          level: { type: "string", enum: ["red", "yellow", "green"], description: "The level Scam Shield gave." },
          score: { type: "integer", minimum: 0, maximum: 100, description: "The score Scam Shield gave, if it gave one." },
          summary: { type: "string", maxLength: 300, description: "One short sentence: Scam Shield's main reasons." },
        },
      },
      execute: (args) => App.page.recordCheck(args),
    });
  }
}

export const registerActions = SiteActions.registerActions;
