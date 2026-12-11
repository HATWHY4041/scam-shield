// Registers Scam Shield's operations with the agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Each action wraps a method on App.page, the page object js/app.js exports, so the
// agents and the page's own buttons share one set of rules. This module imports
// js/app.js by the same URL index.html loads it from, so both use the same page state.
import { App } from "./js/app.js";
import { SiteData } from "./js/site-data.js";

/** The text argument every checking action takes. */
const TEXT_ARGUMENT = {
  type: "string",
  minLength: 1,
  maxLength: 6000,
  description: "The exact message, link or offer the visitor pasted, copied in full and unchanged.",
};

/**
 * Describes Scam Shield's operations as actions the agents can call.
 */
class SiteActions {
  /**
   * Register every site action with the runtime.
   *
   * :param actions: The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register(SiteActions.readStateAction());
    actions.register(SiteActions.scanMessageAction());
    actions.register(SiteActions.inspectLinksAction());
    actions.register(SiteActions.recoveryStepsAction());
    actions.register(SiteActions.showVerdictAction());
    actions.register(SiteActions.showRecoveryAction());
  }

  static readStateAction() {
    return {
      name: "get_shield_state",
      description: "Read the page: what is in the message box, the verdict card now shown, checks made this visit, the languages offered, the recovery situations, what Scam Shield checks, and its limits and privacy facts. Call it when the visitor refers to 'this', 'the message on the page' or an earlier check, or asks what Scam Shield can do.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.getState(),
    };
  }

  static scanMessageAction() {
    return {
      name: "scan_message",
      description: "Check a message, link or offer for known scam tricks and every link in it, and show the verdict card on the page. Returns level (red, yellow or green), score 0-100, headline, signals (each with label, why and quoted evidence) and links (each with risk and flags). The level and score are Scam Shield's rules: report them as they are. Then call show_verdict to add your explanation in the visitor's language.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: { text: TEXT_ARGUMENT },
      },
      execute: (args) => App.page.scanAndShow(args.text),
    };
  }

  static inspectLinksAction() {
    return {
      name: "inspect_links",
      description: "Take apart every link in a text: host, registered domain, look-alike brand names, short links, free hosts, risky endings, raw IP addresses, hidden @ tricks. It reads the address only and never opens the link. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: { text: { ...TEXT_ARGUMENT, description: "One or more links, or a message that contains them." } },
      },
      execute: (args) => App.page.inspectLinks(args.text),
    };
  }

  static recoveryStepsAction() {
    return {
      name: "get_recovery_steps",
      description: "Get Scam Shield's steps for someone who already fell for a scam, for one situation. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["situation"],
        properties: {
          situation: {
            type: "string",
            enum: Object.keys(SiteData.PLAYBOOK),
            description: "What happened: shared_otp_or_pin, sent_money_bank, sent_crypto, shared_seed_phrase (also wallet connected to a strange site), clicked_link_entered_login, gave_id_details, installed_remote_app.",
          },
        },
      },
      execute: (args) => App.page.recoverySteps(args.situation),
    };
  }

  static showVerdictAction() {
    return {
      name: "show_verdict",
      description: "Add your plain-language explanation and steps, in the visitor's language, to the verdict card for a message you checked with scan_message. The site runs its checks again, so the level and score stay its own. Call it once per checked message, right after scan_message. Returns the verdict shown.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text", "language", "explanation", "steps"],
        properties: {
          text: TEXT_ARGUMENT,
          language: {
            type: "string",
            enum: SiteData.LANGUAGES.map((l) => l.code),
            description: "The visitor's language: en English, pcm Nigerian Pidgin, yo Yoruba, ha Hausa, ig Igbo, fr French.",
          },
          explanation: {
            type: "string",
            maxLength: 1200,
            description: "2 to 4 short sentences in that language: the verdict and the main tricks, from scan_message only.",
          },
          steps: {
            type: "array",
            maxItems: 6,
            description: "2 to 5 short, concrete things to do now, in that language.",
            items: { type: "string", maxLength: 240 },
          },
        },
      },
      execute: (args) => App.page.showVerdict({ ...args, source: "assistant" }),
    };
  }

  static showRecoveryAction() {
    return {
      name: "show_recovery_guide",
      description: "Open the recovery guide for one situation in the page's 'Got scammed?' section, so the visitor can follow it there. Call it only when the visitor says they already paid, shared a code or details, clicked and logged in, or installed an app.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["situation"],
        properties: {
          situation: {
            type: "string",
            enum: Object.keys(SiteData.PLAYBOOK),
            description: "The same situation key as get_recovery_steps.",
          },
        },
      },
      execute: (args) => App.page.showRecovery(args.situation),
    };
  }
}

// The runtime calls the module's registerActions export.
export const registerActions = SiteActions.registerActions;
