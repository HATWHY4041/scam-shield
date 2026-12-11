// The actions Scam Shield shares with other agent sites, through its action bridge.
// The build names this file in bridge/agent-manifest.json. When another site's agent
// calls Scam Shield's network, the bridge loads this module in a hidden frame on Scam
// Shield's origin, which has no page. Only names in the manifest's "actions.agentTools"
// reach a partner's agents.
//
// All three are pure reads: they check only the text the caller sends, read no page and
// no visitor data, and change nothing. That is why they are shared with every site.
import { ShieldEngine } from "../js/shield-engine.js";
import { SiteData } from "../js/site-data.js";

/**
 * Shares Scam Shield's checks with any agent website.
 */
class BridgeActions {
  /**
   * Every site on the web. These reads return only the result of Scam Shield's public
   * rules on the text the caller sends, so they share nothing private.
   */
  static EVERY_SITE = ["*"];

  /**
   * Register the shared reads.
   *
   * :param actions: The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register(BridgeActions.scanMessageAction());
    actions.register(BridgeActions.inspectLinksAction());
    actions.register(BridgeActions.recoveryStepsAction());
  }

  /**
   * Refuse empty or overlong text, as the page does.
   *
   * :param text: The text.
   * :return: A refusal, or null.
   */
  static refuse(text) {
    const value = String(text ?? "");
    if (!value.trim()) {
      return { ok: false, reason: "There is nothing to check.", field: "text" };
    }
    if (value.length > ShieldEngine.MAX_TEXT) {
      return { ok: false, reason: `Send up to ${ShieldEngine.MAX_TEXT} characters.`, field: "text" };
    }
    return null;
  }

  static scanMessageAction() {
    return {
      name: "scan_message",
      description: "Check a message, link or offer for known scam tricks and check every link in it. Returns level (red, yellow or green), score 0-100, headline, signals (each with label, why and quoted evidence) and links (each with risk and flags). Changes nothing. The level and score are Scam Shield's rules: report them as they are.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: { type: "string", minLength: 1, maxLength: 6000, description: "The exact message, link or offer to check, in full." },
        },
      },
      execute: (args) => BridgeActions.refuse(args.text) || { ok: true, ...ShieldEngine.analyze(args.text) },
    };
  }

  static inspectLinksAction() {
    return {
      name: "inspect_links",
      description: "Take apart every link in a text: host, registered domain, look-alike brand names, short links, free hosts, risky endings, raw IP addresses, hidden @ tricks. It reads the address only and never opens the link. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: { type: "string", minLength: 1, maxLength: 6000, description: "One or more links, or a message that contains them." },
        },
      },
      execute: (args) => {
        const refusal = BridgeActions.refuse(args.text);
        if (refusal) {
          return refusal;
        }
        const links = ShieldEngine.inspectLinks(args.text);
        return links.length
          ? { ok: true, links: links, note: "Scam Shield reads the link's address only. It never opens the link." }
          : { ok: false, reason: "No link was found in that text." };
      },
    };
  }

  static recoveryStepsAction() {
    return {
      name: "get_recovery_steps",
      description: "Get Scam Shield's steps for someone who already fell for a scam, for one situation. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["situation"],
        properties: {
          situation: {
            type: "string",
            enum: Object.keys(SiteData.PLAYBOOK),
            description: "What happened: shared_otp_or_pin, sent_money_bank, sent_crypto, shared_seed_phrase, clicked_link_entered_login, gave_id_details, installed_remote_app.",
          },
        },
      },
      execute: (args) => {
        const entry = SiteData.PLAYBOOK[args.situation];
        return entry
          ? { ok: true, situation: args.situation, title: entry.title, steps: [...entry.steps] }
          : { ok: false, reason: "Unknown situation.", field: "situation" };
      },
    };
  }
}

// The bridge calls the module's registerActions export.
export const registerActions = BridgeActions.registerActions;
