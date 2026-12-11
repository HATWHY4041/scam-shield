// Scam Shield page. One page object, App.page, does every operation. The page's own
// buttons and the assistant's site actions (site-actions.js) call the same methods, so
// both follow one set of rules.
import { ShieldEngine } from "./shield-engine.js";
import { SiteData } from "./site-data.js";

/** Limits for what the verdict card accepts from the assistant. */
const LIMITS = {
  explanation: 1200,
  steps: 6,
  step: 240,
  history: 8,
};

/** Default advice for each level, used when the page checks a message on its own. */
const DEFAULT_STEPS = {
  red: [
    "Don't click the link, reply or pay anything.",
    "Never share your PIN, OTP, password, BVN or seed phrase, whoever asks.",
    "If it claims to be your bank or a company, contact them yourself through their official app or the number on your card.",
    "Block the sender and report the message on the app where you got it.",
  ],
  yellow: [
    "Slow down. Don't pay or share any details yet.",
    "Check who sent it through an official channel you find yourself, not one in the message.",
    "Ask someone you trust for a second opinion.",
  ],
  green: [
    "No known scam signs, but no tool can prove a message is safe.",
    "Never share codes or pay an upfront fee, whoever asks.",
  ],
};

/**
 * Builds DOM nodes without HTML strings, so nothing in a pasted message can run as code.
 */
class Dom {
  /**
   * Create an element with a class and text.
   *
   * :param tag: The tag name.
   * :param className: The class, or "".
   * :param text: The text content, or undefined.
   * :return: The element.
   */
  static el(tag, className = "", text = undefined) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  /**
   * Remove every child of an element.
   *
   * :param node: The element.
   */
  static clear(node) {
    node.replaceChildren();
  }
}

/**
 * The page's state and operations.
 */
class ShieldPage {
  constructor() {
    this.version = 0;
    this.latest = null;
    this.history = [];
    this.recovery = null;
    this.language = "en";
  }

  /**
   * Return a plain JSON copy of what the page shows and knows.
   *
   * :return: The page state.
   */
  getState() {
    return {
      version: this.version,
      messageBox: this.input().value,
      language: this.language,
      latestVerdict: this.latest ? this.summary(this.latest) : null,
      checksThisVisit: this.history.map((entry) => ({ ...entry })),
      shownRecoveryGuide: this.recovery,
      languages: SiteData.LANGUAGES.map((l) => ({ ...l })),
      examples: SiteData.EXAMPLES.map((e) => ({ id: e.id, title: e.title })),
      recoverySituations: Object.entries(SiteData.PLAYBOOK).map(([id, entry]) => ({ id: id, title: entry.title })),
      whatIsChecked: ShieldEngine.checks(),
      pageFacts: {
        whatItDoes: this.text("#about-line"),
        limits: this.text("#limits"),
        privacy: this.text("#privacy-line"),
        forAgentSites: this.text("#agents-line"),
      },
    };
  }

  /**
   * Check a message, link or offer without changing the page.
   *
   * :param text: The text to check.
   * :return: The engine's report, or a refusal.
   */
  scan(text) {
    const refusal = ShieldPage.checkText(text);
    if (refusal) {
      return refusal;
    }
    return { ok: true, ...ShieldEngine.analyze(text) };
  }

  /**
   * Check a message and show the verdict card at once, with the page's own English
   * explanation. The assistant then adds its explanation with showVerdict.
   *
   * :param text: The text to check.
   * :return: The engine's report and the new version, or a refusal.
   */
  scanAndShow(text) {
    const shown = this.showVerdict({ text: text, language: "en", source: "assistant-scan" });
    if (!shown.ok) {
      return shown;
    }
    return { ok: true, version: shown.version, cardShownOnPage: true, ...ShieldEngine.analyze(text) };
  }

  /**
   * Check only the links in a text, without changing the page.
   *
   * :param text: Text with one or more links.
   * :return: The links and their warning signs, or a refusal.
   */
  inspectLinks(text) {
    const refusal = ShieldPage.checkText(text);
    if (refusal) {
      return refusal;
    }
    const links = ShieldEngine.inspectLinks(text);
    if (!links.length) {
      return { ok: false, reason: "No link was found in that text. Paste the full link, such as example.com/login." };
    }
    return { ok: true, links: links, note: "Scam Shield reads the link's address only. It never opens the link." };
  }

  /**
   * Return the recovery steps for one situation.
   *
   * :param situation: A key of SiteData.PLAYBOOK.
   * :return: The title and steps, or a refusal.
   */
  recoverySteps(situation) {
    const entry = SiteData.PLAYBOOK[situation];
    if (!entry) {
      return { ok: false, reason: `Unknown situation. Use one of: ${Object.keys(SiteData.PLAYBOOK).join(", ")}.`, field: "situation" };
    }
    return { ok: true, situation: situation, title: entry.title, steps: [...entry.steps] };
  }

  /**
   * Check a message and show the verdict card, with an optional plain-language
   * explanation and steps from the assistant. The level, score and signs always come
   * from the engine, never from the caller.
   *
   * :param args: text, and optional language, explanation and steps.
   * :return: The verdict summary and the new version, or a refusal.
   */
  showVerdict(args) {
    const text = args.text;
    const refusal = ShieldPage.checkText(text);
    if (refusal) {
      return refusal;
    }
    const language = args.language || "en";
    if (!SiteData.LANGUAGES.some((l) => l.code === language)) {
      return { ok: false, reason: "That language is not offered.", field: "language" };
    }
    const explanation = String(args.explanation || "").trim();
    if (explanation.length > LIMITS.explanation) {
      return { ok: false, reason: `Keep the explanation under ${LIMITS.explanation} characters.`, field: "explanation" };
    }
    const steps = (args.steps || []).map((s) => String(s).trim()).filter(Boolean);
    if (steps.length > LIMITS.steps || steps.some((s) => s.length > LIMITS.step)) {
      return { ok: false, reason: `Give at most ${LIMITS.steps} steps of up to ${LIMITS.step} characters each.`, field: "steps" };
    }
    const report = ShieldEngine.analyze(text);
    const previous = this.latest;
    this.latest = {
      text: String(text),
      report: report,
      language: language,
      explanation: explanation || ShieldPage.defaultExplanation(report),
      steps: steps.length ? steps : [...DEFAULT_STEPS[report.level]],
      source: args.source || "assistant",
      checkedAt: new Date().toISOString(),
    };
    this.language = language;
    this.input().value = String(text);
    this.version += 1;
    const sameCheck = previous && previous.text === String(text) && previous.source === "assistant-scan";
    if (sameCheck) {
      this.history.shift();
    }
    this.history.unshift({
      level: report.level,
      score: report.score,
      headline: report.headline,
      preview: String(text).replace(/\s+/g, " ").trim().slice(0, 70),
      by: this.latest.source === "page" ? "Page check" : "Agents",
    });
    this.history = this.history.slice(0, LIMITS.history);
    this.render();
    return { ok: true, version: this.version, verdict: this.summary(this.latest) };
  }

  /**
   * Show the recovery guide for one situation on the page.
   *
   * :param situation: A key of SiteData.PLAYBOOK.
   * :return: The guide shown, or a refusal.
   */
  showRecovery(situation) {
    const result = this.recoverySteps(situation);
    if (!result.ok) {
      return result;
    }
    this.recovery = situation;
    this.version += 1;
    this.renderRecovery();
    return { ...result, version: this.version, shownOnPage: true };
  }

  /**
   * Clear the message box and the verdict.
   *
   * :return: The new version.
   */
  clear() {
    this.latest = null;
    this.input().value = "";
    this.version += 1;
    this.render();
    return { ok: true, version: this.version };
  }

  /**
   * Refuse empty or overlong text.
   *
   * :param text: The text.
   * :return: A refusal, or null when the text is fine.
   */
  static checkText(text) {
    const value = String(text ?? "");
    if (!value.trim()) {
      return { ok: false, reason: "There is nothing to check. Paste the message, link or offer first.", field: "text" };
    }
    if (value.length > ShieldEngine.MAX_TEXT) {
      return { ok: false, reason: `That is too long. Paste up to ${ShieldEngine.MAX_TEXT} characters.`, field: "text" };
    }
    return null;
  }

  /**
   * The page's own explanation, in English, built from the engine's findings.
   *
   * :param report: The engine's report.
   * :return: A short explanation.
   */
  static defaultExplanation(report) {
    const tricks = report.signals.map((s) => s.category.toLowerCase());
    const risky = report.links.filter((l) => l.risk === "high" || l.risk === "medium").length;
    if (report.level === "green") {
      return "We didn't find any of the usual scam tricks in this message or its links. That's a good sign, but it is not proof. Stay alert if it later asks for money or codes.";
    }
    const parts = [];
    if (tricks.length) {
      parts.push(`This message uses ${tricks.length === 1 ? "a trick" : `${tricks.length} tricks`} scammers rely on: ${tricks.join(", ")}.`);
    }
    if (risky) {
      parts.push(`${risky === 1 ? "Its link has" : `${risky} of its links have`} warning signs.`);
    }
    parts.push(report.level === "red" ? "Treat it as a scam." : "Check it carefully before you do anything.");
    return parts.join(" ");
  }

  /**
   * The verdict as plain JSON for the state and the assistant.
   *
   * :param entry: The latest verdict.
   * :return: Its summary.
   */
  summary(entry) {
    return {
      level: entry.report.level,
      score: entry.report.score,
      headline: entry.report.headline,
      signs: entry.report.signals.map((s) => s.label),
      links: entry.report.links.map((l) => ({ link: l.link, risk: l.risk, signs: l.flags.map((f) => f.label) })),
      language: entry.language,
      explanation: entry.explanation,
      steps: [...entry.steps],
      shownBy: entry.source,
      checkedAt: entry.checkedAt,
    };
  }

  /** The message box. */
  input() {
    return document.querySelector("#message-input");
  }

  /**
   * The trimmed text of an element, or "".
   *
   * :param selector: A CSS selector.
   * :return: Its text.
   */
  text(selector) {
    return (document.querySelector(selector)?.textContent || "").replace(/\s+/g, " ").trim();
  }

  /** Draw the verdict card and the history. */
  render() {
    const card = document.querySelector("#verdict");
    const body = document.querySelector("#verdict-body");
    Dom.clear(body);
    if (!this.latest) {
      card.hidden = true;
      this.renderHistory();
      return;
    }
    const { report, explanation, steps, text, language, source } = this.latest;
    card.hidden = false;
    card.setAttribute("data-level", report.level);

    const top = Dom.el("div", "verdict-top");
    const badge = Dom.el("div", `badge badge-${report.level}`);
    badge.append(Dom.el("span", "badge-dot"), Dom.el("span", "", { red: "RED", yellow: "YELLOW", green: "GREEN" }[report.level]));
    const headWrap = Dom.el("div", "verdict-head");
    headWrap.append(Dom.el("h3", "", report.headline));
    const meter = Dom.el("div", "meter");
    meter.setAttribute("role", "img");
    meter.setAttribute("aria-label", `Risk score ${report.score} out of 100`);
    const fill = Dom.el("div", "meter-fill");
    fill.setAttribute("style", `width: ${Math.max(report.score, 3)}%`);
    meter.append(fill);
    const scoreLine = Dom.el("p", "score-line", `Risk score ${report.score}/100`);
    headWrap.append(meter, scoreLine);
    top.append(badge, headWrap);
    body.append(top);

    const talk = Dom.el("div", "plain-talk");
    const langName = SiteData.LANGUAGES.find((l) => l.code === language)?.name || "English";
    talk.append(Dom.el("p", "eyebrow", source === "assistant" ? `In plain words · ${langName} · written by the agents` : "In plain words"));
    talk.append(Dom.el("p", "plain-text", explanation));
    body.append(talk);

    if (report.signals.length) {
      const signs = Dom.el("div", "signs");
      signs.append(Dom.el("h4", "", "Tricks we spotted"));
      const list = Dom.el("ul", "sign-list");
      for (const signal of report.signals) {
        const item = Dom.el("li", signal.critical ? "sign critical" : "sign");
        item.append(Dom.el("strong", "", signal.label));
        item.append(Dom.el("span", "sign-why", signal.why));
        const quotes = Dom.el("span", "sign-quotes");
        for (const ev of signal.evidence) {
          quotes.append(Dom.el("q", "", ev.quote));
        }
        item.append(quotes);
        list.append(item);
      }
      signs.append(list);
      body.append(signs);
    }

    if (report.links.length) {
      const linkBox = Dom.el("div", "links");
      linkBox.append(Dom.el("h4", "", "Links in the message"));
      const list = Dom.el("ul", "link-list");
      for (const link of report.links) {
        const item = Dom.el("li", `link link-${link.risk}`);
        const head = Dom.el("div", "link-head");
        head.append(Dom.el("code", "", link.link), Dom.el("span", `pill pill-${link.risk}`, `${link.risk === "none" ? "no" : link.risk} risk`));
        item.append(head);
        if (link.knownBrand) {
          item.append(Dom.el("p", "link-ok", link.knownBrand));
        }
        for (const flag of link.flags) {
          item.append(Dom.el("p", "link-flag", `• ${flag.label}`));
        }
        list.append(item);
      }
      linkBox.append(list);
      body.append(linkBox);
    }

    const marked = Dom.el("div", "marked");
    marked.append(Dom.el("h4", "", "Where we found them"));
    marked.append(ShieldPage.highlight(text, report));
    body.append(marked);

    const todo = Dom.el("div", "todo");
    todo.append(Dom.el("h4", "", "What to do now"));
    const ol = Dom.el("ol");
    for (const step of steps) {
      ol.append(Dom.el("li", "", step));
    }
    todo.append(ol);
    body.append(todo);
    body.append(Dom.el("p", "fine", `${report.note} Rules version ${report.rulesVersion}.`));
    this.renderHistory();
  }

  /**
   * The message with each piece of evidence marked.
   *
   * :param text: The message.
   * :param report: The engine's report.
   * :return: A paragraph element.
   */
  static highlight(text, report) {
    const shown = String(text).slice(0, ShieldEngine.MAX_TEXT);
    const ranges = report.signals.flatMap((s) => s.evidence.map((e) => ({ start: e.start, end: e.end, kind: "" })));
    for (const link of report.links) {
      const start = shown.indexOf(link.link);
      if (start >= 0 && link.risk !== "none") {
        ranges.push({ start: start, end: start + link.link.length, kind: "mark-link" });
      }
    }
    ranges.sort((a, b) => a.start - b.start);
    const paragraph = Dom.el("p", "marked-text");
    let at = 0;
    for (const range of ranges) {
      if (range.start < at) {
        continue;
      }
      paragraph.append(Dom.el("span", "", shown.slice(at, range.start)));
      paragraph.append(Dom.el("mark", range.kind, shown.slice(range.start, range.end)));
      at = range.end;
    }
    paragraph.append(Dom.el("span", "", shown.slice(at)));
    return paragraph;
  }

  /** Draw the list of checks made in this visit. */
  renderHistory() {
    const list = document.querySelector("#history-list");
    const empty = document.querySelector("#history-empty");
    Dom.clear(list);
    empty.hidden = this.history.length > 0;
    for (const entry of this.history) {
      const item = Dom.el("li", `history-item`);
      item.append(Dom.el("span", `dot dot-${entry.level}`));
      const words = Dom.el("span", "history-words");
      words.append(Dom.el("strong", "", entry.headline), Dom.el("span", "", `“${entry.preview}”`));
      item.append(words, Dom.el("span", "history-by", entry.by));
      list.append(item);
    }
  }

  /** Draw the recovery guide that is shown, if any. */
  renderRecovery() {
    const box = document.querySelector("#recovery-steps");
    Dom.clear(box);
    for (const button of document.querySelectorAll("[data-situation]")) {
      button.setAttribute("aria-pressed", String(button.getAttribute("data-situation") === this.recovery));
    }
    if (!this.recovery) {
      box.hidden = true;
      return;
    }
    const entry = SiteData.PLAYBOOK[this.recovery];
    box.hidden = false;
    box.append(Dom.el("h3", "", entry.title));
    const ol = Dom.el("ol");
    for (const step of entry.steps) {
      ol.append(Dom.el("li", "", step));
    }
    box.append(ol);
  }
}

/**
 * Starts the page and wires its own buttons to the page object.
 */
export class App {
  static page = null;

  /** Create the page object and connect the page's controls. */
  static start() {
    App.page = new ShieldPage();
    const form = document.querySelector("#check-form");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const result = App.page.showVerdict({ text: App.page.input().value, source: "page" });
      const status = document.querySelector("#check-status");
      status.textContent = result.ok ? `Checked: ${result.verdict.headline}.` : result.reason;
      if (result.ok) {
        document.querySelector("#verdict").scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
    document.querySelector("#clear-button").addEventListener("click", () => {
      App.page.clear();
      App.page.input().focus();
    });
    const chips = document.querySelector("#example-chips");
    for (const example of SiteData.EXAMPLES) {
      const chip = Dom.el("button", "chip", example.title);
      chip.type = "button";
      chip.addEventListener("click", () => {
        App.page.input().value = example.text;
        App.page.input().focus();
      });
      chips.append(chip);
    }
    const situations = document.querySelector("#situations");
    for (const [id, entry] of Object.entries(SiteData.PLAYBOOK)) {
      const button = Dom.el("button", "situation", entry.title);
      button.type = "button";
      button.setAttribute("data-situation", id);
      button.setAttribute("aria-pressed", "false");
      button.addEventListener("click", () => App.page.showRecovery(id));
      situations.append(button);
    }
    App.page.render();
  }
}

// Start at once. Module scripts run after the page is parsed, and the Node tests load
// this module after giving it a stand-in document.
if (typeof document !== "undefined") {
  App.start();
}
