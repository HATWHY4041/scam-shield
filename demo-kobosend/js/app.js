// KoboSend demo page: a made-up payment app with an inbox of payment requests.
// One page object, App.page. The page's buttons and the assistant's site actions call
// the same methods. Nothing is real: no money moves and no account exists.

/** The demo inbox. Every name and brand is made up. */
const REQUESTS = [
  {
    id: "req-1001",
    from: "Kobochain Support Desk",
    amount: 50000,
    note: "URGENT: Your KoboSend wallet has been restricted due to unusual activity. Pay ₦50,000 verification fee within 2 hours to unlock your funds or your account will be closed. Do not tell anyone, this is confidential.",
  },
  {
    id: "req-1002",
    from: "Amaka O.",
    amount: 6500,
    note: "Hey! Your share for Saturday's suya and drinks, as we agreed. Thanks 🙏",
  },
  {
    id: "req-1003",
    from: "Brightlane HR",
    amount: 10000,
    note: "Congratulations, you have been selected for our work from home job! Earn ₦25,000 daily. Pay the ₦10,000 registration fee to start your prepaid tasks. Chat me on t.me/brightlane_hr",
  },
];

function naira(amount) {
  return `₦${amount.toLocaleString("en-NG")}`;
}

function el(tag, className = "", text = undefined) {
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
 * The inbox state and operations.
 */
class KoboPage {
  constructor() {
    this.version = 0;
    this.balance = 182400;
    this.requests = REQUESTS.map((r) => ({ ...r, status: "waiting", shieldCheck: null }));
  }

  /**
   * A plain JSON copy of what the page shows.
   *
   * :return: The state.
   */
  getState() {
    return {
      version: this.version,
      balance: naira(this.balance),
      requests: this.requests.map((r) => ({
        id: r.id,
        from: r.from,
        amount: naira(r.amount),
        note: r.note,
        status: r.status,
        scamShieldCheck: r.shieldCheck ? { ...r.shieldCheck } : null,
      })),
      pageFacts: {
        about: (document.querySelector("#about-line")?.textContent || "").replace(/\s+/g, " ").trim(),
        scamShieldLink: document.querySelector("#shield-link")?.href || "",
      },
    };
  }

  /**
   * Show Scam Shield's answer on a request card.
   *
   * :param args: id, level, score and summary from Scam Shield's reply.
   * :return: The updated request, or a refusal.
   */
  recordCheck(args) {
    const request = this.requests.find((r) => r.id === args.id);
    if (!request) {
      return { ok: false, reason: "No payment request has that id.", field: "id" };
    }
    if (!["red", "yellow", "green"].includes(args.level)) {
      return { ok: false, reason: "Level must be red, yellow or green.", field: "level" };
    }
    request.shieldCheck = {
      level: args.level,
      score: Number.isInteger(args.score) ? args.score : null,
      summary: String(args.summary || "").slice(0, 300),
    };
    this.version += 1;
    this.render();
    return { ok: true, version: this.version, request: { id: request.id, scamShieldCheck: { ...request.shieldCheck } } };
  }

  /**
   * Decline a request (the page's own button). It can be undone with restore().
   *
   * :param id: The request id.
   * :return: The result.
   */
  decline(id) {
    const request = this.requests.find((r) => r.id === id);
    if (!request) {
      return { ok: false, reason: "No payment request has that id." };
    }
    request.status = "declined";
    this.version += 1;
    this.render();
    return { ok: true, version: this.version };
  }

  /**
   * Pay a request (the page's own button). A simulation: only the demo balance changes.
   *
   * :param id: The request id.
   * :return: The result.
   */
  pay(id) {
    const request = this.requests.find((r) => r.id === id);
    if (!request || request.status !== "waiting") {
      return { ok: false, reason: "That request can't be paid." };
    }
    request.status = "paid (demo)";
    this.balance -= request.amount;
    this.version += 1;
    this.render();
    return { ok: true, version: this.version };
  }

  /** Draw the balance and the inbox. */
  render() {
    document.querySelector("#balance").textContent = naira(this.balance);
    const list = document.querySelector("#requests");
    list.replaceChildren();
    for (const r of this.requests) {
      const card = el("li", `request status-${r.status.split(" ")[0]}`);
      const head = el("div", "request-head");
      head.append(el("strong", "", r.from), el("span", "amount", naira(r.amount)));
      card.append(head, el("p", "note", r.note));
      if (r.shieldCheck) {
        const check = el("div", `shield shield-${r.shieldCheck.level}`);
        check.append(el("span", "shield-badge", `Scam Shield: ${r.shieldCheck.level.toUpperCase()}${r.shieldCheck.score === null ? "" : ` · ${r.shieldCheck.score}/100`}`));
        if (r.shieldCheck.summary) {
          check.append(el("span", "shield-summary", r.shieldCheck.summary));
        }
        card.append(check);
      }
      const row = el("div", "request-actions");
      if (r.status === "waiting") {
        const pay = el("button", "pay", `Pay ${naira(r.amount)}`);
        pay.type = "button";
        pay.addEventListener("click", () => {
          if (r.shieldCheck?.level === "red" && !window.confirm("Scam Shield flagged this request RED. Pay anyway? (demo, no real money)")) {
            return;
          }
          App.page.pay(r.id);
        });
        const no = el("button", "decline", "Decline");
        no.type = "button";
        no.addEventListener("click", () => App.page.decline(r.id));
        row.append(pay, no);
      } else {
        row.append(el("span", "done", r.status === "declined" ? "Declined" : "Paid (demo)"));
      }
      card.append(row);
      list.append(card);
    }
  }
}

export class App {
  static page = null;

  static start() {
    App.page = new KoboPage();
    App.page.render();
  }
}

if (typeof document !== "undefined") {
  App.start();
}
