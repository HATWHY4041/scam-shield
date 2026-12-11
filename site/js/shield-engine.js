// Scam Shield's checking engine. Pure functions with no page and no network, so the page,
// the agents (through site actions), other agent sites (through the bridge) and the Node
// tests all run the same rules.
//
// It looks for well-known scam tricks in a message and for warning signs in its links.
// It can never prove that something is safe: "green" only means none of the known signs
// were found.

/**
 * Brands that scammers often copy, with the domains they really use. A link that uses a
 * brand's name, or a near spelling of it, on another domain is a classic phishing sign.
 */
const BRANDS = [
  { name: "PayPal", keys: ["paypal"], domains: ["paypal.com", "paypal.me"] },
  { name: "Amazon", keys: ["amazon"], domains: ["amazon.com", "amazon.co.uk", "amazon.de", "amzn.to", "amazon.in"] },
  { name: "Apple", keys: ["apple", "icloud", "itunes"], domains: ["apple.com", "icloud.com"] },
  { name: "Google", open: true, keys: ["google", "gmail"], domains: ["google.com", "gmail.com", "youtube.com", "goo.gl", "forms.gle", "google.com.ng"] },
  { name: "Microsoft", keys: ["microsoft", "outlook", "office365", "hotmail"], domains: ["microsoft.com", "live.com", "outlook.com", "office.com", "hotmail.com"] },
  { name: "Netflix", keys: ["netflix"], domains: ["netflix.com"] },
  { name: "WhatsApp", open: true, keys: ["whatsapp"], domains: ["whatsapp.com", "wa.me"] },
  { name: "Facebook", open: true, keys: ["facebook"], domains: ["facebook.com", "fb.com", "fb.me", "meta.com"] },
  { name: "Instagram", open: true, keys: ["instagram"], domains: ["instagram.com"] },
  { name: "X (Twitter)", open: true, keys: ["twitter"], domains: ["twitter.com", "x.com", "t.co"] },
  { name: "Telegram", open: true, keys: ["telegram"], domains: ["telegram.org", "t.me", "telegram.me"] },
  { name: "Binance", keys: ["binance"], domains: ["binance.com"] },
  { name: "Coinbase", keys: ["coinbase"], domains: ["coinbase.com"] },
  { name: "MetaMask", keys: ["metamask"], domains: ["metamask.io"] },
  { name: "Trust Wallet", keys: ["trustwallet"], domains: ["trustwallet.com"] },
  { name: "DHL", keys: ["dhl"], domains: ["dhl.com"] },
  { name: "FedEx", keys: ["fedex"], domains: ["fedex.com"] },
  { name: "GTBank", keys: ["gtbank", "gtco"], domains: ["gtbank.com", "gtcoplc.com"] },
  { name: "Access Bank", keys: ["accessbank"], domains: ["accessbankplc.com"] },
  { name: "Zenith Bank", keys: ["zenithbank"], domains: ["zenithbank.com"] },
  { name: "First Bank", keys: ["firstbank"], domains: ["firstbanknigeria.com"] },
  { name: "UBA", keys: ["ubagroup"], domains: ["ubagroup.com"] },
  { name: "OPay", keys: ["opay"], domains: ["opayweb.com"] },
  { name: "PalmPay", keys: ["palmpay"], domains: ["palmpay.com"] },
  { name: "Moniepoint", keys: ["moniepoint"], domains: ["moniepoint.com"] },
  { name: "Kuda", keys: ["kudabank"], domains: ["kuda.com"] },
  { name: "Central Bank of Nigeria", keys: ["cbn"], domains: ["cbn.gov.ng"] },
  { name: "EFCC", keys: ["efcc"], domains: ["efcc.gov.ng"] },
];

/** Link shorteners hide where a link really goes. */
const SHORTENERS = [
  "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rb.gy", "shorturl.at", "tiny.cc", "ow.ly",
  "s.id", "t.ly", "rebrand.ly", "buff.ly", "shorte.st", "adf.ly", "v.gd", "lnkd.in", "bitly.com",
];

/** Free website builders and hosts: anyone can put up a page there in minutes. */
const FREE_HOSTS = [
  "weebly.com", "wixsite.com", "000webhostapp.com", "firebaseapp.com", "web.app", "pages.dev",
  "netlify.app", "vercel.app", "github.io", "glitch.me", "blogspot.com", "wordpress.com",
  "square.site", "carrd.co", "framer.website", "webflow.io", "repl.co", "ngrok.io",
  "ngrok-free.app", "herokuapp.com", "godaddysites.com", "sites.google.com",
];

/** Domain endings that are cheap and very common in scam campaigns. */
const RISKY_TLDS = [
  "xyz", "top", "click", "zip", "mov", "icu", "buzz", "rest", "cfd", "sbs", "quest", "cyou",
  "loan", "work", "support", "live", "online", "site", "shop", "fit", "gq", "tk", "ml", "cf", "ga",
];

/** Two-part domain endings, so "bank.com.ng" counts as one registered name. */
const SECOND_LEVEL = [
  "com.ng", "gov.ng", "org.ng", "edu.ng", "net.ng", "ng.ng", "co.uk", "org.uk", "gov.uk", "ac.uk",
  "co.za", "com.au", "co.ke", "com.gh", "co.in", "com.br", "co.jp",
];

/** Words in a link that ask for a log-in, a wallet or a payment. */
const LINK_BAIT_WORDS = [
  "login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "update", "unlock",
  "wallet", "connect", "claim", "airdrop", "reward", "bonus", "recover", "restore", "validate",
  "kyc", "account", "support", "helpdesk", "refund", "payout", "withdraw",
];

/**
 * The tricks the engine looks for in a message. Each pattern is a regular expression in
 * lowercase text. Weight is how much it adds to the risk. "critical" signs make the
 * verdict red on their own.
 */
const TRICKS = [
  {
    id: "asks_for_secrets",
    category: "Asks for secret codes",
    label: "Asks for a PIN, OTP, password, BVN or seed phrase",
    why: "Real banks, exchanges and wallets never ask for these. Anyone who has them can empty your account.",
    weight: 45,
    critical: true,
    patterns: [
      /\b(seed|recovery|secret|mnemonic|backup)\s+(phrase|words?)\b/,
      /\b(12|twelve|24|twenty[- ]four)[- ]words?\b/,
      /\bprivate\s+keys?\b/,
      /\b(otp|one[- ]time\s+(pass(word|code)?|pin|code))\b/,
      /\b(send|share|give|tell|provide|confirm|enter|input|forward)\b[^.!?\n]{0,40}\b(pin|password|passcode|cvv|bvn|nin|token|code|card\s+(number|details))\b/,
      /\b(pin|password|cvv|bvn|otp)\b[^.!?\n]{0,25}\b(to|for)\s+(verify|verification|confirm|unlock|reactivat\w*|activat\w*)/,
    ],
  },
  {
    id: "connect_wallet",
    category: "Wallet drainer bait",
    label: "Asks you to connect, sync or validate your crypto wallet",
    why: "Fake airdrop and 'wallet validation' pages get you to approve a transaction that drains your wallet.",
    weight: 35,
    critical: true,
    patterns: [
      /\b(connect|link|sync|validate|verify|rectify|import)\s+(your\s+)?(crypto\s+)?wallet\b/,
      /\bwallet\s+(validation|rectification|synchroni[sz]ation|sync)\b/,
      /\bclaim\s+(your\s+)?(free\s+)?(airdrop|tokens?|nft|allocation|rewards?)\b/,
      /\b(approve|sign)\s+(the\s+)?(transaction|message)\s+to\s+(claim|receive|unlock)/,
    ],
  },
  {
    id: "doubling_returns",
    category: "Too-good-to-be-true profit",
    label: "Promises doubled money or guaranteed profit",
    why: "No honest investment can guarantee profit or double your money. This is the core of Ponzi and giveaway scams.",
    weight: 32,
    critical: true,
    patterns: [
      /\bdouble\s+(your|ur|the)\s+(money|investment|funds|crypto|btc|eth|usdt)\b/,
      /\bguarante\w*\s+(profit|returns?|income|payout|roi)\b/,
      /\b(profit|returns?|roi|interest)\s+(is\s+)?guarante\w*/,
      /\b\d{2,4}\s?%\s*(profit|returns?|roi|interest)?\s*(daily|weekly|per\s+day|per\s+week|every\s+(day|week)|in\s+\d+\s+(hours|days))\b/,
      /\b(send|invest|deposit)\b(?:[^.!?\n]|\.(?=\d)){0,70}\b(get|receive|earn)\b[^.!?\n]{0,20}\b(back|double|2x|x2|times)\b/,
      /\b(receive|get)\s+(it\s+)?(double|twice|2x|x2)\b/,
      /\b(risk[- ]free|no\s+risk|100\s?%\s+(safe|sure|guaranteed))\b/,
      /\binvest\s+[₦$€£]?\s?[\d,.]+k?\s*(and|&|,)?\s*(get|receive|earn)\s+[₦$€£]?\s?[\d,.]+k?/,
    ],
  },
  {
    id: "advance_fee",
    category: "Pay first to receive",
    label: "Says you must pay a fee to release, unlock or withdraw money",
    why: "If you have to pay to receive money, the money does not exist. The 'fee' is the scam.",
    weight: 30,
    patterns: [
      /\b(processing|clearance|activation|withdrawal|release|unlock(ing)?|registration|delivery|customs|verification|upgrade|tax|gas|insurance)\s+fee\b/,
      /\b(pay|send|transfer)\b[^.!?\n]{0,50}\b(to|before\s+you\s+can|so\s+(you|we)\s+can)\s+(release|unlock|withdraw|activate|receive|claim|clear)\b/,
      /\bupgrade\s+(your\s+)?account\s+to\s+(withdraw|unlock|receive)/,
      /\b(fee|charge)\b[^.!?\n]{0,30}\b(before|to)\s+(withdraw\w*|payout|release)\b/,
    ],
  },
  {
    id: "account_threat",
    category: "Fake account problem",
    label: "Says your account, card or wallet is blocked or about to be",
    why: "Scammers invent a problem so you act in panic. Check by opening your bank's own app, not the link.",
    weight: 20,
    patterns: [
      /\b(account|card|wallet|atm|profile|sim|line)\b[^.!?\n]{0,30}\b(has\s+been|will\s+be|is\s+(now\s+)?|been)\s*(suspended|blocked|restricted|locked|frozen|deactivated|disabled|closed|barred)\b/,
      /\bunusual\s+(activity|sign[- ]in|login)\b/,
      /\b(verify|update|confirm|re-?validate|reactivate)\s+(your\s+)?(account|identity|details|information|bvn|nin|kyc)\b/,
      /\b(bvn|nin)\s+(has\s+)?(expired|been\s+blocked|needs?\s+(update|linking|verification))\b/,
    ],
  },
  {
    id: "urgency",
    category: "Pressure and panic",
    label: "Rushes you with deadlines or threats",
    why: "A short deadline stops you from thinking or asking someone. Real companies give you time.",
    weight: 14,
    patterns: [
      /\b(urgent(ly)?|immediately|right\s+now|act\s+now|asap|final\s+(warning|notice|reminder)|last\s+chance)\b/,
      /\bwithin\s+(the\s+next\s+)?\d+\s*(hours?|hrs?|minutes?|mins?)\b/,
      /\b(expires?|expiring|ends?)\s+(today|tonight|soon|in\s+\d+)/,
      /\b(or|otherwise)\s+(your\s+)?(account|card|funds?|wallet)\s+will\s+be\b/,
      /\b(limited|few)\s+(slots?|spots?|places?)\s+(left|remaining)\b/,
    ],
  },
  {
    id: "prize_bait",
    category: "Prize or giveaway bait",
    label: "Says you won a prize, lottery or giveaway",
    why: "You can't win a draw you never entered. Fake prizes lead to a fee or a request for your details.",
    weight: 18,
    patterns: [
      /\byou\s+(have\s+|'ve\s+)?(been\s+)?(won|selected|chosen)\b/,
      /\b(lottery|lotto|jackpot|sweepstakes?|raffle)\b/,
      /\bcongratulations?\b[^.!?\n]{0,60}\b(won|winner|selected|prize|reward)/,
      /\b(free|win)\s+(iphone|laptop|car|money|cash|airtime|data|recharge|bitcoin|btc|usdt)\b/,
      /\bgiveaway\b/,
    ],
  },
  {
    id: "easy_job",
    category: "Easy-money job",
    label: "Offers big pay for little work, or asks you to pay to start a job",
    why: "Task scams pay small amounts at first, then ask you to 'deposit' to unlock bigger tasks you never get paid for.",
    weight: 16,
    patterns: [
      /\b(work|earn)\s+from\s+(home|your\s+phone)\b/,
      /\bearn\s+(up\s+to\s+)?[₦$€£]?\s?[\d,.]+k?\s*(naira\s+)?(daily|per\s+day|a\s+day|weekly|per\s+week|every\s+day)/,
      /\b(like|follow|rate|review|subscribe)\b[^.!?\n]{0,40}\b(and|&)\s+(earn|get\s+paid)\b/,
      /\bno\s+experience\s+(needed|required)\b/,
      /\b(pay|deposit|recharge)\b[^.!?\n]{0,30}\b(to\s+)?(start|unlock|access)\s+(the\s+)?(tasks?|job|work|level)\b/,
      /\b(prepaid|merchant|optimi[sz]ation)\s+tasks?\b/,
    ],
  },
  {
    id: "odd_payment",
    category: "Hard-to-trace payment",
    label: "Wants payment in gift cards, crypto or to a personal account",
    why: "Gift cards and crypto can't be reversed. Companies don't take payment that way.",
    weight: 18,
    patterns: [
      /\b(gift|itunes|apple|steam|google\s+play|amazon|razer)\s*cards?\b/,
      /\b(pay|send|transfer|deposit)\b[^.!?\n]{0,30}\b(usdt|btc|bitcoin|eth|crypto)\b/,
      /\b(western\s+union|moneygram)\b/,
      /\b(send|transfer|pay)\b[^.!?\n]{0,30}\b(to\s+)?(this|my|the\s+following)\s+(account|wallet|address|number)\b/,
      /\b(send|transfer|deposit)\b(?:[^.!?\n]|\.(?=\d)){0,40}\bto\s+(the|this|my|our)\s+(address|wallet)(\s+below|\s+above)?\b/,
    ],
  },
  {
    id: "authority_claim",
    category: "Claims to be an authority",
    label: "Claims to be a bank, government agency, police or 'customer care'",
    why: "Anyone can type a name. Contact the organisation yourself through its official app or number.",
    weight: 10,
    patterns: [
      /\b(central\s+bank|cbn|efcc|icpc|nimc|firs|interpol|fbi|police|customs|immigration|court)\b/,
      /\b(customer\s+(care|service|support)|support\s+team|help\s*desk|security\s+(team|department)|account\s+officer|bank\s+manager)\b/,
      /\b(official\s+)?(admin|moderator)\s+(team|here)\b/,
    ],
  },
  {
    id: "secrecy",
    category: "Keep it secret",
    label: "Tells you to keep it secret or not to tell anyone",
    why: "Scammers want to stop family, friends or your bank from warning you.",
    weight: 20,
    patterns: [
      /\b(don'?t|do\s+not|never)\s+(tell|inform|share\s+this\s+with)\s+(anyone|anybody|your\s+(family|bank|wife|husband))\b/,
      /\bkeep\s+(this|it)\s+(secret|confidential|private|between\s+us)\b/,
    ],
  },
  {
    id: "move_chat",
    category: "Moves you to private chat",
    label: "Pushes you to WhatsApp, Telegram or DMs",
    why: "Moving off a platform removes its protections and makes the scammer harder to report.",
    weight: 8,
    patterns: [
      /\b(whatsapp|telegram|signal)\s+(me|us)\b/,
      /\b(dm|inbox|message)\s+(me|us)\s+(now|for|to)\b/,
      /\bchat\s+(me|us)\s+(up\s+)?on\b/,
      /\b(t\.me|wa\.me)\//,
    ],
  },
  {
    id: "recovery_offer",
    category: "Fake money recovery",
    label: "Offers to recover lost or stolen money for a fee",
    why: "Victims of one scam are often targeted by a second one: fake 'recovery experts' and 'ethical hackers'.",
    weight: 28,
    patterns: [
      /\brecover\s+(your\s+)?(lost|stolen|scammed)\s+(funds|money|crypto|btc|assets)\b/,
      /\b(funds?|crypto|asset)\s+recovery\b/,
      /\b(ethical|certified|legit)\s+hackers?\b/,
    ],
  },
  {
    id: "romance_money",
    category: "Love or sympathy story",
    label: "Mixes affection or a sad story with a request for money",
    why: "Romance and 'stranded soldier' scams build trust for weeks, then ask for money for an emergency.",
    weight: 15,
    patterns: [
      /\b(my\s+love|sweetheart|my\s+dear|darling|honey)\b[^]{0,200}\b(send|money|fee|help\s+me|transfer)\b/,
      /\b(deployed|peacekeeping|military\s+base|oil\s+rig|stranded|stuck\s+at\s+the\s+airport)\b/,
    ],
  },
];

/**
 * Checks messages and links for known scam signs.
 */
export class ShieldEngine {
  /** The version of the rules, reported with each result. */
  static RULES_VERSION = "2026.12.1";

  /** Longest message the engine reads, in characters. */
  static MAX_TEXT = 6000;

  /** The tricks, without their patterns, so others can see what is checked. */
  static checks() {
    return TRICKS.map((trick) => ({
      id: trick.id,
      category: trick.category,
      label: trick.label,
      critical: Boolean(trick.critical),
    }));
  }

  /**
   * Check a whole message: its wording and every link in it.
   *
   * :param text: The message, link or offer, as the visitor pasted it.
   * :return: A plain JSON report with level, score, headline, signals and links.
   */
  static analyze(text) {
    const input = String(text ?? "").slice(0, ShieldEngine.MAX_TEXT);
    const lower = input.toLowerCase();
    const signals = [];
    for (const trick of TRICKS) {
      const evidence = ShieldEngine.matches(input, lower, trick.patterns);
      if (evidence.length) {
        signals.push({
          id: trick.id,
          category: trick.category,
          label: trick.label,
          why: trick.why,
          weight: trick.weight,
          critical: Boolean(trick.critical),
          evidence: evidence,
        });
      }
    }
    const links = ShieldEngine.inspectLinks(input);
    const brandClaim = ShieldEngine.claimedBrands(lower);
    // A message that names a brand or bank but links somewhere else is a strong sign.
    for (const link of links) {
      if (link.flags.some((flag) => flag.id === "free_host" || flag.id === "risky_tld" || flag.id === "shortener")
        && (brandClaim.length || signals.some((s) => s.id === "authority_claim" || s.id === "account_threat"))) {
        link.flags.push({
          id: "brand_mismatch",
          label: "The message claims to be an organisation, but the link goes to a throwaway site",
          why: "Banks and big companies use their own web address, not free hosts, short links or cheap domains.",
          weight: 25,
        });
        link.risk = ShieldEngine.linkRisk(link.flags);
      }
    }
    const linkWeight = links.reduce((sum, link) => sum + link.flags.reduce((s, f) => s + f.weight, 0), 0);
    const signalWeight = signals.reduce((sum, s) => sum + s.weight, 0);
    const total = signalWeight + Math.min(linkWeight, 60);
    const score = Math.round(100 * (1 - Math.exp(-total / 45)));
    const hasCritical = signals.some((s) => s.critical) || links.some((l) => l.risk === "high");
    let level = "green";
    if (hasCritical || score >= 60) {
      level = "red";
    } else if (score >= 22) {
      level = "yellow";
    }
    return {
      level: level,
      score: input.trim() ? score : 0,
      headline: ShieldEngine.headline(level, input),
      signals: signals.sort((a, b) => b.weight - a.weight),
      links: links,
      claimedBrands: brandClaim,
      checkedCharacters: input.length,
      truncated: String(text ?? "").length > ShieldEngine.MAX_TEXT,
      rulesVersion: ShieldEngine.RULES_VERSION,
      note: "Scam Shield checks for known scam signs. It cannot prove that anything is safe.",
    };
  }

  /**
   * The verdict's headline for a level.
   *
   * :param level: "red", "yellow" or "green".
   * :param input: The checked text.
   * :return: A short headline.
   */
  static headline(level, input) {
    if (!String(input).trim()) {
      return "Nothing to check yet";
    }
    return {
      red: "Very likely a scam",
      yellow: "Be careful: warning signs found",
      green: "No common scam signs found",
    }[level];
  }

  /**
   * Find what each pattern matched, as short quotes from the original text.
   *
   * :param input: The original text.
   * :param lower: The text in lowercase, same length.
   * :param patterns: The regular expressions.
   * :return: Up to 3 unique quotes, each with its start and end.
   */
  static matches(input, lower, patterns) {
    const found = [];
    for (const pattern of patterns) {
      const global = new RegExp(pattern.source, "g");
      for (const match of lower.matchAll(global)) {
        const start = match.index;
        const end = start + match[0].length;
        if (found.some((f) => start < f.end && end > f.start)) {
          continue;
        }
        found.push({ quote: input.slice(start, end).slice(0, 120), start: start, end: end });
        if (found.length >= 3) {
          return found;
        }
      }
    }
    return found;
  }

  /**
   * Names of brands the message mentions, from the brand list.
   *
   * :param lower: The text in lowercase.
   * :return: Brand names.
   */
  static claimedBrands(lower) {
    const names = [];
    const words = lower.replace(/[^a-z0-9]+/g, " ");
    for (const brand of BRANDS) {
      if (brand.keys.some((key) => new RegExp(`\\b${key}\\b`).test(words))) {
        names.push(brand.name);
      }
    }
    if (/\bbank\b/.test(words) && !names.length) {
      names.push("a bank");
    }
    return names;
  }

  /**
   * Find every link in the text, including bare domains such as "example.xyz/login".
   *
   * :param text: Any text.
   * :return: The links, as written, without trailing punctuation, at most 10.
   */
  static extractLinks(text) {
    const tlds = "com|net|org|ng|io|co|me|app|dev|info|biz|xyz|top|click|zip|mov|icu|buzz|rest|cfd|sbs|quest|cyou|loan|work|support|live|online|site|shop|fit|gq|tk|ml|cf|ga|ly|gl|gd|at|cc|id|to|uk|us|ru|cn|in|link|page|website|finance|money|vip|pro|cash";
    const pattern = new RegExp(
      `(?:https?:\\/\\/[^\\s<>"'()]+|www\\.[^\\s<>"'()]+|\\b(?:[a-z0-9-]+\\.)+(?:${tlds})\\b(?:\\/[^\\s<>"'()]*)?)`,
      "gi",
    );
    const links = [];
    for (const match of String(text ?? "").matchAll(pattern)) {
      const link = match[0].replace(/[.,;:!?)\]]+$/, "");
      // An email address is not a link.
      const before = text[match.index - 1];
      if (before === "@") {
        continue;
      }
      if (!links.includes(link)) {
        links.push(link);
      }
      if (links.length >= 10) {
        break;
      }
    }
    return links;
  }

  /**
   * Check each link in the text for warning signs.
   *
   * :param text: Any text, or a single link.
   * :return: One result per link, with host, registered domain, flags and risk.
   */
  static inspectLinks(text) {
    return ShieldEngine.extractLinks(String(text ?? "").slice(0, ShieldEngine.MAX_TEXT))
      .map(ShieldEngine.inspectLink);
  }

  /**
   * Check one link.
   *
   * :param raw: The link as written.
   * :return: The link's host, registered domain, flags and risk.
   */
  static inspectLink(raw) {
    const flags = [];
    const withScheme = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
    let url = null;
    try {
      url = new URL(withScheme);
    } catch {
      return {
        link: raw,
        host: "",
        domain: "",
        flags: [{ id: "unreadable", label: "This link is broken or disguised", why: "A link that can't be read normally is often hiding where it goes.", weight: 15 }],
        risk: "medium",
        knownBrand: null,
      };
    }
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    const domain = ShieldEngine.registeredDomain(host);
    const label = domain.split(".")[0];
    const tld = host.split(".").pop();
    const path = `${url.pathname}${url.search}`.toLowerCase();
    const official = BRANDS.find((brand) => brand.domains.some((d) => host === d || host.endsWith(`.${d}`)));

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) {
      flags.push({ id: "ip_address", label: "Uses a raw number address instead of a name", why: "Real companies use named web addresses. A bare IP address is a common phishing trick.", weight: 30 });
    }
    if (host.split(".").some((part) => part.startsWith("xn--"))) {
      flags.push({ id: "punycode", label: "Uses look-alike letters from another alphabet", why: "Letters from other alphabets can make a fake address look exactly like a real one.", weight: 30 });
    }
    if (url.username || raw.includes("@")) {
      flags.push({ id: "at_sign", label: "Has an @ sign that hides the real address", why: "Everything before an @ in a link is ignored. The real site is the part after it.", weight: 25 });
    }
    if (SHORTENERS.includes(host)) {
      flags.push({ id: "shortener", label: `Short link (${host}) hides where it really goes`, why: "You can't see the real destination until you click.", weight: 14 });
    }
    const freeHost = FREE_HOSTS.find((d) => host === d || host.endsWith(`.${d}`) || `${host}${url.pathname}`.startsWith(d));
    if (freeHost && !official) {
      flags.push({ id: "free_host", label: `Hosted on a free website builder (${freeHost})`, why: "Anyone can make a page there in minutes, so it says nothing about who runs it.", weight: 14 });
    }
    if (RISKY_TLDS.includes(tld) && !official) {
      flags.push({ id: "risky_tld", label: `Cheap domain ending (.${tld}) often used in scams`, why: "These endings cost very little and appear in many scam campaigns. Not every one is bad.", weight: 14 });
    }
    if (!official) {
      for (const brand of BRANDS) {
        const usesName = brand.keys.some((key) => key.length >= 4 && host.replace(/[^a-z0-9]/g, "").includes(key));
        const nearSpelling = brand.keys.some((key) => key.length >= 5 && label !== key && ShieldEngine.distance(label, key) <= 2 && Math.abs(label.length - key.length) <= 2);
        if (usesName || nearSpelling) {
          flags.push({
            id: "brand_lookalike",
            label: usesName ? `Uses ${brand.name}'s name, but it is not ${brand.name}'s website` : `Looks like ${brand.name}'s address, but is spelled differently`,
            why: `${brand.name}'s real website is ${brand.domains[0]}. Look-alike addresses are built to steal log-ins.`,
            weight: 40,
          });
          break;
        }
      }
    }
    const bait = LINK_BAIT_WORDS.filter((word) => `${host} ${path}`.includes(word));
    if (bait.length && !official) {
      flags.push({ id: "bait_words", label: `Link contains "${bait.slice(0, 3).join('", "')}"`, why: "Scam links often use these words to look like a log-in, wallet or payment page.", weight: Math.min(6 * bait.length, 18) });
    }
    if (host.split(".").length >= 5 && !official) {
      flags.push({ id: "deep_subdomains", label: "Very long address with many parts", why: "Scammers stack words in front of their own domain so the start looks familiar.", weight: 10 });
    }
    if ((domain.match(/-/g) || []).length >= 2 && !official) {
      flags.push({ id: "hyphens", label: "Domain name stitched together with hyphens", why: "Names like 'secure-login-update' are typical of throwaway scam sites.", weight: 8 });
    }
    if (url.protocol === "http:" && /^http:\/\//i.test(raw)) {
      flags.push({ id: "no_https", label: "Not a secure (https) link", why: "Never type a password or card number on a page without https.", weight: 6 });
    }
    let knownBrand = null;
    if (official && official.open) {
      knownBrand = `The address is really ${official.name}, but anyone can open an account or page there, so it says nothing about who sent it.`;
      flags.push({ id: "open_platform", label: `A page or account on ${official.name}, which anyone can create`, why: "Scammers use real platforms too. Check who runs the account, not just the website.", weight: 4 });
    } else if (official) {
      knownBrand = `This is an official ${official.name} address.`;
    }
    return {
      link: raw,
      host: host,
      domain: domain,
      flags: flags,
      risk: ShieldEngine.linkRisk(flags),
      knownBrand: knownBrand,
    };
  }

  /**
   * Sum a link's flags into a risk level.
   *
   * :param flags: The link's flags.
   * :return: "high", "medium", "low" or "none".
   */
  static linkRisk(flags) {
    const total = flags.reduce((sum, flag) => sum + flag.weight, 0);
    if (total >= 35) return "high";
    if (total >= 18) return "medium";
    if (total > 0) return "low";
    return "none";
  }

  /**
   * The registered name of a host, such as "example.com" for "a.b.example.com".
   *
   * :param host: A host name.
   * :return: The registered domain.
   */
  static registeredDomain(host) {
    const parts = host.split(".");
    if (parts.length <= 2) {
      return host;
    }
    const lastTwo = parts.slice(-2).join(".");
    if (SECOND_LEVEL.includes(lastTwo)) {
      return parts.slice(-3).join(".");
    }
    return lastTwo;
  }

  /**
   * Edit distance between two short words.
   *
   * :param a: The first word.
   * :param b: The second word.
   * :return: The number of single-letter edits.
   */
  static distance(a, b) {
    const row = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      let previous = row[0];
      row[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const current = row[j];
        row[j] = Math.min(row[j] + 1, row[j - 1] + 1, previous + (a[i - 1] === b[j - 1] ? 0 : 1));
        previous = current;
      }
    }
    return row[b.length];
  }
}
