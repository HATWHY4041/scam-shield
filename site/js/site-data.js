// Scam Shield's fixed data: the example messages on the page, the languages the
// explanation can be written in, and the recovery playbook. Plain data, so the page, the
// bridge and the tests share it. Every brand in the examples is made up.

export class SiteData {
  /** Languages the assistant can write the verdict's explanation in. */
  static LANGUAGES = [
    { code: "en", name: "English" },
    { code: "pcm", name: "Nigerian Pidgin" },
    { code: "yo", name: "Yoruba" },
    { code: "ha", name: "Hausa" },
    { code: "ig", name: "Igbo" },
    { code: "fr", name: "French" },
  ];

  /** Example messages a visitor can try. The brands and links are made up. */
  static EXAMPLES = [
    {
      id: "bank_otp",
      title: "Bank alert SMS",
      text: "NAIRATRUST BANK: Dear customer, your account has been suspended due to unusual activity. Verify your BVN within 24 hours or your account will be closed. Click nairatrust-secure-verify.xyz/login and enter the OTP sent to you.",
    },
    {
      id: "crypto_giveaway",
      title: "Crypto giveaway",
      text: "🎉 KOBOCHAIN 10th anniversary GIVEAWAY! Send 0.1 to 2 ETH to the address below and receive DOUBLE back instantly. 100% guaranteed, limited slots left! Claim your airdrop now: bit.ly/kobo-claim-eth",
    },
    {
      id: "task_job",
      title: "WhatsApp job offer",
      text: "Hello dear, I am HR from Brightlane Media. Work from home, no experience needed. Like and follow YouTube videos and earn ₦25,000 daily! To start the prepaid tasks you need to deposit ₦10,000 activation fee. Chat me on Telegram: t.me/brightlane_hr",
    },
    {
      id: "normal",
      title: "A normal message",
      text: "Hi Tunde, the team lunch moved to Friday at 1pm. Same place as last time. Let me know if you can make it!",
    },
  ];

  /**
   * What to do after something went wrong. Each step is general advice that holds in most
   * countries. Nigeria-specific lines say so.
   */
  static PLAYBOOK = {
    shared_otp_or_pin: {
      title: "You shared an OTP, PIN, password or card details",
      steps: [
        "Call your bank now on the number printed on your card or inside its official app, and ask them to block the card and account.",
        "Change your banking PIN and password from the official app, then any other account that used the same password.",
        "Check your recent transactions and tell the bank about any you did not make.",
        "Turn on extra security, like app approvals or two-step verification.",
        "Screenshot the messages and numbers the scammer used, and report them.",
      ],
    },
    sent_money_bank: {
      title: "You sent money by bank transfer",
      steps: [
        "Call your bank immediately on its official number. Ask them to flag the transfer as fraud and request a recall from the receiving bank. Speed matters.",
        "Give the bank the receiving account number, name and time of transfer.",
        "Report it to the police. In Nigeria you can also report to the EFCC through its official website.",
        "Keep every receipt, chat and screenshot as evidence.",
        "Ignore anyone who contacts you offering to recover the money for a fee. That is a second scam.",
      ],
    },
    sent_crypto: {
      title: "You sent crypto",
      steps: [
        "Crypto transfers usually can't be reversed. Stop sending more, even if they ask for a 'release fee'.",
        "If you sent from an exchange, contact that exchange's support through its official app and report the scam address.",
        "Save the transaction hash, the scam address and all chats.",
        "Report it to the police and the platform where you met the scammer.",
        "Ignore 'recovery experts' and 'ethical hackers'. Nobody can reverse a blockchain for a fee.",
      ],
    },
    shared_seed_phrase: {
      title: "You shared a seed phrase or private key, or connected your wallet to a strange site",
      steps: [
        "Treat the wallet as stolen. Create a brand new wallet with a new seed phrase on a device you trust.",
        "Move everything left in the old wallet to the new one right away.",
        "If you only connected or approved a transaction, use your wallet's or a block explorer's token-approval checker to remove the site's approvals.",
        "Never type your seed phrase into any website, form or chat again. No real support team will ask for it.",
        "Report the site to your wallet provider.",
      ],
    },
    clicked_link_entered_login: {
      title: "You clicked a link and typed a log-in",
      steps: [
        "Change that password now from the real app or website, typed in yourself, not from the link.",
        "Change it anywhere else you used the same password.",
        "Turn on two-step verification.",
        "Check the account for new devices, changed email or phone, or messages you did not send.",
        "If it was a bank log-in, call your bank on its official number.",
      ],
    },
    gave_id_details: {
      title: "You gave personal details such as BVN, NIN, ID card or date of birth",
      steps: [
        "Tell your bank, so they can watch for new accounts or loans in your name.",
        "Be extra careful with calls and messages that already 'know' your details. Scammers use them to sound real.",
        "Never share an OTP that arrives after this, whoever asks.",
        "Report the incident to the police and keep the evidence.",
      ],
    },
    installed_remote_app: {
      title: "You installed an app or gave someone remote access to your phone or computer",
      steps: [
        "Disconnect from the internet and uninstall the app (for example screen-sharing or 'support' apps).",
        "From another device, change your banking, email and wallet passwords.",
        "Call your bank on its official number and tell them what happened.",
        "Have the device checked or reset if you are not sure it is clean.",
      ],
    },
  };
}
