suspicious_keywords = [
    # Financial / banking
    "bank", "paypal", "westernunion", "moneygram", "transfer", "wire", "swift",
    "iban", "bic", "routing", "accountnumber", "sortcode", "billing", "invoice",
    "payment", "funds", "balance", "transaction", "atm", "debit", "creditcard",
    "credit-card", "mastercard", "visa", "cryptocurrency", "bitcoin", "btc",

    # Authentication / login
    "login", "log-in", "signin", "sign-in", "signon", "sign-on", "authenticate",
    "auth", "secure", "security", "verify", "verification", "password", "passcode",
    "credential", "credentials", "otp", "2fa", "one-time", "token", "reset",

    # Urgency & threats
    "urgent", "immediately", "important", "asap", "warning", "alert", "suspended",
    "locked", "expired", "expire", "expiration", "reactivate", "re-activate",
    "required", "actionneeded", "limitedtime", "finalnotice", "takeaction",

    # Scams & fraud
    "phishing", "fraud", "lottery", "prize", "winner", "freegift", "jackpot",
    "sweepstake", "donation", "charity", "inheritance", "heir", "nigerian",
    "investment", "doubleyour", "guaranteed", "riskfree", "cashbonus",

    # Impersonation / brand abuse
    "appleid", "icloud", "microsoft", "outlook", "hotmail", "yahoo", "gmail",
    "facebook", "instagram", "twitter", "linkedin", "netflix", "amazon",
    "ebay", "dhl", "fedex", "ups", "usps", "hmrc", "irs", "taxrefund",

    # Malware bait
    "download", "update", "install", "patch", "setup", "activate", "license",
    "softwareupdate", "upgrade", "driverupdate", "newversion",

    # Mismatched / obfuscated links
    "click", "clickhere", "openhere", "access", "visit", "go", "tap", "link",
    "track", "tracking", "orderstatus", "shipment", "delivery", "parcel",

    # Suspicious ID formats
    "idnumber", "ssn", "socialsecurity", "passport", "nationalid",
    "driverslicense", "drivinglicense"
]

short_domains = [
    # Popular generic shorteners
    "bit.ly", "goo.gl", "t.co", "tinyurl.com", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "t.ly", "s.id", "shorturl.at", "shorte.st", "rebrand.ly",
    "bl.ink", "cli.gs", "v.gd", "rb.gy", "soo.gd", "chilp.it",

    # Social media & marketing campaign shorteners
    "lnkd.in", "fb.me", "fb.gg", "instagr.am", "trib.al", "amzn.to",
    "geni.us", "shp.ee", "shp.sh", "spotify.link", "spoti.fi", "youtu.be",
    "yhoo.it", "nyti.ms", "wapo.st", "apne.ws",

    # Country-code domains often used as shorteners
    "adf.ly", "bc.vc", "q.gs", "mcaf.ee", "zi.ma", "gg.gg", "qr.ae", "po.st",
    "jmp.sh", "owwya.com", "wp.me", "ht.ly", "su.pr", "tr.im", "u.to", "x.co",
    "dld.bz", "fur.ly", "budurl.com", "moourl.com", "snipurl.com",

    # Less common but seen in spam campaigns
    "yourls.org", "lnk.co", "lnk.to", "url.ie", "kutt.it", "capsulink.com",
    "virl.ws", "t2m.io", "linktr.ee", "linklyhq.com", "shor.by", "short.cm",
    "short.io", "lc.chat", "hyperurl.co", "smarturl.it", "ity.im",
    "adcrun.ch", "p.pw", "u.bb", "2.gp"
]

urgent_keywords = [
    "urgent", "immediately", "important", "asap", "warning", "alert",
    "suspended", "locked", "expired", "expire", "expiration",
    "reactivate", "re-activate", "required", "action needed",
    "final notice", "take action", "account update", "security alert",
    "limited time", "verify your account", "confirm now"
]