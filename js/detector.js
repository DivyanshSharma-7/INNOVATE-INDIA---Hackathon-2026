/**
 * ScamShield AI - Heuristic Detection Engine
 *
 * Performs local pattern-based and structural heuristic analysis on text messages
 * and URLs. Runs completely client-side with zero external API calls or keys.
 *
 * IMPORTANT: Heuristic pattern matching cannot guarantee that a message or URL
 * is 100% safe. Sophisticated or novel attacks may evade static rules.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ScamShieldDetector = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const DISCLAIMER_TEXT =
    'Pattern and heuristic analysis only. A "Safe" result means no common scam indicators were matched—it does NOT guarantee legitimacy or safety. Always verify sensitive requests independently.';

  const HIGH_RISK_TLDS = new Set([
    'xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq',
    'zip', 'mov', 'icu', 'buzz', 'loan', 'cam', 'work',
    'support', 'rest', 'club', 'fit', 'monster', 'surf'
  ]);

  const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy',
    'is.gd', 'cutt.ly', 'ow.ly', 'shorturl.at', 'rebrand.ly',
    'tiny.cc', 'buff.ly', 'soo.gd', 's.id', 'clck.ru'
  ]);

  const TWO_PART_TLDS = new Set([
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'co.in', 'net.in',
    'org.in', 'com.au', 'net.au', 'org.au', 'co.jp', 'co.nz',
    'com.br', 'com.mx', 'co.za'
  ]);

  const COMMON_SAFE_LABELS = new Set([
    'apply', 'ample', 'maple', 'phase', 'case', 'base', 'share', 'shape',
    'team', 'teams', 'apps', 'uses', 'user', 'users', 'docs', 'mail',
    'blog', 'shop', 'news', 'help', 'info', 'test', 'demo', 'auth', 'home'
  ]);

  const PROTECTED_BRANDS = [
    { name: 'paypal', officialDomains: ['paypal.com', 'paypal.me'] },
    { name: 'amazon', officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.in', 'amazon.de', 'amzn.to'] },
    { name: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
    { name: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'azure.com'] },
    { name: 'google', officialDomains: ['google.com', 'gmail.com', 'youtube.com', 'googleapis.com'] },
    { name: 'netflix', officialDomains: ['netflix.com'] },
    { name: 'chase', officialDomains: ['chase.com', 'jpmorganchase.com'] },
    { name: 'bankofamerica', officialDomains: ['bankofamerica.com'] },
    { name: 'wellsfargo', officialDomains: ['wellsfargo.com'] },
    { name: 'citibank', officialDomains: ['citi.com', 'citibank.com'] },
    { name: 'instagram', officialDomains: ['instagram.com'] },
    { name: 'facebook', officialDomains: ['facebook.com', 'fb.com', 'meta.com'] },
    { name: 'whatsapp', officialDomains: ['whatsapp.com'] },
    { name: 'coinbase', officialDomains: ['coinbase.com'] },
    { name: 'binance', officialDomains: ['binance.com', 'binance.us'] },
    { name: 'fedex', officialDomains: ['fedex.com'] },
    { name: 'usps', officialDomains: ['usps.com'] },
    { name: 'dhl', officialDomains: ['dhl.com'] },
    { name: 'dropbox', officialDomains: ['dropbox.com'] },
    { name: 'linkedin', officialDomains: ['linkedin.com'] },
    { name: 'discord', officialDomains: ['discord.com', 'discord.gg'] },
    { name: 'steam', officialDomains: ['steampowered.com', 'steamcommunity.com'] }
  ];

  const SUSPICIOUS_PATH_TERMS = [
    'login', 'signin', 'sign-in', 'verify', 'verification', 'update',
    'suspend', 'suspended', 'locked', 'unlock', 'security', 'confirm',
    'wallet', 'webscr', 'billing', 'recover', 'auth', 'authenticate',
    'otp', 'banking', 'gift', 'claim', 'prize', 'password', 'credential'
  ];

  const EXECUTABLE_EXTENSIONS = [
    '.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js',
    '.jar', '.apk', '.dmg', '.iso', '.msi', '.hta'
  ];

  const OPEN_REDIRECT_PARAMS = [
    'redirect', 'redirect_uri', 'redirect_url', 'url', 'next',
    'return', 'returnurl', 'return_to', 'dest', 'destination', 'goto', 'target'
  ];

  const MESSAGE_RULE_GROUPS = [
    {
      id: 'urgency',
      category: 'Urgency & Pressure',
      severity: 'medium',
      baseWeight: 18,
      maxWeight: 32,
      description: 'Uses urgent deadlines or panic-inducing language to rush your decision.',
      patterns: [
        /\burgent(?:ly)?\b/i,
        /\bimmediately\b/i,
        /\bact now\b/i,
        /\bwithin\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)\b/i,
        /\bfinal (?:notice|warning|reminder)\b/i,
        /\blast (?:chance|warning|notice)\b/i,
        /\bexpires?\s+(?:today|soon|tonight)\b/i,
        /\bdo not ignore\b/i,
        /\baction required\b/i,
        /\btime[- ]sensitive\b/i,
        /\brespond (?:asap|immediately|now)\b/i
      ]
    },
    {
      id: 'account_threat',
      category: 'Account Threat & Lockout',
      severity: 'high',
      baseWeight: 22,
      maxWeight: 36,
      description: 'Threatens account suspension or claims unauthorized activity to force a click or login.',
      patterns: [
        /\baccount\s+(?:has been\s+)?(?:suspended|locked|disabled|restricted|compromised|flagged)\b/i,
        /\b(?:suspended|locked|restricted)\s+(?:your\s+)?account\b/i,
        /\baccount will be (?:closed|terminated|deleted|suspended)\b/i,
        /\bunauthorized\s+(?:access|login|sign[- ]?in|transaction|activity)\b/i,
        /\bunusual\s+(?:sign[- ]?in|login|activity)\b/i,
        /\bverify\s+(?:your\s+)?(?:identity|account|information|details)\b/i,
        /\brestore\s+(?:your\s+)?access\b/i,
        /\bconfirm\s+(?:your\s+)?(?:account|identity|billing)\b/i
      ]
    },
    {
      id: 'credential_financial',
      category: 'Credential & Financial Harvesting',
      severity: 'high',
      baseWeight: 26,
      maxWeight: 42,
      description: 'Requests sensitive credentials, one-time codes (OTP), banking details, or urgent payment.',
      patterns: [
        /\b(?:share|send|provide|enter|confirm)\s+(?:your\s+)?(?:otp|pin|cvv|password|passcode|verification code|security code)\b/i,
        /\b(?:otp|one[- ]time\s+(?:password|code)|verification code|2fa code)\b/i,
        /\b(?:bank account|routing number|social security|ssn|credit card|debit card)\s*(?:number|details|info)?\b/i,
        /\b(?:update|verify)\s+(?:your\s+)?(?:payment|billing|card)\b/i,
        /\b(?:payment|billing)\s+(?:failed|declined|overdue)\b/i,
        /\b(?:processing|clearance|customs|redelivery)\s+fee\b/i,
        /\b(?:wire transfer|western union|moneygram)\b/i
      ]
    },
    {
      id: 'giftcard_crypto',
      category: 'Gift Card or Crypto Lure',
      severity: 'high',
      baseWeight: 28,
      maxWeight: 44,
      description: 'Mentions gift cards, seed phrases, or guaranteed crypto returns—hallmarks of financial scams.',
      patterns: [
        /\b(?:gift\s*card|apple\s*card|google\s*play\s*card|steam\s*card|itunes\s*card|razer\s*gold)\b/i,
        /\b(?:seed\s*phrase|recovery\s*phrase|private\s*key|wallet\s*connect)\b/i,
        /\b(?:double|triple)\s+your\s+(?:money|bitcoin|btc|crypto|investment)\b/i,
        /\bguaranteed\s+(?:profit|returns?|income)\b/i,
        /\b(?:claim|connect)\s+(?:your\s+)?(?:airdrop|tokens?|crypto\s*wallet)\b/i,
        /\b(?:send|transfer)\s+(?:bitcoin|btc|usdt|eth|ethereum|crypto)\b/i
      ]
    },
    {
      id: 'prize_lure',
      category: 'Too-Good-To-Be-True / Prize Scam',
      severity: 'high',
      baseWeight: 24,
      maxWeight: 38,
      description: 'Promises unexpected prizes, lottery winnings, or free rewards.',
      patterns: [
        /\bcongratulations[,!]?\s+you(?:'ve| have)?\s+(?:won|been selected)\b/i,
        /\byou(?:'ve| have)\s+won\b/i,
        /\b(?:lottery|sweepstakes|giveaway)\s+winner\b/i,
        /\bunclaimed\s+(?:funds|prize|reward|money|package)\b/i,
        /\bclaim\s+(?:your\s+)?(?:prize|reward|winnings|bonus|free\s+gift)\b/i,
        /\bfree\s+(?:iphone|macbook|gift\s*card|cash)\b/i,
        /\b(?:million\s+dollars|inheritance\s+fund)\b/i
      ]
    },
    {
      id: 'authority_impersonation',
      category: 'Authority / Delivery / Tech Support Lure',
      severity: 'medium',
      baseWeight: 20,
      maxWeight: 34,
      description: 'Invokes government agencies, legal threats, parcel delivery issues, or fake tech support.',
      patterns: [
        /\b(?:arrest\s+warrant|legal\s+action|lawsuit|court\s+summons|tax\s+fraud)\b/i,
        /\b(?:irs|internal\s+revenue|social\s+security\s+administration|federal\s+bureau)\b/i,
        /\b(?:package|parcel|delivery)\s+(?:failed|held|pending|suspended|awaiting)\b/i,
        /\b(?:incomplete\s+address|missing\s+house\s+number|customs\s+duty)\b/i,
        /\b(?:virus|malware|trojan)\s+detected\b/i,
        /\byour\s+(?:computer|device|pc|phone)\s+(?:is\s+)?infected\b/i,
        /\b(?:microsoft|apple|windows)\s+(?:support|security\s+team|helpline)\b/i
      ]
    },
    {
      id: 'job_advance_fee',
      category: 'Suspicious Job / Advance-Fee Phrasing',
      severity: 'medium',
      baseWeight: 18,
      maxWeight: 30,
      description: 'Uses unrealistic income claims or classic advance-fee wording.',
      patterns: [
        /\bearn\s+\$?\d{3,5}\s*(?:\/|\s*per\s*)(?:day|hour|week)\b/i,
        /\bno\s+experience\s+(?:needed|required)\b/i,
        /\bwork\s+from\s+home.{0,30}(?:daily\s+pay|instant\s+payout|\$\d{3,})\b/i,
        /\b(?:kindly\s+(?:reply|revert|send|confirm)|dear\s+(?:customer|beneficiary|user))\b/i
      ]
    }
  ];

  /**
   * Computes Levenshtein edit distance between two strings.
   */
  function levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    if (m === 0) return n;
    if (n === 0) return m;

    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;

    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(
          dp[i - 1][j] + 1,
          dp[i][j - 1] + 1,
          dp[i - 1][j - 1] + cost
        );
      }
    }
    return dp[m][n];
  }

  /**
   * Computes Shannon entropy of a string to detect randomized/DGA tokens.
   */
  function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const counts = {};
    for (const ch of str) {
      counts[ch] = (counts[ch] || 0) + 1;
    }
    let entropy = 0;
    const len = str.length;
    for (const ch in counts) {
      const p = counts[ch] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  /**
   * Normalizes common leetspeak substitutions for brand lookalike comparison.
   */
  function normalizeLeetspeak(str) {
    return str
      .toLowerCase()
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/7/g, 't')
      .replace(/@/g, 'a')
      .replace(/rn/g, 'm');
  }

  /**
   * Extracts approximate registrable domain (eTLD+1) from a hostname.
   */
  function getRegistrableDomain(hostname) {
    const clean = hostname.toLowerCase().replace(/\.$/, '');
    const parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return clean;
    const lastTwo = parts.slice(-2).join('.');
    if (TWO_PART_TLDS.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return lastTwo;
  }

  /**
   * Maps numeric score [0, 100] to risk classification and metadata.
   */
  function classifyScore(score) {
    const clamped = Math.max(0, Math.min(100, Math.round(score)));
    if (clamped >= 60) {
      return {
        score: clamped,
        classification: 'Dangerous',
        summary: 'High risk indicators detected. Treat as a likely scam or phishing attempt.'
      };
    }
    if (clamped >= 25) {
      return {
        score: clamped,
        classification: 'Suspicious',
        summary: 'Multiple caution signals found. Verify through an official channel before interacting.'
      };
    }
    return {
      score: clamped,
      classification: 'Safe',
      summary: 'No common scam patterns matched. Heuristic checks cannot guarantee safety—stay cautious.'
    };
  }

  /**
   * Checks if a hostname is an IPv4, IPv6, or obfuscated numeric IP.
   */
  function detectIpHost(hostname) {
    const stripped = hostname.replace(/^\[|\]$/g, '');
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    const hexOrDecimalIp = /^(0x[0-9a-f]+|\d{7,11})$/i;
    const ipv6Regex = /^[0-9a-f:]+$/i;

    if (ipv4Regex.test(stripped)) {
      const octets = stripped.split('.').map(Number);
      if (octets.every((o) => o >= 0 && o <= 255)) {
        return { isIp: true, kind: 'IPv4 address' };
      }
    }
    if (hexOrDecimalIp.test(stripped)) {
      return { isIp: true, kind: 'Obfuscated numeric/hex IP' };
    }
    if (stripped.includes(':') && ipv6Regex.test(stripped)) {
      return { isIp: true, kind: 'IPv6 address' };
    }
    return { isIp: false, kind: null };
  }

  /**
   * Analyzes a URL for phishing, typosquatting, obfuscation, and structural red flags.
   */
  function analyzeUrl(rawInput) {
    const trimmed = (rawInput || '').trim();
    if (!trimmed) {
      return {
        valid: false,
        error: 'Please enter a URL to scan.'
      };
    }

    if (/\s/.test(trimmed)) {
      return {
        valid: false,
        error: 'URLs cannot contain spaces. Use the Message Scanner for full text.'
      };
    }

    const lowerRaw = trimmed.toLowerCase();
    // Handle dangerous non-HTTP schemes immediately
    if (/^(javascript|data|vbscript):/i.test(lowerRaw)) {
      const findings = [
        {
          category: 'Dangerous URI Scheme',
          severity: 'high',
          title: 'Executable or inline script URI scheme detected',
          description: 'Links starting with javascript:, data:, or vbscript: can execute malicious code or spoof pages.',
          matchedEvidence: trimmed.slice(0, 60)
        }
      ];
      return {
        valid: true,
        type: 'url',
        input: trimmed,
        ...classifyScore(90),
        parsed: {
          protocol: lowerRaw.split(':')[0] + ':',
          hostname: 'N/A (inline scheme)',
          registrableDomain: 'N/A',
          tld: 'N/A',
          port: 'Default',
          path: trimmed.slice(0, 80),
          query: ''
        },
        findings,
        recommendations: [
          'Do not open or paste javascript: or data: links into your browser address bar.',
          'Delete or report the source that sent this link.'
        ],
        disclaimer: DISCLAIMER_TEXT
      };
    }

    const hasExplicitScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
    const candidate = hasExplicitScheme ? trimmed : 'https://' + trimmed;

    let parsedUrl;
    try {
      parsedUrl = new URL(candidate);
    } catch (_err) {
      return {
        valid: false,
        error: 'Invalid URL format. Example: https://example.com/login'
      };
    }

    const hostname = parsedUrl.hostname.toLowerCase();
    if (!hostname || (!hostname.includes('.') && hostname !== 'localhost' && !detectIpHost(hostname).isIp)) {
      return {
        valid: false,
        error: 'Please enter a complete domain or IP address (e.g., example.com).'
      };
    }

    let score = 0;
    const findings = [];
    const recommendations = new Set();

    const addFinding = (points, finding) => {
      score += points;
      findings.push(finding);
    };

    // 1. Unencrypted HTTP check (only if user explicitly wrote http://)
    if (hasExplicitScheme && parsedUrl.protocol === 'http:') {
      addFinding(15, {
        category: 'Transport Security',
        severity: 'medium',
        title: 'Unencrypted HTTP connection',
        description: 'This URL uses HTTP instead of HTTPS. Data sent on this page is not encrypted in transit.',
        matchedEvidence: 'http://'
      });
      recommendations.add('Never enter passwords, banking details, or personal info on HTTP pages.');
    }

    // 2. Credential / @ trap in authority
    const authoritySection = candidate.replace(/^[a-z]+:\/\//i, '').split(/[/?#]/)[0];
    if (parsedUrl.username || parsedUrl.password || authoritySection.includes('@')) {
      addFinding(45, {
        category: 'Authority Obfuscation',
        severity: 'high',
        title: 'Embedded "@" credential/redirect trick in URL',
        description: 'Browsers ignore text before "@" and navigate to the domain after "@". Attackers use this to disguise the true destination.',
        matchedEvidence: authoritySection
      });
      recommendations.add('Ignore the part before "@" — check the actual domain after it.');
    }

    // 3. Raw IP host check
    const ipCheck = detectIpHost(hostname);
    if (ipCheck.isIp) {
      addFinding(40, {
        category: 'Host Anomaly',
        severity: 'high',
        title: `Direct ${ipCheck.kind} used instead of a domain name`,
        description: 'Legitimate services rarely ask users to log in or verify accounts via raw IP addresses.',
        matchedEvidence: hostname
      });
      recommendations.add('Avoid entering credentials on raw IP-based URLs.');
    }

    // 4. Non-standard port check
    if (parsedUrl.port && parsedUrl.port !== '80' && parsedUrl.port !== '443') {
      addFinding(20, {
        category: 'Network Port',
        severity: 'medium',
        title: `Non-standard port :${parsedUrl.port}`,
        description: 'Standard public websites use ports 80 or 443. Unusual ports can indicate temporary or unauthorized servers.',
        matchedEvidence: `:${parsedUrl.port}`
      });
    }

    // 5. Punycode / Non-ASCII homoglyph check
    if (hostname.includes('xn--')) {
      addFinding(35, {
        category: 'Homograph Risk',
        severity: 'high',
        title: 'Punycode (IDN) domain detected (xn--)',
        description: 'Punycode can render lookalike international characters to impersonate trusted brands.',
        matchedEvidence: hostname
      });
      recommendations.add('Inspect the exact spelling of the domain carefully before trusting it.');
    }

    const rawAuthority = candidate.replace(/^[a-z]+:\/\//i, '').split('/')[0];
    if (/[^\x00-\x7F]/.test(rawAuthority)) {
      addFinding(45, {
        category: 'Homograph Risk',
        severity: 'high',
        title: 'Non-ASCII lookalike characters in domain',
        description: 'Domain contains non-ASCII characters (potential Unicode homoglyph spoofing).',
        matchedEvidence: rawAuthority
      });
    }

    const registrableDomain = ipCheck.isIp ? hostname : getRegistrableDomain(hostname);
    const domainParts = hostname.split('.').filter(Boolean);
    const tld = ipCheck.isIp ? 'N/A' : domainParts[domainParts.length - 1];

    // 6. URL Shortener check
    if (URL_SHORTENERS.has(registrableDomain)) {
      addFinding(30, {
        category: 'Obfuscated Destination',
        severity: 'medium',
        title: `URL shortener (${registrableDomain}) hides final destination`,
        description: 'Shortened links mask where you will actually land, making them common in SMS and email phishing.',
        matchedEvidence: registrableDomain
      });
      recommendations.add('Expand shortened URLs with a link preview tool before clicking.');
    }

    // 7. High-risk / frequently abused TLD
    if (!ipCheck.isIp && HIGH_RISK_TLDS.has(tld)) {
      addFinding(22, {
        category: 'Domain Reputation Signal',
        severity: 'medium',
        title: `Frequently abused top-level domain (.${tld})`,
        description: `The .${tld} TLD has a disproportionately high rate of disposable phishing domains due to low cost or lax registration.`,
        matchedEvidence: `.${tld}`
      });
    }

    // 8. Brand impersonation & typosquatting check
    if (!ipCheck.isIp) {
      let brandFlagged = false;
      const normalizedHost = normalizeLeetspeak(hostname);
      const hostLabels = domainParts.slice(0, -1); // exclude TLD

      for (const brand of PROTECTED_BRANDS) {
        const isOfficial = brand.officialDomains.some(
          (official) => registrableDomain === official || hostname === official
        );
        if (isOfficial) {
          brandFlagged = false;
          break;
        }

        // Check if brand name appears in subdomain or hyphenated/leetspeak domain
        const brandHostMatch =
          brand.name.length >= 6
            ? normalizedHost.includes(brand.name)
            : new RegExp(`(?:^|[.-])${brand.name}(?:$|[.-])`).test(normalizedHost);

        if (brandHostMatch) {
          addFinding(42, {
            category: 'Brand Impersonation',
            severity: 'high',
            title: `Possible ${brand.name} impersonation in domain`,
            description: `The domain references "${brand.name}" (or a leetspeak variant) but does not belong to an official ${brand.name} root domain.`,
            matchedEvidence: hostname
          });
          recommendations.add(`Navigate directly to the official ${brand.name} website by typing it yourself.`);
          brandFlagged = true;
          break;
        }

        // Check Levenshtein distance against domain labels for typosquatting
        if (brand.name.length >= 5) {
          const maxDist = brand.name.length >= 7 ? 2 : 1;
          for (const label of hostLabels) {
            if (COMMON_SAFE_LABELS.has(label)) continue;
            if (label.length >= 4 && Math.abs(label.length - brand.name.length) <= maxDist) {
              const dist = levenshtein(normalizeLeetspeak(label), brand.name);
              if (dist > 0 && dist <= maxDist) {
                addFinding(38, {
                  category: 'Typosquatting',
                  severity: 'high',
                  title: `Domain label "${label}" closely resembles "${brand.name}"`,
                  description: 'Typosquatted domains swap or drop 1–2 characters to trick users who glance quickly.',
                  matchedEvidence: label
                });
                recommendations.add(`Double-check spelling—this looks like a lookalike for ${brand.name}.`);
                brandFlagged = true;
                break;
              }
            }
          }
        }
        if (brandFlagged) break;
      }
    }

    // 9. Subdomain depth & hyphen clutter
    if (!ipCheck.isIp && domainParts.length >= 4) {
      addFinding(18, {
        category: 'Domain Structure',
        severity: 'medium',
        title: `Excessive subdomain depth (${domainParts.length} levels)`,
        description: 'Phishing links often stack misleading subdomains before an unrelated root domain.',
        matchedEvidence: hostname
      });
    }

    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      addFinding(15, {
        category: 'Domain Structure',
        severity: 'medium',
        title: `Unusually high number of hyphens (${hyphenCount}) in domain`,
        description: 'Legitimate organizations rarely stack three or more hyphens in primary web domains.',
        matchedEvidence: hostname
      });
    }

    // 10. High entropy / DGA-like domain token
    if (!ipCheck.isIp && domainParts.length >= 2) {
      const mainLabel = domainParts[domainParts.length - 2];
      const entropy = shannonEntropy(mainLabel);
      if (mainLabel.length >= 14 && entropy >= 3.85) {
        addFinding(18, {
          category: 'Domain Randomness',
          severity: 'medium',
          title: 'Random or auto-generated domain pattern',
          description: 'Long, high-entropy domain labels are frequently generated automatically for short-lived scam campaigns.',
          matchedEvidence: mainLabel
        });
      }
    }

    // 11. Suspicious path/query phishing terms
    const pathAndQuery = (parsedUrl.pathname + parsedUrl.search).toLowerCase();
    const matchedPathTerms = SUSPICIOUS_PATH_TERMS.filter((term) => pathAndQuery.includes(term));
    const isAnyOfficialBrand = PROTECTED_BRANDS.some((b) =>
      b.officialDomains.includes(registrableDomain)
    );

    if (matchedPathTerms.length > 0 && !isAnyOfficialBrand) {
      const pts = matchedPathTerms.length >= 2 ? 22 : 12;
      addFinding(pts, {
        category: 'Suspicious Path / Query',
        severity: matchedPathTerms.length >= 2 ? 'medium' : 'low',
        title: 'Credential or verification keywords in URL path',
        description: 'The path or query contains account/security action terms often used on credential-harvesting pages.',
        matchedEvidence: matchedPathTerms.slice(0, 4).join(', ')
      });
    }

    // 12. Open redirect parameters
    const redirectHits = [];
    for (const [key, val] of parsedUrl.searchParams.entries()) {
      if (OPEN_REDIRECT_PARAMS.includes(key.toLowerCase()) && /^https?:\/\//i.test(val)) {
        redirectHits.push(`${key}=${val.slice(0, 40)}`);
      }
    }
    if (redirectHits.length > 0) {
      addFinding(25, {
        category: 'Open Redirect Risk',
        severity: 'high',
        title: 'External redirect parameter detected in query string',
        description: 'This link passes another URL inside a query parameter, which can bounce victims to a malicious site.',
        matchedEvidence: redirectHits[0]
      });
      recommendations.add('Inspect any destination URLs embedded inside query parameters.');
    }

    // 13. Executable or risky file download extension
    const lowerPath = parsedUrl.pathname.toLowerCase();
    const matchedExt = EXECUTABLE_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
    if (matchedExt) {
      addFinding(45, {
        category: 'Malicious Payload Risk',
        severity: 'high',
        title: `Direct link to executable or archive file (${matchedExt})`,
        description: `Downloading and running ${matchedExt} files from unverified links can infect your device with malware.`,
        matchedEvidence: parsedUrl.pathname
      });
      recommendations.add('Never run executable files (.exe, .apk, .bat, .scr) from unsolicited messages.');
    }

    // 14. Very long URL check
    if (trimmed.length > 120) {
      addFinding(10, {
        category: 'URL Obfuscation',
        severity: 'low',
        title: `Long URL (${trimmed.length} characters)`,
        description: 'Excessively long URLs can hide suspicious parameters or domains off-screen on mobile devices.',
        matchedEvidence: `${trimmed.length} chars`
      });
    }

    if (findings.length === 0) {
      findings.push({
        category: 'Baseline Checks Passed',
        severity: 'info',
        title: 'No structural phishing or URL obfuscation indicators detected',
        description: 'Checked protocol, IP usage, homoglyphs, typosquatting, abused TLDs, open redirects, and dangerous file extensions.',
        matchedEvidence: registrableDomain
      });
      recommendations.add('Still verify the sender and inspect the domain before entering sensitive data.');
    } else if (recommendations.size === 0) {
      recommendations.add('Verify the website independently via a bookmark or search engine rather than clicking directly.');
    }

    return {
      valid: true,
      type: 'url',
      input: trimmed,
      ...classifyScore(score),
      parsed: {
        protocol: parsedUrl.protocol,
        hostname,
        registrableDomain,
        tld,
        port: parsedUrl.port || 'Default',
        path: parsedUrl.pathname || '/',
        query: parsedUrl.search || '(none)'
      },
      findings,
      recommendations: Array.from(recommendations),
      disclaimer: DISCLAIMER_TEXT
    };
  }

  /**
   * Extracts URLs from free-form text messages.
   */
  function extractUrlsFromText(text) {
    const urlRegex = /(?:https?:\/\/|www\.)[^\s<>"')\]}]+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|xyz|top|tk|ml|ga|cf|gq|info|biz|io|co|click|zip|icu|buzz|me|app)(?:\/[^\s<>"')\]}]*)?/gi;
    const rawMatches = text.match(urlRegex) || [];
    const cleaned = rawMatches.map((u) => u.replace(/[.,!?;:]+$/, ''));
    return Array.from(new Set(cleaned));
  }

  /**
   * Analyzes a text message (SMS, email, DM) for scam and phishing indicators.
   */
  function analyzeMessage(rawText) {
    const text = (rawText || '').trim();
    if (!text) {
      return {
        valid: false,
        error: 'Please enter or paste a message to analyze.'
      };
    }

    let score = 0;
    const findings = [];
    const recommendations = new Set();
    const matchedCategories = new Set();
    const matchedTokens = new Set();

    // 1. Evaluate weighted rule groups
    for (const group of MESSAGE_RULE_GROUPS) {
      const hits = [];
      for (const regex of group.patterns) {
        const match = text.match(regex);
        if (match && match[0]) {
          hits.push(match[0]);
          matchedTokens.add(match[0]);
        }
      }

      if (hits.length > 0) {
        matchedCategories.add(group.id);
        const points = Math.min(group.maxWeight, group.baseWeight + (hits.length - 1) * 6);
        score += points;
        findings.push({
          category: group.category,
          severity: group.severity,
          title: `${group.category} indicators found (${hits.length})`,
          description: group.description,
          matchedEvidence: hits.slice(0, 4).join(' | ')
        });
      }
    }

    // 2. Invisible Unicode / zero-width obfuscation check
    const zeroWidthMatches = text.match(/[\u200B-\u200D\uFEFF]/g);
    if (zeroWidthMatches && zeroWidthMatches.length > 0) {
      score += 22;
      matchedCategories.add('obfuscation');
      findings.push({
        category: 'Text Obfuscation',
        severity: 'high',
        title: `Hidden zero-width characters detected (${zeroWidthMatches.length})`,
        description: 'Invisible Unicode characters are often inserted inside words to evade spam filters.',
        matchedEvidence: `${zeroWidthMatches.length} invisible character(s)`
      });
    }

    // 3. Excessive ALL CAPS shouting check
    const alphaChars = text.match(/[a-zA-Z]/g) || [];
    const upperChars = text.match(/[A-Z]/g) || [];
    if (alphaChars.length >= 25 && upperChars.length / alphaChars.length > 0.45) {
      score += 10;
      findings.push({
        category: 'Formatting Signal',
        severity: 'low',
        title: 'Heavy use of ALL CAPS text',
        description: 'High uppercase ratio is frequently used to create false urgency or alarm.',
        matchedEvidence: `${Math.round((upperChars.length / alphaChars.length) * 100)}% uppercase`
      });
    }

    // 4. Excessive punctuation
    if (/[!?$]{3,}/.test(text)) {
      score += 8;
      findings.push({
        category: 'Formatting Signal',
        severity: 'low',
        title: 'Excessive exclamation or currency punctuation',
        description: 'Repeated symbols (e.g., "!!!", "$$$") are common in promotional spam and lure messages.',
        matchedEvidence: (text.match(/[!?$]{3,}/) || ['!!!'])[0]
      });
    }

    // 5. Phone callback lure check (phone number + urgency/support)
    const phoneMatch = text.match(/(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}/);
    if (phoneMatch && (matchedCategories.has('urgency') || matchedCategories.has('authority_impersonation') || matchedCategories.has('account_threat'))) {
      score += 14;
      findings.push({
        category: 'Callback Phishing (Vishing)',
        severity: 'medium',
        title: 'Combines urgent threat with a callback phone number',
        description: 'Scammers often invent fake invoices or account locks to trick victims into calling a fraudulent support number.',
        matchedEvidence: phoneMatch[0]
      });
      recommendations.add('Never call phone numbers inside unexpected alert messages—use the number on the back of your card or official site.');
    }

    // 6. Brand impersonation context check inside message text
    const mentionedBrands = PROTECTED_BRANDS.filter((b) =>
      new RegExp(`\\b${b.name}\\b`, 'i').test(text)
    );
    if (
      mentionedBrands.length > 0 &&
      (matchedCategories.has('urgency') ||
        matchedCategories.has('account_threat') ||
        matchedCategories.has('credential_financial') ||
        extractUrlsFromText(text).length > 0)
    ) {
      score += 12;
      const brandNames = mentionedBrands.map((b) => b.name).join(', ');
      findings.push({
        category: 'Brand Context Alert',
        severity: 'medium',
        title: `References well-known brand (${brandNames}) alongside risk cues`,
        description: 'Scammers routinely impersonate major financial, retail, and tech brands to borrow trust.',
        matchedEvidence: brandNames
      });
      recommendations.add('Log in to your account manually via the official app or bookmark—never via message links.');
    }

    // 7. Extract and analyze embedded URLs
    const extractedRawUrls = extractUrlsFromText(text);
    const analyzedUrls = extractedRawUrls
      .map((u) => analyzeUrl(u))
      .filter((res) => res && res.valid);

    if (analyzedUrls.length > 0) {
      const highestUrl = analyzedUrls.reduce((max, cur) => (cur.score > max.score ? cur : max), analyzedUrls[0]);
      if (highestUrl.score >= 60) {
        score = Math.max(score + 25, highestUrl.score);
        findings.push({
          category: 'Embedded Dangerous URL',
          severity: 'high',
          title: `Message contains a high-risk link (${highestUrl.score}/100)`,
          description: `Embedded URL "${highestUrl.input}" triggered: ${highestUrl.findings[0]?.title || 'multiple phishing indicators'}.`,
          matchedEvidence: highestUrl.input
        });
      } else if (highestUrl.score >= 25) {
        score += Math.round(highestUrl.score * 0.55);
        findings.push({
          category: 'Embedded Suspicious URL',
          severity: 'medium',
          title: `Message contains a suspicious link (${highestUrl.score}/100)`,
          description: `Embedded URL "${highestUrl.input}" showed caution signals (${highestUrl.findings[0]?.title || 'structural flags'}).`,
          matchedEvidence: highestUrl.input
        });
      } else if (matchedCategories.size > 0) {
        // Any link combined with scam phrasing adds mild caution
        score += 8;
        findings.push({
          category: 'Embedded Link + Risk Phrasing',
          severity: 'low',
          title: 'Message pairs suspicious phrasing with a clickable link',
          description: 'Even if a link looks clean structurally, be careful clicking links paired with urgent or financial requests.',
          matchedEvidence: highestUrl.input
        });
      }
      recommendations.add('Hover over or inspect links carefully before clicking; avoid entering passwords after clicking a message link.');
    }

    // 8. Multi-category synergy bonus
    if (matchedCategories.size >= 3) {
      score += 12;
      findings.push({
        category: 'Multi-Signal Pattern Overlap',
        severity: 'high',
        title: `Multiple scam tactics combined (${matchedCategories.size} categories)`,
        description: 'Combining urgency, authority threats, and credential/payment lures is a strong indicator of social engineering.',
        matchedEvidence: Array.from(matchedCategories).join(', ')
      });
    }

    // Build tailored recommendations
    if (matchedCategories.has('credential_financial')) {
      recommendations.add('Never share OTPs, PINs, CVVs, or passwords—legitimate organizations will not ask for them over SMS or email.');
    }
    if (matchedCategories.has('giftcard_crypto')) {
      recommendations.add('No legitimate government agency, employer, or support desk demands payment in gift cards or cryptocurrency.');
    }
    if (matchedCategories.has('prize_lure')) {
      recommendations.add('Be skeptical of unexpected prizes or giveaways, especially if they ask for a fee or personal data.');
    }

    if (findings.length === 0) {
      findings.push({
        category: 'Baseline Checks Passed',
        severity: 'info',
        title: 'No common scam keywords or phishing patterns matched',
        description: 'Checked urgency pressure, account threats, OTP/payment harvesting, gift card/crypto lures, impersonation, and embedded URLs.',
        matchedEvidence: '0 patterns matched'
      });
      recommendations.add('If the sender is unknown or asks for money, data, or unusual favors, still verify through another channel.');
    } else if (recommendations.size === 0) {
      recommendations.add('Verify the sender independently before replying or clicking anything.');
    }

    return {
      valid: true,
      type: 'message',
      input: text,
      ...classifyScore(score),
      findings,
      extractedUrls: analyzedUrls,
      matchedTokens: Array.from(matchedTokens),
      recommendations: Array.from(recommendations),
      disclaimer: DISCLAIMER_TEXT
    };
  }

  const SAMPLES = {
    messages: [
      {
        id: 'msg-danger-bank',
        label: 'Bank Phishing SMS',
        expected: 'Dangerous',
        text: 'URGENT: Your Chase account has been temporarily suspended due to unauthorized login activity. Verify your identity within 24 hours or your account will be closed. Confirm OTP & billing here: http://chase-verify-security.xyz/login?redirect=http://steal.tk'
      },
      {
        id: 'msg-danger-crypto',
        label: 'Gift Card / Crypto Scam',
        expected: 'Dangerous',
        text: 'CONGRATULATIONS you won a Free iPhone 16 & $2,500 BTC giveaway!!! Act now—connect your crypto wallet seed phrase or send a $50 Apple gift card for processing fee within 12 hours!!!'
      },
      {
        id: 'msg-suspicious-delivery',
        label: 'Suspicious Delivery Alert',
        expected: 'Suspicious',
        text: 'USPS Notice: Your package delivery is pending due to an incomplete address. Update your details here to avoid return: https://bit.ly/3xTrackParcel'
      },
      {
        id: 'msg-safe-team',
        label: 'Normal Team Message',
        expected: 'Safe',
        text: 'Hey Alex, thanks for sending over the hackathon slides! Let us meet at 3:00 PM tomorrow in Room 204 to rehearse the demo.'
      }
    ],
    urls: [
      {
        id: 'url-danger-typo',
        label: 'Typosquatted PayPal Link',
        expected: 'Dangerous',
        url: 'http://paypa1-security-verify.xyz/webscr/login?redirect=http://evil.tk'
      },
      {
        id: 'url-danger-ip',
        label: 'IP + Executable Payload',
        expected: 'Dangerous',
        url: 'http://192.168.1.45:8080/microsoft/security-patch.exe'
      },
      {
        id: 'url-suspicious-short',
        label: 'Shortened URL',
        expected: 'Suspicious',
        url: 'https://bit.ly/4xPromoOffer'
      },
      {
        id: 'url-safe-mdn',
        label: 'Official Documentation URL',
        expected: 'Safe',
        url: 'https://developer.mozilla.org/en-US/docs/Web/Security'
      }
    ]
  };

  return {
    analyzeMessage,
    analyzeUrl,
    extractUrlsFromText,
    classifyScore,
    SAMPLES,
    DISCLAIMER_TEXT
  };
});
