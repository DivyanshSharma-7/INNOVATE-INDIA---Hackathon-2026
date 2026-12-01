# ScamShield AI

**ScamShield AI** is a lightweight, client-side cybersecurity dashboard for detecting common scam messages, phishing attempts, and suspicious URLs. Built as a beginner-friendly hackathon MVP using pure HTML, CSS, and JavaScript—with zero external API keys or backend setup required.

> [!WARNING]
> **Important Limitation:** ScamShield AI uses local keyword patterns and structural URL heuristics. A **"Safe"** score (`0–24`) only means no common scam indicators matched—it **does NOT guarantee** that a message or link is legitimate or safe. Always verify sensitive requests independently.

---

## Features

- **Dark Navy Cybersecurity Dashboard** — Clean, responsive SOC-inspired interface with KPI counters and smooth animations.
- **Message Scam Detector** — Analyzes SMS, emails, and chat messages across weighted threat categories:
  - Urgency & panic pressure
  - Account lockout / suspension threats
  - Credential, OTP, and financial harvesting
  - Gift card & cryptocurrency lures
  - Fake prizes, delivery alerts, and authority/tech-support impersonation
  - Invisible Unicode obfuscation & callback phishing patterns
  - Automatic extraction and scanning of embedded URLs
- **URL Threat Scanner** — Parses and inspects URLs locally without visiting them:
  - Unencrypted `http://` and dangerous URI schemes (`javascript:`, `data:`)
  - Credential `@` authority tricks, raw/obfuscated IP addresses, and non-standard ports
  - Punycode (`xn--`) and non-ASCII homograph detection
  - Brand impersonation & Levenshtein typosquatting checks (e.g., `paypa1`, `chase-verify`)
  - URL shorteners, frequently abused TLDs, open redirects, and executable file extensions
- **0–100 Risk Score & Classification** — Categorizes inputs as **Safe** (`0–24`), **Suspicious** (`25–59`), or **Dangerous** (`60–100`) with animated gauge feedback.
- **Clear Explanations** — Lists exact findings, severity levels, matched evidence, and recommended next steps.
- **LocalStorage History** — Automatically saves scan history in the browser with search, risk-level filters, re-scan, delete, clear all, and JSON export.
- **Built-In Samples** — One-click sample messages and URLs for quick demos and testing.
- **Mobile-Friendly** — Responsive layout for desktop, tablet, and phone screens.

---

## Tech Stack

- **HTML5** — Semantic dashboard structure and accessible controls
- **CSS3** — Custom dark navy cybersecurity theme, responsive CSS Grid/Flexbox, SVG gauge animations
- **Vanilla JavaScript** — Modular detection engine (`js/detector.js`), `localStorage` manager (`js/storage.js`), and UI controller (`js/app.js`)
- **Node.js Built-in Test Runner** *(dev/testing only)* — Zero-dependency unit tests in `tests/detector.test.js`

---

## Project Structure

```text
ScamShield AI/
├── index.html             # Main cybersecurity dashboard
├── styles.css             # Dark navy theme & responsive styles
├── js/
│   ├── detector.js        # Heuristic message & URL detection engine
│   ├── storage.js         # localStorage persistence & statistics
│   └── app.js             # Dashboard UI controller & event handling
├── tests/
│   └── detector.test.js   # Automated unit tests for detection & storage
├── .gitignore
└── README.md
```

---

## How to Run Locally

### Option 1: Open Directly in a Browser (Fastest)
1. Open the project folder (`ScamShield AI`).
2. Double-click `index.html` to open it in Chrome, Edge, Firefox, or Safari.

### Option 2: Run with a Local Development Server (Recommended for Demos)
Using Python (pre-installed on most systems):

```bash
python -m http.server 8000
```

Then open [http://localhost:8000](http://localhost:8000) in your browser.

---

## Running Automated Tests

Requires Node.js (v18+):

```bash
node --test tests/detector.test.js
```

---

## Privacy & Security

- **No API Keys Required** — Everything runs locally inside your browser.
- **Zero Data Transmission** — Scanned messages, URLs, and history never leave your device.
- **XSS-Safe Rendering** — Scan results and history items are rendered with `textContent` rather than raw HTML interpolation.
