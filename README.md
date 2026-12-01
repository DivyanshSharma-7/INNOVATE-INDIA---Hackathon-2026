# ScamShield AI

**ScamShield AI** is a lightweight, client-side cybersecurity dashboard designed to detect common scam messages, phishing attempts, and suspicious URLs. It is built using HTML, CSS, and JavaScript as a beginner-friendly hackathon project.

> **Important Disclaimer:** ScamShield AI uses keyword-based detection and URL analysis techniques. A "Safe" result does not guarantee that a message or link is legitimate. Always verify suspicious requests independently.

## Features

- **Cybersecurity Dashboard:** A modern, responsive dashboard with scan statistics.
- **Message Scam Detector:** Analyzes SMS, emails, and chat messages to identify suspicious patterns.
- **URL Threat Scanner:** Checks URLs for common phishing indicators and suspicious structures without visiting them.
- **Risk Score:** Provides a score from 0 to 100.
- **Threat Classification:** Categorizes results as:
  - Safe (0–24)
  - Suspicious (25–59)
  - Dangerous (60–100)
- **Detection Explanations:** Displays suspicious patterns and recommended actions.
- **Scan History:** Saves previous scans locally using browser localStorage.
- **Sample Inputs:** Includes sample messages and URLs for demonstrations.
- **Responsive Design:** Supports desktop, tablet, and mobile screens.

## Tech Stack

| Technology | Purpose |
|---|---|
| HTML5 | Dashboard structure |
| CSS3 | Styling and responsive design |
| JavaScript | Scam detection and application logic |
| Node.js | Running automated tests |

## Project Structure

```text
ScamShield AI/
├── index.html
├── styles.css
├── js/
│   ├── detector.js
│   ├── storage.js
│   └── app.js
├── tests/
│   └── detector.test.js
├── .gitignore
└── README.md
```

## How to Run Locally

**Option 1: Open directly**

1. Open the ScamShield AI project folder.
2. Double-click `index.html`.
3. The application will open in your web browser.

**Option 2: Using a local server**

Open the terminal in the project folder and run:

```bash
python -m http.server 8000
```

Then visit:

```text
http://localhost:8000
```

## Running Automated Tests

Make sure Node.js is installed, then run:

```bash
node --test tests/detector.test.js
```

## Privacy and Security

- No external API keys are required.
- Scanned messages and URLs are processed locally in the browser.
- Scan history is stored using browser localStorage.
- The application does not intentionally transmit scanned content to an external server.

## Future Improvements

- Integration with trusted threat intelligence APIs.
- Improved machine-learning-based scam detection.
- Real-time threat database updates.
- Browser extension support.
- More advanced phishing detection.

## Project Information

**Project Name:** ScamShield AI  
**Category:** Cybersecurity  
**Project Type:** Hackathon MVP  
**Technologies:** HTML, CSS, JavaScript