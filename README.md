# AI Phishing Email Analyzer

A web app that checks raw emails for phishing indicators, scores the risk, maps findings to MITRE ATT&CK, and uses Google Gemini to explain the results in plain language.

**Live demo:** [Phishing Analyzer](https://jax-phishing-analyzer.streamlit.app/)

![Phishing analysis result](screenshots/phishing_result.png)

---

## Overview

Phishing is one of the most common ways attackers get into organizations, especially in financial services. Many phishing emails can be identified by technical signs, like failed sender authentication, a reply address on a different domain, or a link that shows one website but goes to another. These signs are hidden from most users and take time for IT staff to check by hand.

This tool reads the raw source of an email, runs rule-based checks on its headers, links, content, and attachments, and produces a risk score and verdict. Google Gemini then explains the findings so a non-technical user can understand why an email is suspicious and what to do about it.

**Rules decide the verdict. AI only explains it.** The score always comes from the same tested rules, so results are consistent and can't be changed by the AI or by instructions hidden inside an email.

---

## Features

- **Two ways to input an email:** paste raw source or upload an `.eml` file
- **Header analysis:** SPF, DKIM, and DMARC results, Reply-To and Return-Path mismatches, and display name impersonation
- **Link analysis:** links whose text hides the real destination, raw IP links, URL shorteners, punycode, and brand lookalike domains
- **Content analysis:** urgent or threatening language and requests for passwords or financial details
- **Attachment analysis:** executable, script, HTML, and macro-enabled files, double extensions, and archives (files are never opened)
- **Risk scoring:** a weighted score with a Low, Medium, or High verdict
- **MITRE ATT&CK mapping:** each finding linked to the relevant technique
- **AI explanation:** a plain-language summary and recommended next steps from Google Gemini
- **Rules-only fallback:** the app still works if the AI is unavailable or no API key is set
- **Report export:** download a Markdown report (with defanged URLs, safe to share) or a JSON report (for other tools)
- **Sample emails:** one-click phishing and legitimate examples for testing

---

## How It Works

```
raw email → parser → header / link / content checks → scoring → Gemini explanation → report
```

1. **Parse:** the email is split into headers, plain-text and HTML bodies, links (with both their visible text and real destination), and attachment names.
2. **Check:** three modules run rule-based checks. Each problem found becomes a finding with a severity, evidence, and ATT&CK technique.
3. **Score:** each rule adds points by severity (low 10, medium 20, high 35), counted once per rule. Below 30 is Low, 30–59 is Medium, and 60 or more is High.
4. **Explain:** the findings and a short excerpt of the email are sent to Gemini, which explains them for a non-technical reader.
5. **Report:** results are shown on screen and can be downloaded.

### Security Design

- **Prompt injection protection:** the email excerpt is marked as untrusted data, and the AI is told never to follow instructions inside it. Because the verdict is already decided by the rules, a manipulated AI response can't change the score.
- **No clickable attacker links:** evidence is shown as plain code text, and URLs in the AI explanation and Markdown report are defanged (`http` becomes `hxxp`).
- **Privacy:** emails are not stored, only an 800-character excerpt is sent to the AI, and input is limited to 1 MB.
- **Secrets:** the API key is kept in `.env` locally and in Streamlit secrets when deployed, and is never committed.
- **Safe testing data:** sample emails use fictional companies, reserved `.example` domains, and documentation IP ranges.

### Detection Rules

| Rule                                                               | What it detects                                                 | Severity | ATT&CK    |
| ------------------------------------------------------------------ | --------------------------------------------------------------- | -------- | --------- |
| HDR-DMARC-FAIL                                                     | Email fails the sending domain's DMARC policy                   | High     | T1566     |
| HDR-SPF-FAIL                                                       | Sending server not authorized for the domain                    | Medium   | T1566     |
| HDR-DKIM-FAIL                                                      | Invalid signature or altered message                            | Medium   | T1566     |
| HDR-SPF / DKIM / DMARC-MISSING, HDR-SPF-SOFTFAIL, HDR-AUTH-MISSING | Authentication results weak or missing                          | Low      | — / T1566 |
| HDR-REPLYTO-MISMATCH                                               | Replies go to a different domain than the sender                | Medium   | T1566     |
| HDR-RETURNPATH-MISMATCH                                            | Bounce address on a different domain                            | Low      | —         |
| HDR-DISPLAYNAME-BRAND                                              | Display name uses a brand the sender doesn't belong to          | High     | T1656     |
| HDR-DISPLAYNAME-EMAIL                                              | Display name shows a different email address                    | High     | T1656     |
| URL-TEXT-MISMATCH                                                  | Link shows one website but goes to another                      | High     | T1566.002 |
| URL-PUNYCODE                                                       | Internationalized domain that can disguise lookalike characters | High     | T1566.002 |
| URL-IP-ADDRESS                                                     | Link points to a raw IP address                                 | Medium   | T1566.002 |
| URL-SHORTENER                                                      | Shortened link hides the destination                            | Medium   | T1566.002 |
| URL-BRAND-LOOKALIKE                                                | Brand name used in an unrelated domain                          | Medium   | T1566.002 |
| URL-NO-HTTPS                                                       | Link is not encrypted                                           | Low      | —         |
| CNT-CREDENTIAL-REQUEST                                             | Asks for passwords, account verification, or financial details  | High     | T1598     |
| CNT-URGENCY                                                        | Urgent or threatening language                                  | Medium   | T1566     |
| ATT-DOUBLE-EXTENSION                                               | Dangerous file disguised as a document (`invoice.pdf.exe`)      | High     | T1566.001 |
| ATT-RISKY-TYPE                                                     | Executable, script, HTML, or macro-enabled attachment           | High     | T1566.001 |
| ATT-ARCHIVE                                                        | Compressed archive that can hide files                          | Medium   | T1566.001 |

---

## Screenshots

| Home page                          | Phishing result                                     |
| ---------------------------------- | --------------------------------------------------- |
| ![Home page](screenshots/home.png) | ![Phishing result](screenshots/phishing_result.png) |

| AI explanation                                    | Legitimate email result                                 |
| ------------------------------------------------- | ------------------------------------------------------- |
| ![AI explanation](screenshots/ai_explanation.png) | ![Legitimate result](screenshots/legitimate_result.png) |

---

## Technologies

| Area                     | Technology                         |
| ------------------------ | ---------------------------------- |
| Language                 | Python 3.11                        |
| Interface                | Streamlit                          |
| Email parsing            | Python `email` standard library    |
| HTML parsing             | BeautifulSoup                      |
| AI                       | Google Gemini API (`google-genai`) |
| Configuration            | python-dotenv                      |
| Testing                  | pytest (49 tests)                  |
| Deployment               | Streamlit Community Cloud          |
| AI development assistant | Claude                             |

---

## Installation

**Requirements:** Python 3.11 or newer and a free [Google Gemini API key](https://aistudio.google.com/).

```bash
git clone https://github.com/jaxridd/phishing-email-analyzer.git
cd phishing-email-analyzer
python -m pip install -r requirements.txt
```

Create a `.env` file in the project folder (copy `.env.example`) and add your key:

```
GEMINI_API_KEY=your-api-key-here
```

The app runs without a key, but only shows rules-only summaries.

Start the app:

```bash
python -m streamlit run app.py
```

---

## Usage

1. Click **Phishing example** or **Legitimate example** to load a sample, or paste the raw source of a real email:
   - **Gmail:** open the email, click the three-dot menu, and choose **Show original**
   - **Outlook:** open the email and choose **View message source** (or **View > View message details**)
2. Or upload an `.eml` file.
3. Leave **Include AI explanation** on for a Gemini summary, or turn it off for rules-only results.
4. Click **Analyze**.
5. Review the verdict, findings, and explanation, then download a Markdown or JSON report if needed.

Do not paste emails containing sensitive personal information.

---

## Testing

```bash
python -m pytest
```

The 49 tests cover the parser, every check module, scoring, the AI module, and report generation. They include false-positive tests that confirm legitimate emails are not flagged, and they use mocking so no test calls the real Gemini API.

---

## Project Structure

```
phishing-email-analyzer/
├── app.py                  # Streamlit interface
├── analyzer/
│   ├── models.py           # shared data classes
│   ├── parser.py           # email parsing and input validation
│   ├── header_checks.py    # authentication and sender checks
│   ├── url_checks.py       # link checks
│   ├── content_checks.py   # language and attachment checks
│   ├── scoring.py          # score, verdict, ATT&CK techniques
│   ├── llm.py              # Gemini explanation and fallback
│   ├── report.py           # Markdown and JSON export
│   └── pipeline.py         # runs the full analysis
├── samples/                # synthetic test emails
├── tests/                  # pytest test suite
├── screenshots/            # README images
├── docs/
│   ├── planning.md         # project planning document
│   └── ai_usage_log.md     # AI-assisted development log
├── requirements.md         # requirements specification
├── requirements.txt        # Python dependencies
└── pytest.ini              # test configuration
```

---

## AI-Assisted Development

This project was built using Claude as a development assistant across planning, design, implementation, debugging, testing, and documentation. Every AI interaction is recorded in the [AI usage log](docs/ai_usage_log.md), including the prompt, a summary of the response, my modifications, and the result.

- [Planning document](docs/planning.md)
- [Requirements specification](requirements.md)
- [AI usage log](docs/ai_usage_log.md)

---

## Limitations

- Domain comparison uses the last two parts of a domain, so domains like `example.co.uk` may be grouped incorrectly.
- Brand impersonation checks use a fixed list of commonly spoofed brands.
- Link and attachment checks are based on structure and file names only. Links are not visited and attachments are not scanned.
- Authentication results depend on the receiving mail server adding an `Authentication-Results` header.
- The tool supports, but does not replace, human judgment and an organization's security processes.

---

## Future Enhancements

- Check links and file hashes against threat intelligence services like URLhaus or VirusTotal
- Use the Public Suffix List for accurate domain comparison
- Detect lookalike domains with character similarity (for example, `paypa1.com`)
- Support Outlook `.msg` files
- Batch analysis of multiple emails
- Integrate with a mailbox or ticketing system for automatic triage

---

## Author

**Jax Riddell**
B.S. Computer Science, Lamar University
[Portfolio](https://jaxridd.github.io/github-portfolio/) · [GitHub](https://github.com/jaxridd)
