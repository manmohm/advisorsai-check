# advisorsai-check

[الدليل بالعربية](README.ar.md)

[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/advisorsai-ai-en-services-html)
[![skills.sh](https://skills.sh/b/manmohm/advisorsai-check)](https://skills.sh/manmohm/advisorsai-check)

**Does a public page expose the declared machine-readable basics that answer engines can use?**

One command. No API key, no account, no signup.

**In your browser, nothing to install:** paste one page address here:
[https://advisorsai.ai/en-readiness-sheet.html](https://advisorsai.ai/en-readiness-sheet.html?utm_source=github&utm_medium=social&utm_campaign=free_check)

**After the technical check, try two free exercises**

- [Read the page as a buyer](https://advisorsai-buyer-questions.manmohm.chatgpt.site/?lang=en). Can someone tell what they’ll pay and what they’ll receive? Answer six questions and download a brief for your team.
- [Check whether AI answers mention your brand](https://advisorsai-buyer-questions.manmohm.chatgpt.site/mentions.html?lang=en). Ask a buyer’s question without naming your company, then paste public answers to compare mentions. Use the four-week plan to track what changes.

**Inside your agent:**

```bash
npx skills add manmohm/advisorsai-check
```

```text
/plugin marketplace add manmohm/advisorsai-check
```

```bash
# one-off, nothing left behind (needs pipx: python -m pip install pipx)
pipx run --spec git+https://github.com/manmohm/advisorsai-check advisorsai-check example.com

# or install once
pipx install git+https://github.com/manmohm/advisorsai-check
advisorsai-check example.com
```

<details><summary>From a clone</summary>

```bash
git clone https://github.com/manmohm/advisorsai-check.git
cd advisorsai-check
python -m pip install .
advisorsai-check example.com
```
</details>

## Use it from Claude or any MCP client — no install

The same bounded public-page check is available as one remote, read-only MCP
tool. You provide one public URL; it returns at most one actionable finding
with an HMAC evidence receipt that the operator can re-verify.

- [Add Advisors AI Store Readiness to Claude](https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=AdvisorsAI%20Store%20Readiness&connectorUrl=https%3A%2F%2Fadvisorsai.ai%2Fstore-readiness-mcp)
- Official MCP Registry name: `ai.advisorsai/store-readiness`
- Streamable HTTP endpoint: `https://advisorsai.ai/store-readiness-mcp`
- [Inspect the MCP implementation and its operator boundary](MCP.md)

The remote tool does not write to the submitted site, store the result, share
it, infer answer-engine rankings, or predict sales. It is new: there are no
customer case studies yet.

```
advisorsai-check  https://example.com

  ok   page title: «Example — industrial valves since 1994»
  ok   meta description, 153 chars
  MISS no Organization/LocalBusiness structured data: nothing states what this
       business IS in a form machines read
  MISS no Service/Product structured data: what you sell is only in prose
  ok   one <h1>: «Valves that survive the plant floor»
  ok   canonical link with an HTTP(S) href is present
  ok   declared robots policy allows search crawlers on /
       (training/model-use crawlers blocked by policy: GPTBot, Google-Extended)
  note no /llms.txt (informational only: it is not a web standard)
  ok   valid urlset sitemap with 24 locations

  64% of the declared public-page basics checked in this run are in place.
```

## Run the public-page basics MCP locally

From a source checkout, install the optional MCP dependency with Python 3.10+:

```bash
python -m pip install ".[mcp]"
advisorsai-public-page-mcp
# equivalent: python -m advisorsai_check.mcp_stdio
```

The process speaks MCP over stdin/stdout and waits for a client. It exposes
`advisors_public_page_basics_check(url)`, which calls the same bounded public
`advisorsai_check.run` library used by the CLI. Its English report contains
`url`, `success`, `score`, `coverage_percent`, `unchecked_count`, `signals`
and `errors`. Each signal contains `key`, `ok`, `detail`, `weight` and
`evidence`. An incomplete run keeps the library's `score: null`; coverage is
reported separately. As in the CLI, returned text has terminal control channels
removed and whitespace normalized; it remains untrusted data. The returned
normalized URL retains its query string, so submit a URL that is safe to show
in the MCP client.

This portable mode needs no account, API key or HMAC material. It fetches only
the supplied public origin through the existing checker's network safeguards.
It does not proxy to Advisors AI, issue an HMAC receipt, or provide the
official remote tool's one-finding capsule or Arabic/English language option.
The official remote receipt-producing mode above remains available separately.
Neither mode measures answer-engine rankings, mentions or sales.

For a local MCP client:

```json
{
  "mcpServers": {
    "advisorsai-public-page-basics": {
      "command": "advisorsai-public-page-mcp"
    }
  }
}
```

## Use it as an Agent Skill

```bash
npx skills add manmohm/advisorsai-check
```

Coding agents that follow the [Agent Skills](https://agentskills.io) format can load
[`SKILL.md`](SKILL.md) at the repo root (GitHub topic `ai-skill`) or
[`skills/ai-site-readiness/SKILL.md`](skills/ai-site-readiness/SKILL.md): they teach
the agent to run this check, read only observed evidence, and never claim rankings.

## What it checks

| Signal | Why a machine cares |
|---|---|
| `robots.txt` | The site's declared policy for autonomous search crawlers on the submitted path. User-triggered fetchers and training/model-use crawlers are reported separately and never change the score. It does not prove a crawler passes the site's firewall. |
| `llms.txt` | An experimental summary. It is reported but carries no score weight: it is not a web standard, and Google Search says it does not use it. |
| JSON-LD `Organization` | Whether anything states, in a form machines parse, what this business **is**. |
| JSON-LD `Service` / `Product` | Whether what you **sell** exists outside prose. |
| `<title>`, meta description, `<h1>`, canonical | Page fields commonly exposed to parsers. |
| `sitemap.xml` | Whether `/sitemap.xml` has valid `urlset/url/loc` or `sitemapindex/sitemap/loc` records with absolute HTTP(S) locations. |

## What it does not check

It does **not** tell you whether an assistant names you when a buyer asks.

That is not established by a page fetch. It is an observation of live answers,
and establishing it requires timestamped captures against real assistants and
comparison with peers. This tool therefore never relabels its bounded page
checks as a visibility score.

So everything here is a **public-page basic**: a fixable technical condition,
not evidence that an answer engine will cite you. Not a ranking. Not a share.
Not a promise.

## Install from source

```bash
git clone https://github.com/manmohm/advisorsai-check.git
cd advisorsai-check
python -m pip install .
advisorsai-check example.com
```

The package is not yet published to PyPI. Do not use or advertise a
`pip install advisorsai-check` command until the release exists there.
The package requires Python 3.10+, including the command-line checker and
optional MCP dependencies. The local stdio adapter above is portable. The
published official remote-server source is for inspection of its operator
deployment rather than a turn-key receipt-producing self-hosted promise.
The package pins `html5lib==1.1` and
`webencodings==0.6.1` so
malformed HTML is interpreted with one stable HTML5 tree-construction contract
and charset labels follow the WHATWG web-encoding registry. The HTML parser and
fact extractor run in a byte-capped, time-capped child process; there is no
hand-written token or nesting estimator. Home pages must be served as
`text/html`: `application/xhtml+xml` is deliberately rejected because this
tool does not claim an XML parsing contract. Responses must also be an
uncompressed identity representation; unsupported `Content-Encoding` values
are rejected instead of being parsed as HTML bytes.

## Use it in CI

GitHub Action (Ubuntu runner):

```yaml
- uses: manmohm/advisorsai-check@main
  with:
    url: https://example.com
    min-score: "80"
```

`--json` gives you the full result. Exit code `0` means every checker returned;
`1` means at least one check was unavailable or failed internally; and `2`
means the submitted address was unusable. A partial run publishes `score: null`,
reports weighted `coverage_percent`, and is never a successful process result:

```bash
set -o pipefail
advisorsai-check example.com --json | jq '.score'
```

```yaml
- name: Public-page machine basics
  run: |
    git clone --depth 1 https://github.com/manmohm/advisorsai-check.git /tmp/advisorsai-check
    python -m pip install /tmp/advisorsai-check
    result=$(advisorsai-check "$SITE" --json) || {
      status=$?
      echo "$result"
      exit "$status"
    }
    score=$(printf '%s' "$result" | jq -er '.score')
    echo "Declared public-page basics: $score%"
    [ "$score" -ge 80 ] || { echo "::warning::below 80%"; }
```

## As a library

```python
from advisorsai_check import run

report = run("example.com")
if not report.successful:
    raise RuntimeError(report.errors)
print(report.score)
for signal in report.signals:
    if signal.ok is False:
        print("fix:", signal.detail)
```

`report.successful` is false if any signal is unchecked or any checker raised
an internal error. In that state `report.score` is `None`; use
`report.coverage_percent` to describe how much of the weighted check set ran,
never as a substitute score.
The report vocabulary is closed: every run carries exactly one receipt for
`home`, `title`, `description`, `structured_business`,
`structured_offering`, `h1`, `canonical`, `robots`, `llms_txt`, and
`sitemap`, with weights fixed by the library. `jsonld_valid` is the sole
optional diagnostic and may occur at most once. Missing stages, unknown keys,
duplicates, empty receipts, or changed weights make the report unsuccessful;
they can never yield a score or 100% coverage.
The `home` receipt also pins the six page-derived rows: a checked home failure
requires checked failures for title, description, structured business,
structured offering, H1, and canonical; an unavailable home requires all six
to remain unavailable. The optional `jsonld_valid` row is accepted only as a
negative diagnostic (`false`) after a full home representation was parsed. It
can lower a score but can never act as a positive bonus. Although `home` and
`llms_txt` are zero-weight stage receipts, leaving either unchecked adds a
missing-coverage unit, so a partial run cannot display 100% coverage.
`signal.ok` is `True`, `False`, or `None`. `None` means the check could not run
— a DNS, connection, TLS, or timeout failure, for example. Such failures are
reported as unchecked (`ok: null`), never as evidence that the site failed.
They make the whole run incomplete: `report.successful` is false,
`report.score` is `None`, and `coverage_percent` shows only the weighted share
that actually ran. Status `0` is reserved for this transport/unavailable state.
An HTTP 4xx or 5xx response is different: the site did answer, so it produces a
checked result according to that signal's contract before the checker considers
the error representation's body or `Content-Type`. Thus a home-page 4xx/5xx is
a checked failure even when the body is empty or mislabeled; `robots.txt` keeps
RFC 9309's distinct 4xx/5xx semantics. A page or robots representation is full
only at exact HTTP 200: informational/accepted or partial/delta statuses such
as 202, 206, and 226 are rejected. Redirects to another origin are not followed.

## The first site we pointed it at was our own

It identified a crawler-policy mismatch between the site's intended robots
rules and the rules served at the edge. The lesson is narrower than a ranking
claim: inspect what public crawlers actually receive, not only the file in the
repository.

We had not noticed. The tool found it in one run, which is the entire argument
for running it on yours.

## Who made this

[Advisors AI](https://advisorsai.ai) measures timestamped answer-engine outputs
for a business, and builds systems the client then owns outright. This tool is the
free, honest part: the part you can verify yourself, offline, with the source
in front of you.

The paid part is the part this tool refuses to guess at — what assistants
actually say about you, with the captures to prove it, and what to change.

### Want the work done, not just the check?

- **[First Audit, US$135](https://advisorsai.ai/en/services/store-audit.html?utm_source=github&utm_medium=social&utm_campaign=first_audit)**:
  assesses your public pages against a 30-point methodology, with evidence, what
  was and wasn't checked, and an impact–effort fix plan. One-time, no passwords.
  Target: 5 business days after scope approval and payment.
- **[AI answers snapshot, US$180](https://advisorsai.ai/en/services/ai-visibility.html?utm_source=github&utm_medium=social&utm_campaign=ai_visibility)**:
  8–12 approved buying questions in one language (Arabic or English), a documented
  answer per question on ChatGPT, Gemini and Perplexity, and a remedy pack you can
  implement. No guaranteed future mentions.
- **[AI Agent Build, from US$500 per unit](https://advisorsai.ai/en/services/agent-team.html?utm_source=github&utm_medium=social&utm_campaign=agent_build)**:
  a kit for 1–5 named tasks, checked for scope and permissions, running on your
  computer. Approve the written scope and price before payment; AI provider usage
  is billed separately on your account.

MIT licensed. Issues and pull requests welcome.
