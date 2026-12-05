<p align="center">
  <img src="frontend/assets/netwatch-logo.svg" alt="NetWatch" width="180">
</p>

<h1 align="center">NetWatch</h1>

<p align="center">
  <strong>Local-first network visibility for authorized environments.</strong><br>
  Discover assets. Understand changes. Investigate with evidence.
</p>

<p align="center">
  <a href="https://github.com/Adam-Ghanem/NetWatch/actions/workflows/python-ci.yml"><img src="https://github.com/Adam-Ghanem/NetWatch/actions/workflows/python-ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/License-MIT-2c0f50.svg" alt="MIT License">
  <a href="https://hub.xerj.org/contributors/Adam-Ghanem"><img src="https://hub.xerj.org/contributors/Adam-Ghanem/badge.svg" alt="XERJ Corpus Hub contributor"></a>
</p>

> **NetWatch is a defensive tool.** Use it only on networks and devices you own or are explicitly authorized to assess.

## What is NetWatch?

NetWatch is a self-hosted network visibility platform for authorized networks.

- Asset discovery
- Device / OS intelligence
- Change detection
- Service review
- [TLS Investigator](frontend/tls-investigator.html) for retained certificate/TLS change evidence, with authenticated CSV/JSON/NDJSON export
- Evidence & history
- Optional AI investigation with your own API key

## Product walkthrough

Explore NetWatch's evidence-driven workflow: understand the network, inspect service exposure, and prioritize follow-up actions.

<p align="center">
  <a href="#01--network-overview">Overview</a> &nbsp;·&nbsp;
  <a href="#02--service-exposure">Port Audit</a> &nbsp;·&nbsp;
  <a href="#03--risk-intelligence">Risk Advisor</a>
</p>

### 01 · Network Overview

**A single workspace for network posture and recent activity.** Review saved assets, observed open services, exposure distribution, recent checks, and inventory changes.

<p align="center">
  <a href="docs/screenshots/overview.png"><img src="docs/screenshots/overview.png" alt="NetWatch Overview: asset metrics, highest exposure score, activity trend, exposure distribution, and recent evidence tables" width="100%"></a>
</p>

<p align="center"><sub>Asset visibility · Exposure prioritization · Change detection</sub></p>

### 02 · Service Exposure

**Inspect authorized devices without confusing observed exposure with confirmed vulnerabilities.** Review TCP service states, detection evidence, confidence, and recommended follow-up.

<p align="center">
  <a href="docs/screenshots/port-audit.png"><img src="docs/screenshots/port-audit.png" alt="NetWatch Port Audit: authorized device audit form, exposure metrics and service evidence table" width="100%"></a>
</p>

<p align="center"><sub>Authorization-first checks · Service evidence · Risk context</sub></p>

### 03 · Risk Intelligence

**Turn available evidence into reviewable priorities.** Inspect the deterministic local advisor, suggested next steps, confidence, and optional server-side intelligence controls.

<p align="center">
  <a href="docs/screenshots/risk-advisor.png"><img src="docs/screenshots/risk-advisor.png" alt="NetWatch Risk Advisor: local analysis, evidence confidence, recommended actions, and optional intelligence controls" width="100%"></a>
</p>

<p align="center"><sub>Explainable analysis · Evidence confidence · Human review</sub></p>

> All three images are actual Chromium captures of the NetWatch frontend at 1600 px, using isolated synthetic API fixtures. Click any image to inspect it at full size. No live network scans or real customer data are shown. See [capture methodology](docs/screenshots/README.md).

## AI

Optional. Choose **OpenAI/GPT** or **Anthropic/Claude**, using your own server-side API key:

```bash
# OpenAI (default)
export NETWATCH_AI_PROVIDER="openai"
export OPENAI_API_KEY="your-openai-api-key"
export NETWATCH_AI_MODEL="gpt-5-mini"

# Or, instead of the above, select Claude:
# export NETWATCH_AI_PROVIDER="anthropic"
# export ANTHROPIC_API_KEY="your-anthropic-api-key"
# export NETWATCH_AI_MODEL="claude-sonnet-5-5"
```

Only bounded, de-identified evidence is shared. AI has no scan or remediation tools. Core monitoring works without any AI key. Opt-in automatic brief generation
is supported by setting `NETWATCH_AI_AUTO_ANALYSIS_ENABLED=true`, with a
minimum one-hour interval, durable change detection and the same safety/cost
limits. It is disabled by default. See [AI setup](docs/AI.md).

## Quick Start

```bash
git clone https://github.com/Adam-Ghanem/NetWatch.git
cd NetWatch
python scripts/start.py
```

Open `http://127.0.0.1:8000`.

## Security

The supported FastAPI dashboard uses patched Pillow 13.0.0 and does not install the older Streamlit frontend. Legacy Streamlit execution is temporarily disabled because published releases still require vulnerable Pillow < 13. See [deployment guidance](docs/deployment.md).

Authorization-first, evidence-driven, scope-controlled, and local-first. Never commit secrets or use NetWatch against systems you are not authorized to assess.

See the [2026-10-22 security/CI evidence snapshot](docs/security-audit-2026-10-22.md) for exact passing workflow SHAs, regression coverage, and the open production-security gates.

## Community recognition

The [XERJ Corpus Hub contributor profile](https://hub.xerj.org/contributors/Adam-Ghanem) lists NetWatch as **selected** for its PCAP-analysis evidence work (selected commit `e8f6d39132`, 10 October 2026). As of 22 October 2026, the listing is **in licence review**, not a live or installable corpus. See [XERJ recognition and status notes](docs/XERJ.md). This is attribution and selection, **not** an independent audit, certification, or endorsement of NetWatch's security posture.

## License

MIT — see [`LICENSE`](LICENSE).
