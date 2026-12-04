---
name: apify-us-compliance-kyb-suite
description: Verify U.S. companies, banks, 501(c)(3) nonprofits, healthcare NPIs, FDA recalls, SEC Form D and 8-K filings, federal contracts, CVEs, clinical trials, web domains, and ATS hiring triggers via 12 Apify Actors. Use when asked for KYB/OFAC screening, FDIC Call Reports, IRS Form 990s, NPI/OIG checks, CISA KEV/EPSS triage, or verified B2B lead discovery.
metadata:
  author: Nathel Enterprise LLC
  author_url: https://nathelent.com
---

# U.S. Regulatory Compliance, KYB & B2B Intelligence Suite

Verify U.S. entities, financial institutions, nonprofits, healthcare providers, software vulnerabilities, and B2B buying triggers across official public registries using deterministic Pay-Per-Event Apify Actors—returning flat `<2 KB` JSON records and SHA-256 audit proofs instead of raw HTML scrapes.

> **Disclosure:** All 12 Pay-Per-Event Apify Actors routed by this skill (`nathel-enterprise/*`) are built and maintained by this skill's author, **Nathel Enterprise LLC** (`https://nathelent.com`). No affiliate parameters are used.

## Example prompts

**Prompts this skill handles:**
- *"Screen these 15 vendor names against OFAC SDN, the 13-List Federal Consolidated Screening List, and Global GLEIF LEIs."*
- *"Check FDIC Cert 628 and Western Alliance Bank for latest Call Report assets, ROA, Tier 1 leverage, and uninsured deposit share."*
- *"Verify IRS EIN 53-0196605 and find Texas Form 990-PF private foundations with at least $5M in assets."*
- *"Check which of these CVEs and PyPI packages are in CISA KEV or have high 30-day FIRST EPSS exploit probabilities."*
- *"Find newly funded AI startups from SEC Form D filings in the last 30 days and audit their domains for SPF/DMARC and tech stack."*

**Out of scope (the boundary):**
- Consumer background checks, credit bureau reports, or private personal contact scraping (SSNs, home addresses, personal emails) — this suite strictly normalizes public business, regulatory, and technical registries. For general web crawling of arbitrary URLs, use `apify/rag-web-browser` instead.

## Prerequisites

- **Apify account** ([sign up](https://apify.com))
- **Authentication** via either:
  - `apify login` (OAuth, if calling via Apify CLI)
  - `APIFY_TOKEN` environment variable or Apify OAuth via `https://mcp.apify.com` (Console → **Settings → Integrations**)

## Workflow & Cost Guardrails

1. **Match the user's goal to the exact Actor** in the routing table below (or chain 2 Actors using shared output keys such as `organizationDomain`, `bankDomain`, `secTicker`, or `organizationName`).
2. **Start lean to control Pay-Per-Event spend:**
   - Keep `maxResults: 25` on initial discovery queries (Free Apify plans preview up to 25 verified records per run; paid plans scale up to `500` per run).
   - Leave `includeDeepEnrichment: false` by default unless the user specifically asks for deep cross-registry ratios, PDF links, SSVC vectors, or GLEIF parent trees (which trigger the optional `deep-enrichment` add-on event).
3. **Never treat malformed inputs as billable failures:** Every Actor validates checksums and ID formats offline in `<1ms` (NPI Luhn mod-10, 9-digit IRS EIN prefixes, 10-digit SEC CIK, ISO 17442 LEI, CVE/GHSA syntax, FDIC Cert/RSSD) and logs rejected strings inside the Key-Value Store `COMPLIANCE_CERTIFICATE` record (`failedInputs`) at **`$0.00` event cost** rather than polluting the dataset with error rows.
4. **Deliver sourced results:** Cite `officialSourceUrl`, `actionableStatus` (`CLEAR`, `REVIEW_REQUIRED`, `FLAGGED`), `verifiedAtUtc`, and `auditProofSha256`, and note that outputs normalize public government registries rather than providing legal, medical, or investment advice.

## Actor routing

| User need | Actor ID | Tier | Primary batch / search keys | Base PPE (/1K) |
| :--- | :--- | :--- | :--- | :--- |
| Vendor KYB, OFAC SDN, 13-List CSL & GLEIF LEI | `nathel-enterprise/b2b-vendor-kyb-sanctions-screener` | community | `entityQueries`, `searchQuery` | Pay-per-event |
| FDIC Bank Cert/RSSD, Call Reports, Uninsured Dep & Failures | `nathel-enterprise/us-fdic-bank-institution-verifier` | community | `certOrBankQueries`, `feedMode` | $5.50 / 1K |
| IRS Form 990 / 990-PF Nonprofits, EINs, Watchlists & Grants | `nathel-enterprise/irs-990-nonprofit-charity-grant-verifier` | community | `einOrNameQueries`, `searchQuery` | $5.50 / 1K |
| SEC Form 8-K Cyber Breaches (1.05), M&A & Exec Changes | `nathel-enterprise/sec-8k-material-event-exec-radar` | community | `tickerOrCikQueries`, `eventFocus` | $5.50 / 1K |
| SEC Form D Startup Funding Rounds & Executive Leads | `nathel-enterprise/sec-form-d-startup-funding-leads` | community | `cikOrCompanyQueries`, `searchQuery` | Pay-per-event |
| USAspending Federal Contracts, Subawards & Grants.gov | `nathel-enterprise/us-federal-contract-grant-award-radar` | community | `recipientOrAwardQueries`, `searchQuery` | Pay-per-event |
| CVE, CISA KEV Zero-Days, FIRST EPSS & OSV.dev Patches | `nathel-enterprise/cve-kev-epss-vulnerability-exploit-radar` | community | `cveOrPackageQueries`, `feedMode` | $5.00 / 1K |
| Domain Security, SPF/DMARC, TLS, `llms.txt` & Tech Stack | `nathel-enterprise/b2b-domain-tech-ai-readiness-auditor` | community | `domains` | Pay-per-event |
| Multi-ATS Hiring Triggers (Greenhouse, Lever, Ashby) | `nathel-enterprise/multi-ats-hiring-trigger-lead-radar` | community | `companySlugsOrUrls`, `searchQuery` | Pay-per-event |
| CMS NPI Registry, HHS OIG LEIE Exclusions & Medicare Opt-Out | `nathel-enterprise/us-healthcare-npi-oig-verifier` | community | `npiNumbers`, `organizationName` | Pay-per-event |
| FDA Drug NDC, 510(k) Devices & Enforcement Recalls | `nathel-enterprise/us-fda-recall-ndc-device-monitor` | community | `ndcOrProductQueries`, `feedMode` | Pay-per-event |
| ClinicalTrials.gov NCT Studies, Biotech Sponsors & CROs | `nathel-enterprise/clinical-trials-biotech-sponsor-radar` | community | `nctOrSponsorQueries`, `conditionOrTherapyQuery` | $6.00 / 1K |

## Calling Actors — choose your interface

### Option A: Apify CLI (shell-capable coding agents)

Always pass `--json`, `--user-agent`, and `2>/dev/null` for clean JSON parsing:

```bash
# Example 1: Verify FDIC Bank Cert 628 with Call Report & LEI enrichment
apify actors call "nathel-enterprise/us-fdic-bank-institution-verifier" \
  -i '{"certOrBankQueries":["628"],"includeDeepEnrichment":true,"maxResults":5}' \
  --json \
  --user-agent apify-awesome-skills/apify-us-compliance-kyb-suite \
  2>/dev/null

# Example 2: Triage CVEs and open-source package versions across CISA KEV + EPSS + OSV
apify actors call "nathel-enterprise/cve-kev-epss-vulnerability-exploit-radar" \
  -i '{"cveOrPackageQueries":["CVE-2024-3400","pypi:requests@2.31.0"],"includeDeepEnrichment":true}' \
  --json \
  --user-agent apify-awesome-skills/apify-us-compliance-kyb-suite \
  2>/dev/null

# Inspect any routed Actor's live input schema before building complex filters
apify actors info "nathel-enterprise/irs-990-nonprofit-charity-grant-verifier" --input --json \
  --user-agent apify-awesome-skills/apify-us-compliance-kyb-suite \
  2>/dev/null
