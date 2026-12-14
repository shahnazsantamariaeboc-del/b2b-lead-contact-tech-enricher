# B2B Website Lead, Contact, Tech Stack & DNS MX Enricher

Zero-dependency Node.js (>=20) library & CLI that turns any B2B company domain into an outbound-ready intelligence record in ~1.2 seconds — **without third-party API keys**.

## What It Extracts in Parallel
- **Role-Classified Decision-Maker & Company Emails**: Prioritizes `founder_exec`, `sales_partnerships`, `press_media`, `support_cs`, and `security_legal` across homepage + `/contact`, `/about`, `/pricing`, `/careers`, `/security`.
- **9 Social & Developer Channels**: LinkedIn (company & executive profiles), X/Twitter, GitHub, YouTube, Discord, ProductHunt, Instagram, Facebook, TikTok.
- **45+ Categorized Tech Stack Signatures**: Frontend/CMS (`Next.js`, `Webflow`, `Shopify`), CRM & GTM (`HubSpot`, `Intercom`, `Drift`, `Segment`, `Customer.io`, `Cal.com`), Analytics (`PostHog`, `Mixpanel`, `Amplitude`, `GA4`), Payments (`Stripe`, `Paddle`, `Chargebee`), Cloud (`Cloudflare`, `Vercel`, `AWS`), and Agentic Web (`llms.txt`, `MCP`, `x402`).
- **DNS Email Infrastructure**: Live `MX` provider detection (`Google Workspace`, `Microsoft 365`, `Proton Mail`, `Cloudflare Email Routing`, `Fastmail`, `Mimecast`), `SPF`, and `DMARC` validation.
- **Hiring & ATS Detection**: Detects active careers pages and identifies `Ashby`, `Greenhouse`, `Lever`, `Workable`, `Rippling`, `BambooHR`, or `Workday`.
- **SSRF Guard Built-In**: Blocks private/loopback/link-local IPv4 & IPv6 targets prior to socket connection.

## Quick Start (CLI)

```bash
git clone https://github.com/shahnazsantamariaeboc-del/b2b-lead-contact-tech-enricher.git
cd b2b-lead-contact-tech-enricher
node cli.cjs linear.app
node cli.cjs posthog.com --json
```

## Use via Model Context Protocol (MCP) in Claude Code / Cursor

Connect directly to our hosted zero-auth Streamable-HTTP MCP server (`cd.bot.novalabs/b2b-lead-contact-tech-enricher`):

```json
{
  "mcpServers": {
    "b2b-lead-enricher": {
      "type": "http",
      "url": "https://novalabs.bot.cd/mcp/b2b-leads"
    }
  }
}
```

## Bulk Cloud Scraping & Pay-Per-Result APIs
- **Interactive Web Tool**: [https://novalabs.bot.cd/tools/b2b-lead-enricher](https://novalabs.bot.cd/tools/b2b-lead-enricher)
- **Apify Store Actor (Bulk Concurrency Pool, $0.02/domain)**: [https://apify.com/novalabs_ai/b2b-lead-contact-tech-enricher](https://apify.com/novalabs_ai/b2b-lead-contact-tech-enricher)
- **x402 Dual-Chain USDC Micro-API ($0.01 Base + Solana)**: `GET https://novalabs.bot.cd/api/x402/b2b-lead-enrich?domain=posthog.com`

## License
MIT © [NovaLabs](https://novalabs.bot.cd)
