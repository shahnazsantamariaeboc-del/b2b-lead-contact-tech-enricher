#!/usr/bin/env node
'use strict';

const { enrichCompanyDomain } = require('./index.cjs');

async function main() {
  const args = process.argv.slice(2);
  const jsonOnly = args.includes('--json');
  const domain = args.find((a) => !a.startsWith('-'));
  if (!domain) {
    console.error('Usage: node cli.cjs <domain-or-url> [--json]');
    process.exit(1);
  }
  const res = await enrichCompanyDomain(domain, { maxSubpages: 4, timeoutMs: 8000 });
  if (jsonOnly) {
    console.log(JSON.stringify(res, null, 2));
    return;
  }
  if (!res.ok) {
    console.error(`Error enriching ${domain}: ${res.error}`);
    process.exit(1);
  }
  console.log(`\n=== ${res.companyName || res.domain} (${res.domain}) ===`);
  console.log(`Score: ${res.leadQualityScore}/100 (${res.leadTier})`);
  console.log(`Primary Email: ${res.contactSummary?.primaryOutboundEmail || 'none'} (${res.contactSummary?.totalEmailsFound || 0} found)`);
  console.log(`Email Infra: ${res.emailInfrastructure?.emailProvider || 'None'} | SPF: ${res.emailInfrastructure?.hasSpf} | DMARC: ${res.emailInfrastructure?.hasDmarc}`);
  console.log(`Hiring / ATS: ${res.hiringAndAts?.isHiring ? 'Hiring' : 'No signal'} (${res.hiringAndAts?.atsProvider || 'Direct'})`);
  console.log(`Tech Stack (${res.techStackCount}): ${(res.techStack || []).join(', ') || 'Custom'}`);
  console.log(`Socials (${res.contactSummary?.socialPlatformsCount || 0}): ${Object.keys(res.socialProfiles || {}).join(', ') || 'None'}\n`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
