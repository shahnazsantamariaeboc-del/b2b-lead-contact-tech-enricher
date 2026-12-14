'use strict';

const dns = require('node:dns').promises;
const net = require('node:net');

function isPrivateIp(ip) {
    if (!ip) return true;
    const clean = String(ip).replace(/^::ffff:/i, '');
    if (net.isIPv4(clean)) {
        const p = clean.split('.').map(Number);
        if (p[0] === 0 || p[0] === 10 || p[0] === 127) return true;
        if (p[0] === 169 && p[1] === 254) return true;
        if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
        if (p[0] === 192 && p[1] === 168) return true;
        if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
        if (p[0] >= 224) return true;
        return false;
    }
    if (net.isIPv6(clean)) {
        const lc = clean.toLowerCase();
        if (lc === '::1' || lc === '::' || lc.startsWith('fc') || lc.startsWith('fd') || lc.startsWith('fe80')) {
            return true;
        }
    }
    return false;
}

async function assertSafePublicUrl(rawInput) {
    let raw = String(rawInput || '').trim();
    if (!raw) throw new Error('Domain or URL is required');
    if (!/^https?:\/\//i.test(raw)) raw = `https://${raw}`;
    let parsed;
    try {
        parsed = new URL(raw);
    } catch {
        throw new Error(`Invalid URL or domain: ${rawInput}`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error('Only http:// and https:// URLs are supported');
    }
    const host = parsed.hostname.toLowerCase();
    if (
        host === 'localhost' ||
        host.endsWith('.local') ||
        host.endsWith('.internal') ||
        host.endsWith('.localhost') ||
        host === 'metadata.google.internal'
    ) {
        throw new Error('Private or internal hostnames are blocked');
    }
    if (net.isIP(host)) {
        if (isPrivateIp(host)) throw new Error('Private or loopback IPs are blocked');
        return parsed;
    }
    const addrs = await dns.lookup(host, { all: true });
    if (!addrs || !addrs.length) throw new Error(`DNS lookup failed for ${host}`);
    for (const a of addrs) {
        if (isPrivateIp(a.address)) {
            throw new Error(`Host ${host} resolves to non-public IP`);
        }
    }
    return parsed;
}

async function safeFetchText(targetUrl, timeoutMs = 9000, maxBytes = 2200000) {
    let current = typeof targetUrl === 'string' ? targetUrl : targetUrl.toString();
    for (let hop = 0; hop < 4; hop++) {
        const parsed = await assertSafePublicUrl(current);
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            const res = await fetch(parsed.toString(), {
                method: 'GET',
                redirect: 'manual',
                signal: controller.signal,
                headers: {
                    'User-Agent': 'Mozilla/5.0 (compatible; NovaLabsB2BEnricher/1.0; +https://novalabs.bot.cd)',
                    Accept: 'text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.9',
                },
            });
            if ([301, 302, 303, 307, 308].includes(res.status)) {
                const loc = res.headers.get('location');
                if (!loc) return { ok: false, status: res.status, url: parsed.toString(), headers: {}, body: '' };
                current = new URL(loc, parsed).toString();
                continue;
            }
            const headersObj = {};
            res.headers.forEach((v, k) => {
                headersObj[k.toLowerCase()] = v;
            });
            const reader = res.body ? res.body.getReader() : null;
            let body = '';
            if (reader) {
                const chunks = [];
                let total = 0;
                while (true) {
                    const { done, value } = await reader.read();
                    if (done) break;
                    chunks.push(value);
                    total += value.byteLength;
                    if (total >= maxBytes) {
                        try { await reader.cancel(); } catch {}
                        break;
                    }
                }
                body = Buffer.concat(chunks.map((u) => Buffer.from(u))).toString('utf8');
            } else {
                body = (await res.text()).slice(0, maxBytes);
            }
            return {
                ok: res.status >= 200 && res.status < 400,
                status: res.status,
                url: parsed.toString(),
                headers: headersObj,
                body,
            };
        } finally {
            clearTimeout(timer);
        }
    }
    return { ok: false, status: 310, url: current, headers: {}, body: '', error: 'Too many redirects' };
}

function getRootDomain(hostname) {
    const clean = String(hostname || '').toLowerCase().replace(/^www\./, '');
    const parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return clean;
    const multiTlds = new Set(['co.uk', 'org.uk', 'ac.uk', 'com.au', 'co.jp', 'co.nz', 'com.br', 'com.sg', 'co.in', 'bot.cd']);
    const lastTwo = parts.slice(-2).join('.');
    if (multiTlds.has(lastTwo) && parts.length >= 3) {
        return parts.slice(-3).join('.');
    }
    return lastTwo;
}

function decodeCfEmail(hex) {
    try {
        if (!hex || hex.length < 6 || hex.length % 2 !== 0) return null;
        const key = parseInt(hex.slice(0, 2), 16);
        let out = '';
        for (let i = 2; i < hex.length; i += 2) {
            const byte = parseInt(hex.slice(i, i + 2), 16) ^ key;
            out += String.fromCharCode(byte);
        }
        return out.includes('@') ? out.trim().toLowerCase() : null;
    } catch {
        return null;
    }
}

const JUNK_EMAIL_DOMAINS = new Set([
    'example.com', 'example.org', 'example.net', 'domain.com', 'yourdomain.com', 'yoursite.com',
    'company.com', 'acme.com', 'email.com', 'test.com', 'sentry.io', 'wixpress.com',
    'sentry-next.wixpress.com', 'sentry.wixpress.com', 'w3.org', 'schema.org', 'creativecommons.org',
    'placeholder.com', 'mysite.com', 'website.com', 'johndoe.com',
]);

const JUNK_EMAIL_EXT_RE = /\.(png|jpe?g|gif|svg|webp|avif|ico|css|js|mjs|cjs|ts|tsx|map|woff2?|ttf|eot|pdf|mp4|webm)$/i;

function cleanAndValidateEmail(raw) {
    if (!raw) return null;
    let e = String(raw)
        .trim()
        .replace(/^mailto:/i, '')
        .split('?')[0]
        .split('#')[0]
        .replace(/^[<("'\s]+|[>)"'.,;:\s]+$/g, '')
        .toLowerCase();
    try {
        e = decodeURIComponent(e);
    } catch {}
    if (e.length < 5 || e.length > 90) return null;
    if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,15}$/.test(e)) return null;
    if (JUNK_EMAIL_EXT_RE.test(e)) return null;
    const [local, domain] = e.split('@');
    if (!local || !domain) return null;
    if (JUNK_EMAIL_DOMAINS.has(domain)) return null;
    if (domain.endsWith('.sentry.io') || domain.endsWith('.wixpress.com') || domain.endsWith('.ingest.sentry.io')) return null;
    if (/^[0-9a-f]{24,}$/.test(local)) return null; // sentry/hash key
    if (/^(noreply|no-reply|donotreply|do-not-reply|mailer-daemon|postmaster|bounce)b?/i.test(local)) return null;
    if (/^\d+x$/.test(domain.split('.')[0])) return null; // @2x.png false matches
    return e;
}

function classifyEmailRole(email) {
    const local = email.split('@')[0];
    if (/^(sales|enterprise|demo|partners?|partnerships?|bizdev|bd|growth|revenue|deals|commercial|quotes?)$/.test(local)) return 'sales_gtm';
    if (/^(founders?|ceo|cto|coo|cmo|exec|leadership|office)$/.test(local)) return 'founder_exec';
    if (/^(support|help|care|customers?|success|cs|service|billing)$/.test(local)) return 'support_cs';
    if (/^(careers?|jobs?|talent|recruiting|recruitment|hr|people|hiring)$/.test(local)) return 'careers_talent';
    if (/^(press|media|pr|comms|communications|marketing|events)$/.test(local)) return 'press_media';
    if (/^(security|sec|privacy|legal|dpo|compliance|abuse|trust|vuln)$/.test(local)) return 'security_legal';
    if (/^(hello|hi|hey|info|contact|inquiries|enquiries|team|general|mail|admin|office)$/.test(local)) return 'general_inbox';
    return 'direct_or_custom';
}

function maskEmailForPreview(email) {
    const [local, domain] = String(email || '').split('@');
    if (!local || !domain) return '***@***';
    const prefix = local.slice(0, Math.min(2, Math.max(1, Math.floor(local.length / 3))));
    return `${prefix}***@${domain}`;
}

function extractEmailsFromHtml(html) {
    const found = new Set();
    if (!html) return [];

    // 1. mailto: links
    const mailtoRe = /href=["']mailto:([^"'?#\s>]+)/gi;
    let m;
    while ((m = mailtoRe.exec(html)) !== null) {
        const clean = cleanAndValidateEmail(m[1]);
        if (clean) found.add(clean);
    }

    // 2. Cloudflare data-cfemail protection
    const cfRe = /data-cfemail=["']([0-9a-fA-F]{6,200})["']/g;
    while ((m = cfRe.exec(html)) !== null) {
        const decoded = decodeCfEmail(m[1]);
        const clean = cleanAndValidateEmail(decoded);
        if (clean) found.add(clean);
    }

    // 3. Obfuscated "name [at] domain [dot] com"
    const obfRe = /\b([a-zA-Z0-9._%+-]{1,40})\s*(?:\[at\]|\(at\))\s*([a-zA-Z0-9.-]{2,50})\s*(?:\[dot\]|\(dot\)|\.)\s*([a-zA-Z]{2,12})\b/gi;
    while ((m = obfRe.exec(html)) !== null) {
        const clean = cleanAndValidateEmail(`${m[1]}@${m[2]}.${m[3]}`);
        if (clean) found.add(clean);
    }

    // 4. Strip script/style blocks before plain-text regex to cut bundle noise
    const stripped = html
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ');
    const emailRe = /\b[a-zA-Z0-9._%+-]{1,48}@[a-zA-Z0-9.-]{2,60}\.[a-zA-Z]{2,12}\b/g;
    while ((m = emailRe.exec(stripped)) !== null) {
        const clean = cleanAndValidateEmail(m[0]);
        if (clean) found.add(clean);
    }

    return [...found];
}

function extractPhonesFromHtml(html) {
    const phones = new Set();
    if (!html) return [];
    const telRe = /href=["']tel:([^"'>\s]+)["']/gi;
    let m;
    while ((m = telRe.exec(html)) !== null) {
        let p = decodeURIComponent(m[1]).replace(/[^\d+()-.\s]/g, '').trim();
        const digits = p.replace(/\D/g, '');
        if (digits.length >= 8 && digits.length <= 15) {
            phones.add(p);
        }
    }
    return [...phones];
}

const SOCIAL_PATTERNS = [
    { key: 'linkedin', re: /https?:\/\/(?:www\.|[a-z]{2}\.)?linkedin\.com\/(?:company|in|school)\/[a-zA-Z0-9._%-]+/gi, block: /\/share|\/sharing/i },
    { key: 'twitter_x', re: /https?:\/\/(?:www\.)?(?:x\.com|twitter\.com)\/[a-zA-Z0-9_]{2,35}/gi, block: /\/(?:intent|share|home|search|hashtag|i|privacy|tos)\b/i },
    { key: 'github', re: /https?:\/\/(?:www\.)?github\.com\/[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)?/gi, block: /\/(?:features|pricing|enterprise|login|signup|topics|marketplace|orgs|about|security|settings|sponsors)\b/i },
    { key: 'youtube', re: /https?:\/\/(?:www\.)?youtube\.com\/(?:@[a-zA-Z0-9._-]+|channel\/[a-zA-Z0-9_-]+|c\/[a-zA-Z0-9._-]+)/gi },
    { key: 'discord', re: /https?:\/\/(?:www\.)?(?:discord\.gg|discord\.com\/invite)\/[a-zA-Z0-9_-]+/gi },
    { key: 'telegram', re: /https?:\/\/(?:www\.)?t\.me\/[a-zA-Z0-9_]{3,50}/gi, block: /\/share\b/i },
    { key: 'instagram', re: /https?:\/\/(?:www\.)?instagram\.com\/[a-zA-Z0-9._]{2,40}/gi, block: /\/(?:p|reel|explore|accounts)\b/i },
    { key: 'tiktok', re: /https?:\/\/(?:www\.)?tiktok\.com\/@[a-zA-Z0-9._-]{2,40}/gi },
    { key: 'substack', re: /https?:\/\/[a-zA-Z0-9-]+\.substack\.com/gi, block: /^(?:https?:\/\/)?(?:www|api|support|on)\.substack\.com/i },
    { key: 'medium', re: /https?:\/\/(?:www\.)?medium\.com\/@?[a-zA-Z0-9._-]{2,45}/gi },
    { key: 'producthunt', re: /https?:\/\/(?:www\.)?producthunt\.com\/(?:products|posts)\/[a-zA-Z0-9_-]+/gi },
];

function extractSocialProfiles(html) {
    const out = {};
    if (!html) return out;
    for (const { key, re, block } of SOCIAL_PATTERNS) {
        re.lastIndex = 0;
        const set = new Set();
        let m;
        while ((m = re.exec(html)) !== null) {
            const url = m[0].replace(/\/+$/, '');
            if (block && block.test(url)) continue;
            set.add(url);
            if (set.size >= 5) break;
        }
        if (set.size > 0) out[key] = [...set];
    }
    return out;
}

const ATS_PATTERNS = [
    { provider: 'Ashby', re: /https?:\/\/jobs\.ashbyhq\.com\/([a-zA-Z0-9._-]+)/i },
    { provider: 'Greenhouse', re: /https?:\/\/(?:boards|job-boards)\.greenhouse\.io\/([a-zA-Z0-9._-]+)/i },
    { provider: 'Lever', re: /https?:\/\/jobs\.lever\.co\/([a-zA-Z0-9._-]+)/i },
    { provider: 'Workable', re: /https?:\/\/apply\.workable\.com\/([a-zA-Z0-9._-]+)/i },
    { provider: 'Teamtailor', re: /https?:\/\/([a-zA-Z0-9-]+)\.teamtailor\.com/i },
    { provider: 'BambooHR', re: /https?:\/\/([a-zA-Z0-9-]+)\.bamboohr\.com\/(?:careers|jobs)/i },
    { provider: 'SmartRecruiters', re: /https?:\/\/jobs\.smartrecruiters\.com\/([a-zA-Z0-9._-]+)/i },
    { provider: 'Personio', re: /https?:\/\/([a-zA-Z0-9-]+)\.jobs\.personio\.(?:de|com)/i },
    { provider: 'BreezyHR', re: /https?:\/\/([a-zA-Z0-9-]+)\.breezy\.hr/i },
    { provider: 'Rippling', re: /https?:\/\/ats\.rippling\.com\/([a-zA-Z0-9._-]+)/i },
];

const TECH_SIGNATURES = [
    // Frontend & CMS
    { name: 'Next.js', cat: 'frontend_cms', test: (h, hd) => /\/_next\/static\/|__NEXT_DATA__/i.test(h) || /nextjs/i.test(hd['x-powered-by'] || '') },
    { name: 'Nuxt', cat: 'frontend_cms', test: (h) => /\/_nuxt\/|window\.__NUXT__/i.test(h) },
    { name: 'Astro', cat: 'frontend_cms', test: (h) => /astro-island|content=["']Astro\s*v/i.test(h) },
    { name: 'SvelteKit', cat: 'frontend_cms', test: (h) => /__sveltekit_|data-sveltekit/i.test(h) },
    { name: 'Remix', cat: 'frontend_cms', test: (h) => /window\.__remixContext/i.test(h) },
    { name: 'React', cat: 'frontend_cms', test: (h) => /data-reactroot|react-dom|__NEXT_DATA__|window\.__remixContext/i.test(h) },
    { name: 'Vue.js', cat: 'frontend_cms', test: (h) => /data-v-[0-9a-f]{6,}|vue\.runtime|window\.__NUXT__/i.test(h) },
    { name: 'WordPress', cat: 'frontend_cms', test: (h) => /\/wp-content\/|\/wp-includes\/|content=["']WordPress/i.test(h) },
    { name: 'Webflow', cat: 'frontend_cms', test: (h) => /data-wf-site=|website-files\.com|content=["']Webflow/i.test(h) },
    { name: 'Shopify', cat: 'frontend_cms', test: (h, hd) => /cdn\.shopify\.com|Shopify\.theme/i.test(h) || Boolean(hd['x-shopify-stage']) },
    { name: 'Framer', cat: 'frontend_cms', test: (h) => /framerusercontent\.com|data-framer-appear-id/i.test(h) },
    { name: 'Wix', cat: 'frontend_cms', test: (h) => /static\.wixstatic\.com|wix-warmup-data/i.test(h) },
    { name: 'Squarespace', cat: 'frontend_cms', test: (h) => /static1\.squarespace\.com|Squarespace\.afterBodyLoad/i.test(h) },
    { name: 'Ghost', cat: 'frontend_cms', test: (h) => /content=["']Ghost\s|ghost-portal/i.test(h) },
    { name: 'Mintlify', cat: 'frontend_cms', test: (h) => /mintlify\.com|mintlify-assets/i.test(h) },
    { name: 'Docusaurus', cat: 'frontend_cms', test: (h) => /content=["']Docusaurus/i.test(h) },
    { name: 'Tailwind CSS', cat: 'frontend_cms', test: (h) => /class=["'][^"']*\b(?:flex|grid)\b[^"']*\b(?:items-center|justify-between)\b[^"']*\b(?:px-|py-|bg-|text-)/i.test(h) },

    // CRM, Support & GTM
    { name: 'HubSpot', cat: 'crm_marketing', test: (h) => /js\.hs-scripts\.com|js\.hsforms\.net|hs-analytics|track\.hubspot\.com/i.test(h) },
    { name: 'Salesforce / Pardot', cat: 'crm_marketing', test: (h) => /pardot\.com|piAId|salesforce\.com\/servlet|force\.com/i.test(h) },
    { name: 'Marketo', cat: 'crm_marketing', test: (h) => /munchkin\.marketo\.net|mktoForms2/i.test(h) },
    { name: 'Intercom', cat: 'crm_marketing', test: (h) => /widget\.intercom\.io|intercomSettings/i.test(h) },
    { name: 'Crisp Chat', cat: 'crm_marketing', test: (h) => /client\.crisp\.chat|CRISP_WEBSITE_ID/i.test(h) },
    { name: 'Zendesk', cat: 'crm_marketing', test: (h) => /static\.zdassets\.com|zendesk\.com\/embeddable/i.test(h) },
    { name: 'Drift', cat: 'crm_marketing', test: (h) => /js\.driftt\.com/i.test(h) },
    { name: 'Customer.io', cat: 'crm_marketing', test: (h) => /track\.customer\.io|assets\.customer\.io/i.test(h) },
    { name: 'Klaviyo', cat: 'crm_marketing', test: (h) => /static\.klaviyo\.com/i.test(h) },
    { name: 'Calendly', cat: 'crm_marketing', test: (h) => /calendly\.com\//i.test(h) },
    { name: 'Cal.com', cat: 'crm_marketing', test: (h) => /cal\.com\/|app\.cal\.com/i.test(h) },
    { name: 'Typeform', cat: 'crm_marketing', test: (h) => /embed\.typeform\.com|typeform\.com\/to\//i.test(h) },

    // Analytics & Product
    { name: 'Google Tag Manager', cat: 'analytics_product', test: (h) => /googletagmanager\.com\/gtm\.js|GTM-[A-Z0-9]{5,}/i.test(h) },
    { name: 'Google Analytics 4', cat: 'analytics_product', test: (h) => /googletagmanager\.com\/gtag\/js|G-[A-Z0-9]{8,}/i.test(h) },
    { name: 'Segment', cat: 'analytics_product', test: (h) => /cdn\.segment\.com\/analytics\.js|analytics\.load\(/i.test(h) },
    { name: 'PostHog', cat: 'analytics_product', test: (h) => /app\.posthog\.com|us\.i\.posthog\.com|eu\.i\.posthog\.com|posthog\.init/i.test(h) },
    { name: 'Mixpanel', cat: 'analytics_product', test: (h) => /cdn\.mxpnl\.com|mixpanel\.init/i.test(h) },
    { name: 'Amplitude', cat: 'analytics_product', test: (h) => /cdn\.amplitude\.com|amplitude\.getInstance/i.test(h) },
    { name: 'Plausible', cat: 'analytics_product', test: (h) => /plausible\.io\/js\//i.test(h) },
    { name: 'Hotjar', cat: 'analytics_product', test: (h) => /static\.hotjar\.com/i.test(h) },
    { name: 'Microsoft Clarity', cat: 'analytics_product', test: (h) => /clarity\.ms\/tag\//i.test(h) },
    { name: 'Sentry', cat: 'analytics_product', test: (h) => /browser\.sentry-cdn\.com|Sentry\.init/i.test(h) },

    // Payments & Billing
    { name: 'Stripe', cat: 'payments_commerce', test: (h) => /js\.stripe\.com|checkout\.stripe\.com|buy\.stripe\.com/i.test(h) },
    { name: 'Paddle', cat: 'payments_commerce', test: (h) => /cdn\.paddle\.com|Paddle\.Setup/i.test(h) },
    { name: 'Lemon Squeezy', cat: 'payments_commerce', test: (h) => /lemonsqueezy\.com/i.test(h) },
    { name: 'Chargebee', cat: 'payments_commerce', test: (h) => /js\.chargebee\.com/i.test(h) },

    // Cloud & Edge Infra
    { name: 'Cloudflare', cat: 'cloud_infra', test: (h, hd) => Boolean(hd['cf-ray']) || /cloudflare/i.test(hd['server'] || '') },
    { name: 'Vercel', cat: 'cloud_infra', test: (h, hd) => Boolean(hd['x-vercel-id']) || /vercel/i.test(hd['server'] || '') },
    { name: 'Netlify', cat: 'cloud_infra', test: (h, hd) => Boolean(hd['x-nf-request-id']) || /netlify/i.test(hd['server'] || '') },
    { name: 'AWS CloudFront', cat: 'cloud_infra', test: (h, hd) => Boolean(hd['x-amz-cf-id']) || /cloudfront/i.test(hd['via'] || '') },
    { name: 'Fastly', cat: 'cloud_infra', test: (h, hd) => Boolean(hd['x-fastly-request-id']) || /fastly/i.test(hd['via'] || '') },
    { name: 'Supabase', cat: 'cloud_infra', test: (h) => /\.supabase\.co\b/i.test(h) },
    { name: 'Algolia', cat: 'analytics_product', test: (h) => /algolia\.net|algolianet\.com|algoliasearch/i.test(h) },
    { name: 'Strapi CMS', cat: 'frontend_cms', test: (h) => /strapiapp\.com|strapi/i.test(h) },
    { name: 'Wistia', cat: 'crm_marketing', test: (h) => /fast\.wistia\.(?:com|net)/i.test(h) },
    { name: 'Inkeep AI', cat: 'ai_agentic', test: (h) => /inkeep\.com/i.test(h) },
];

function extractMetaAndFirmographics(html, fallbackDomain) {
    const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
    const rawTitle = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '';
    const ogSiteMatch =
        html.match(/<meta[^>]+property=["']og:site_name["'][^>]+content=["']([^"']+)["']/i) ||
        html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:site_name["']/i);
    const descMatch =
        html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i) ||
        html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']description["']/i) ||
        html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']+)["']/i);
    const logoMatch =
        html.match(/<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']/i) ||
        html.match(/<link[^>]+rel=["'](?:apple-touch-icon|icon)["'][^>]+href=["']([^"']+)["']/i);

    let schemaName = null;
    let schemaDesc = null;
    let schemaAddress = null;
    let schemaFoundingDate = null;
    let schemaEmployees = null;
    const schemaEmails = [];
    const schemaPhones = [];
    const schemaSameAs = [];

    const ldRe = /<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
    let m;
    while ((m = ldRe.exec(html)) !== null) {
        try {
            const parsed = JSON.parse(m[1].trim());
            const items = Array.isArray(parsed)
                ? parsed
                : Array.isArray(parsed['@graph'])
                ? parsed['@graph']
                : [parsed];
            for (const item of items) {
                if (!item || typeof item !== 'object') continue;
                const t = String(Array.isArray(item['@type']) ? item['@type'].join(',') : item['@type'] || '');
                if (/Organization|Corporation|LocalBusiness|SoftwareApplication|WebSite|Brand/i.test(t)) {
                    if (!schemaName && typeof item.name === 'string') schemaName = item.name.trim();
                    if (!schemaDesc && typeof item.description === 'string') schemaDesc = item.description.trim();
                    if (item.email) schemaEmails.push(String(item.email));
                    if (item.telephone) schemaPhones.push(String(item.telephone));
                    if (item.foundingDate && !schemaFoundingDate) schemaFoundingDate = String(item.foundingDate);
                    if (item.numberOfEmployees && !schemaEmployees) {
                        schemaEmployees = typeof item.numberOfEmployees === 'object'
                            ? item.numberOfEmployees.value || item.numberOfEmployees.minValue || null
                            : item.numberOfEmployees;
                    }
                    if (item.address && !schemaAddress) {
                        if (typeof item.address === 'string') schemaAddress = item.address;
                        else if (typeof item.address === 'object') {
                            schemaAddress = [
                                item.address.streetAddress,
                                item.address.addressLocality,
                                item.address.addressRegion,
                                item.address.postalCode,
                                item.address.addressCountry,
                            ].filter(Boolean).join(', ');
                        }
                    }
                    if (Array.isArray(item.sameAs)) {
                        for (const s of item.sameAs) if (typeof s === 'string') schemaSameAs.push(s);
                    }
                    if (item.contactPoint) {
                        const cps = Array.isArray(item.contactPoint) ? item.contactPoint : [item.contactPoint];
                        for (const cp of cps) {
                            if (cp?.email) schemaEmails.push(String(cp.email));
                            if (cp?.telephone) schemaPhones.push(String(cp.telephone));
                        }
                    }
                }
            }
        } catch {}
    }

    const companyName =
        schemaName ||
        (ogSiteMatch ? ogSiteMatch[1].trim() : '') ||
        (rawTitle ? rawTitle.split(/\s*[|\-–—:]\s*/)[0].trim() : fallbackDomain);

    return {
        companyName: companyName || fallbackDomain,
        pageTitle: rawTitle,
        description: (descMatch ? descMatch[1].trim() : schemaDesc) || '',
        logoOrImageUrl: logoMatch ? logoMatch[1].trim() : null,
        headquartersAddress: schemaAddress || null,
        foundingDate: schemaFoundingDate || null,
        employeesEstimate: schemaEmployees || null,
        schemaEmails,
        schemaPhones,
        schemaSameAs,
    };
}

function discoverHighSignalInternalLinks(html, baseOrigin, rootDomain) {
    const candidates = new Map();
    let hasPricingLink = false;
    let hasCareersLink = false;
    let careersPageUrl = null;
    let pricingPageUrl = null;

    const linkRe = /<a\s[^>]*href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
    let m;
    while ((m = linkRe.exec(html)) !== null) {
        const rawHref = m[1].trim();
        if (!rawHref || /^(mailto:|tel:|javascript:)/i.test(rawHref)) continue;
        let resolved;
        try {
            resolved = new URL(rawHref, baseOrigin);
        } catch {
            continue;
        }
        if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
        const linkRoot = getRootDomain(resolved.hostname);
        const path = resolved.pathname.toLowerCase().replace(/\/+$/, '') || '/';
        const anchorText = m[2].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().toLowerCase();

        // Check external ATS links right away
        for (const ats of ATS_PATTERNS) {
            const am = resolved.toString().match(ats.re);
            if (am) {
                hasCareersLink = true;
                if (!careersPageUrl) careersPageUrl = resolved.toString();
            }
        }

        if (linkRoot !== rootDomain) continue;
        if (path === '/' || path.split('/').length > 4) continue;
        if (/\.(pdf|zip|png|jpe?g|svg|webp|xml|json)$/i.test(path)) continue;

        let priority = 0;
        let bucket = null;
        if (/^\/(contact|contact-us|get-in-touch|talk-to-sales|imprint|impressum|support)(\/|$)/.test(path) || /\b(contact|imprint|impressum)\b/.test(anchorText)) {
            priority = 100;
            bucket = 'contact';
        } else if (/^\/(about|about-us|company|team|leadership|who-we-are|press)(\/|$)/.test(path) || /\b(about us|our team|company)\b/.test(anchorText)) {
            priority = 85;
            bucket = 'about';
        } else if (/^\/(careers|jobs|join-us|work-with-us|open-roles)(\/|$)/.test(path) || /\b(careers|we're hiring|we are hiring|jobs|open roles)\b/.test(anchorText)) {
            priority = 80;
            bucket = 'careers';
            hasCareersLink = true;
            if (!careersPageUrl) careersPageUrl = resolved.toString();
        } else if (/^\/(pricing|plans|enterprise)(\/|$)/.test(path) || /\b(pricing|plans)\b/.test(anchorText)) {
            priority = 70;
            bucket = 'pricing';
            hasPricingLink = true;
            if (!pricingPageUrl) pricingPageUrl = resolved.toString();
        } else if (/^\/(legal|privacy|privacy-policy|terms|security)(\/|$)/.test(path)) {
            priority = 55;
            bucket = 'legal';
        }

        if (priority > 0) {
            const cleanUrl = `${resolved.origin}${resolved.pathname}`;
            const existing = candidates.get(cleanUrl);
            if (!existing || existing.priority < priority) {
                candidates.set(cleanUrl, { url: cleanUrl, priority, bucket });
            }
        }
    }

    // Pick diverse buckets first so we don't crawl 4 legal pages
    const sorted = [...candidates.values()].sort((a, b) => b.priority - a.priority);
    const picked = [];
    const seenBuckets = new Set();
    for (const item of sorted) {
        if (!seenBuckets.has(item.bucket)) {
            picked.push(item);
            seenBuckets.add(item.bucket);
        }
    }
    for (const item of sorted) {
        if (!picked.includes(item)) picked.push(item);
    }

    return {
        subpages: picked,
        hasPricingLink,
        pricingPageUrl,
        hasCareersLink,
        careersPageUrl,
    };
}

async function inspectDomainEmailDns(rootDomain) {
    const result = {
        hasMxRecords: false,
        emailProvider: null,
        mxHosts: [],
        hasSpf: false,
        hasDmarc: false,
    };
    if (!rootDomain) return result;
    const withTimeout = (p, ms = 2500) =>
        Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('dns_timeout')), ms))]);
    try {
        const [mxRes, txtRes, dmarcRes] = await Promise.allSettled([
            withTimeout(dns.resolveMx(rootDomain)),
            withTimeout(dns.resolveTxt(rootDomain)),
            withTimeout(dns.resolveTxt(`_dmarc.${rootDomain}`)),
        ]);
        if (mxRes.status === 'fulfilled' && Array.isArray(mxRes.value) && mxRes.value.length > 0) {
            const sorted = [...mxRes.value].sort((a, b) => a.priority - b.priority);
            result.hasMxRecords = true;
            result.mxHosts = sorted.slice(0, 5).map((m) => String(m.exchange || '').toLowerCase());
            const joined = result.mxHosts.join(' ');
            if (joined.includes('google.com') || joined.includes('googlemail.com')) result.emailProvider = 'Google Workspace';
            else if (joined.includes('protection.outlook.com')) result.emailProvider = 'Microsoft 365';
            else if (joined.includes('protonmail.ch') || joined.includes('proton.me')) result.emailProvider = 'Proton Mail';
            else if (joined.includes('cloudflare.net')) result.emailProvider = 'Cloudflare Email Routing';
            else if (joined.includes('messagingengine.com')) result.emailProvider = 'Fastmail';
            else if (joined.includes('zoho.')) result.emailProvider = 'Zoho Mail';
            else if (joined.includes('amazonses.com') || joined.includes('awsapps.com')) result.emailProvider = 'Amazon WorkMail / SES';
            else if (joined.includes('mimecast.com')) result.emailProvider = 'Mimecast';
            else if (joined.includes('pphosted.com')) result.emailProvider = 'Proofpoint';
            else result.emailProvider = result.mxHosts[0] || 'Custom MX';
        }
        if (txtRes.status === 'fulfilled' && Array.isArray(txtRes.value)) {
            const flat = txtRes.value.map((chunks) => chunks.join('')).join(' ');
            if (/v=spf1/i.test(flat)) result.hasSpf = true;
        }
        if (dmarcRes.status === 'fulfilled' && Array.isArray(dmarcRes.value)) {
            const flat = dmarcRes.value.map((chunks) => chunks.join('')).join(' ');
            if (/v=DMARC1/i.test(flat)) result.hasDmarc = true;
        }
    } catch {
        // Ignore DNS timeouts cleanly
    }
    return result;
}

async function enrichCompanyDomain(targetInput, options = {}) {
    const startedAt = Date.now();
    const maxSubpages = Math.min(8, Math.max(0, Number(options.maxSubpages ?? 4)));
    const timeoutMs = Math.min(20000, Math.max(4000, Number(options.timeoutMs ?? 9000)));
    const checkAgenticFiles = options.checkAgenticFiles !== false;

    let parsedInput;
    try {
        parsedInput = await assertSafePublicUrl(targetInput);
    } catch (err) {
        return {
            ok: false,
            input: String(targetInput || ''),
            error: err.message,
        };
    }

    const homeRes = await safeFetchText(parsedInput.toString(), timeoutMs);
    if (!homeRes.ok && !homeRes.body) {
        return {
            ok: false,
            input: String(targetInput || ''),
            domain: getRootDomain(parsedInput.hostname),
            statusCode: homeRes.status,
            error: homeRes.error || `HTTP ${homeRes.status} fetching ${parsedInput.toString()}`,
        };
    }

    const finalHomeUrl = homeRes.url || parsedInput.toString();
    const finalParsed = new URL(finalHomeUrl);
    const origin = finalParsed.origin;
    const rootDomain = getRootDomain(finalParsed.hostname);

    const discovery = discoverHighSignalInternalLinks(homeRes.body, origin, rootDomain);
    const pagesToCrawl = discovery.subpages.slice(0, maxSubpages);

    // Crawl high-signal subpages + optional lightweight /llms.txt & /.well-known/mcp.json probe in parallel
    const subTasks = pagesToCrawl.map((p) =>
        safeFetchText(p.url, Math.min(7000, timeoutMs), 1500000).then((r) => ({ ...p, res: r })).catch(() => ({ ...p, res: { ok: false, body: '', headers: {} } }))
    );

    if (pagesToCrawl.length < maxSubpages) {
        const seenUrls = new Set(pagesToCrawl.map((p) => p.url));
        for (const fb of [
            { path: '/contact', bucket: 'contact', priority: 60 },
            { path: '/pricing', bucket: 'pricing', priority: 50 },
            { path: '/careers', bucket: 'careers', priority: 45 },
        ]) {
            if (pagesToCrawl.length >= maxSubpages) break;
            const u = `${origin}${fb.path}`;
            if (!seenUrls.has(u) && !pagesToCrawl.some((p) => p.bucket === fb.bucket)) {
                pagesToCrawl.push({ url: u, bucket: fb.bucket, priority: fb.priority });
                seenUrls.add(u);
            }
        }
    }

    let llmsProbePromise = Promise.resolve({ ok: false });
    let mcpProbePromise = Promise.resolve({ ok: false });
    let x402ProbePromise = Promise.resolve({ ok: false });
    let secTxtPromise = safeFetchText(`${origin}/.well-known/security.txt`, 4500, 20000).catch(() => ({ ok: false }));
    if (checkAgenticFiles) {
        llmsProbePromise = safeFetchText(`${origin}/llms.txt`, 4500, 30000).catch(() => ({ ok: false }));
        mcpProbePromise = safeFetchText(`${origin}/.well-known/mcp.json`, 4500, 30000).catch(() => ({ ok: false }));
        x402ProbePromise = safeFetchText(`${origin}/.well-known/x402`, 4500, 30000).catch(() => ({ ok: false }));
    }

    const [subResults, llmsRes, mcpRes, x402Res, secTxtRes] = await Promise.all([
        Promise.all(subTasks),
        llmsProbePromise,
        mcpProbePromise,
        x402ProbePromise,
        secTxtPromise,
    ]);

    const crawledPages = [
        { url: finalHomeUrl, bucket: 'homepage', status: homeRes.status },
        ...subResults.filter((s) => s.res && s.res.ok).map((s) => ({ url: s.url, bucket: s.bucket, status: s.res.status })),
    ];

    const combinedHtmlParts = [homeRes.body];
    for (const s of subResults) {
        if (s.res && s.res.ok && s.res.body) combinedHtmlParts.push(s.res.body);
    }
    if (secTxtRes && secTxtRes.ok && secTxtRes.body && !/<html/i.test(secTxtRes.body.slice(0, 150))) {
        combinedHtmlParts.push(secTxtRes.body);
    }
    const cspBlob = [homeRes.headers['content-security-policy'], homeRes.headers['content-security-policy-report-only']].filter(Boolean).join(' ');
    const combinedHtml = combinedHtmlParts.join('\n');
    const techSearchBlob = `${combinedHtml}\n${cspBlob}`;

    // Firmographics
    const meta = extractMetaAndFirmographics(homeRes.body, rootDomain);

    // Emails
    const rawEmails = new Set([
        ...extractEmailsFromHtml(combinedHtml),
        ...meta.schemaEmails.map(cleanAndValidateEmail).filter(Boolean),
    ]);
    const structuredEmails = [...rawEmails]
        .map((email) => {
            const emailDomain = email.split('@')[1];
            const isCompanyDomain = getRootDomain(emailDomain) === rootDomain;
            const role = classifyEmailRole(email);
            return { email, role, isCompanyDomain };
        })
        .sort((a, b) => {
            if (a.isCompanyDomain !== b.isCompanyDomain) return a.isCompanyDomain ? -1 : 1;
            const priorityOrder = { sales_gtm: 1, founder_exec: 2, general_inbox: 3, direct_or_custom: 4, press_media: 5, careers_talent: 6, support_cs: 7, security_legal: 8 };
            return (priorityOrder[a.role] || 9) - (priorityOrder[b.role] || 9);
        });

    // Phones
    const rawPhones = new Set([
        ...extractPhonesFromHtml(combinedHtml),
        ...meta.schemaPhones.map((p) => p.trim()).filter(Boolean),
    ]);

    // Social profiles (HTML + JSON-LD sameAs)
    const socialSource = `${combinedHtml}\n${meta.schemaSameAs.join('\n')}`;
    const socialProfiles = extractSocialProfiles(socialSource);

    // ATS detection across all crawled pages
    let atsProvider = null;
    let atsSlug = null;
    let atsBoardUrl = null;
    for (const ats of ATS_PATTERNS) {
        const am = combinedHtml.match(ats.re);
        if (am) {
            atsProvider = ats.provider;
            atsSlug = am[1];
            atsBoardUrl = am[0];
            break;
        }
    }

    // Tech stack detection
    const techStack = [];
    const techByCategory = {
        frontend_cms: [],
        crm_marketing: [],
        analytics_product: [],
        payments_commerce: [],
        cloud_infra: [],
        ai_agentic: [],
    };
    for (const sig of TECH_SIGNATURES) {
        try {
            if (sig.test(techSearchBlob, homeRes.headers)) {
                techStack.push(sig.name);
                techByCategory[sig.cat].push(sig.name);
            }
        } catch {}
    }

    const hasLlmsTxt = Boolean(llmsRes.ok && llmsRes.body && !/<html/i.test(llmsRes.body.slice(0, 200)) && llmsRes.body.trim().length > 20);
    const hasMcpManifest = Boolean(mcpRes.ok && mcpRes.body && mcpRes.body.trim().startsWith('{'));
    const hasX402Manifest = Boolean(x402Res.ok && x402Res.body && x402Res.body.trim().startsWith('{'));

    if (hasLlmsTxt) {
        techStack.push('llms.txt');
        techByCategory.ai_agentic.push('llms.txt');
    }
    if (hasMcpManifest) {
        techStack.push('MCP Server Manifest');
        techByCategory.ai_agentic.push('MCP Server Manifest');
    }
    if (hasX402Manifest) {
        techStack.push('x402 Agentic Payments');
        techByCategory.ai_agentic.push('x402 Agentic Payments');
    }

    // Pricing & GTM signals
    const pricingSignals = [];
    if (/\b(start free trial|free trial|try for free|get started free|free forever)\b/i.test(combinedHtml)) {
        pricingSignals.push('free_trial_or_freemium');
    }
    if (/\b(book a demo|request a demo|schedule a demo|talk to sales|contact sales)\b/i.test(combinedHtml)) {
        pricingSignals.push('sales_assisted_demo');
    }
    if (/\b(per seat|\/month|\/mo\b|billed annually|usage-based|pay as you go)\b/i.test(combinedHtml)) {
        pricingSignals.push('transparent_saas_pricing');
    }
    if (/\b(enterprise plan|custom pricing|soc\s*2|hipaa|sso|saml)\b/i.test(combinedHtml)) {
        pricingSignals.push('enterprise_ready');
    }

    const isHiring = Boolean(discovery.hasCareersLink || atsProvider);

    // Compute 0-100 Outbound Lead Quality & Enrichment Completeness Score
    let leadScore = 20; // live reachable website with metadata
    if (meta.description) leadScore += 5;
    if (structuredEmails.length >= 1) leadScore += 22;
    if (structuredEmails.some((e) => e.isCompanyDomain && ['sales_gtm', 'founder_exec', 'general_inbox', 'direct_or_custom'].includes(e.role))) leadScore += 13;
    if (rawPhones.size >= 1) leadScore += 5;
    const socialCount = Object.keys(socialProfiles).length;
    if (socialCount >= 1) leadScore += 8;
    if (socialProfiles.linkedin) leadScore += 7;
    if (techStack.length >= 3) leadScore += 8;
    if (discovery.hasPricingLink || pricingSignals.length > 0) leadScore += 6;
    if (isHiring) leadScore += 6;
    leadScore = Math.min(100, leadScore);

    const leadTier =
        leadScore >= 75
            ? 'HOT_OUTBOUND_READY'
            : leadScore >= 55
            ? 'ENRICHED_B2B_ACCOUNT'
            : leadScore >= 35
            ? 'TECH_AND_SOCIAL_PROFILE'
            : 'BASIC_WEB_PRESENCE';

    return {
        ok: true,
        enrichedAt: new Date().toISOString(),
        domain: rootDomain,
        url: finalHomeUrl,
        companyName: meta.companyName,
        description: meta.description,
        logoUrl: meta.logoOrImageUrl,
        headquartersAddress: meta.headquartersAddress,
        foundingDate: meta.foundingDate,
        employeesEstimate: meta.employeesEstimate,
        leadQualityScore: leadScore,
        leadTier,
        contactSummary: {
            totalEmailsFound: structuredEmails.length,
            companyDomainEmailsCount: structuredEmails.filter((e) => e.isCompanyDomain).length,
            primaryOutboundEmail: structuredEmails[0]?.email || null,
            phonesCount: rawPhones.size,
            socialPlatformsCount: socialCount,
        },
        emails: structuredEmails,
        phones: [...rawPhones],
        socialProfiles,
        techStackCount: techStack.length,
        techStack,
        techByCategory,
        gtmAndPricing: {
            hasPricingPage: discovery.hasPricingLink,
            pricingPageUrl: discovery.pricingPageUrl,
            pricingSignals,
        },
        hiringAndAts: {
            isHiring,
            careersPageUrl: atsBoardUrl || discovery.careersPageUrl,
            atsProvider,
            atsSlug,
            atsBoardUrl,
        },
        emailInfrastructure: await inspectDomainEmailDns(rootDomain),
        agenticReadiness: {
            hasLlmsTxt,
            hasMcpManifest,
            hasX402Manifest,
        },
        crawlStats: {
            pagesCrawledCount: crawledPages.length,
            crawledPages,
            durationMs: Date.now() - startedAt,
        },
    };
}

module.exports = {
    enrichCompanyDomain,
    maskEmailForPreview,
    getRootDomain,
    assertSafePublicUrl,
};
