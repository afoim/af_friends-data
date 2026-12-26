#!/usr/bin/env node
/**
 * Standalone Playwright URL checker with anti-detection measures and SSRF guards.
 *
 * Usage: node check-url.js <url>
 *
 * Outputs a single JSON line to stdout:
 *   { ok: boolean, status?: number, finalUrl?: string, contentType?: string,
 *     bodyLength?: number, links?: string[], error?: string }
 */

const dns = require('node:dns').promises;
const net = require('node:net');

// ── Configuration ──────────────────────────────────────────────
const MAX_RETRIES = 2;
const TIMEOUT_MS = 30000;

// ── SSRF protection ────────────────────────────────────────────

function isBlockedIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8 (unspecified/this-network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24, 192.0.2.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

function isBlockedIpv6(rawIp) {
  const ip = String(rawIp || '').toLowerCase().split('%')[0];
  if (ip === '::' || ip === '::1') return true;
  // IPv4-mapped IPv6 (::ffff:a.b.c.d or ::ffff:xxyy:zzww)
  const mappedDotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(ip);
  if (mappedDotted) return isBlockedIpv4(mappedDotted[1]);
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(ip);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    return isBlockedIpv4(ipv4);
  }
  const firstGroupHex = ip.split(':')[0];
  const firstGroup = firstGroupHex ? parseInt(firstGroupHex, 16) : 0;
  if (!Number.isInteger(firstGroup)) return true;
  if ((firstGroup & 0xfe00) === 0xfc00) return true; // fc00::/7 (unique local)
  if ((firstGroup & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
  if ((firstGroup & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
  if (ip.startsWith('2001:db8:') || ip.startsWith('2001:0db8:')) return true; // doc
  if (ip.startsWith('64:ff9b:')) return true; // NAT64 well-known prefix
  if (ip.startsWith('2002:')) return true; // 6to4 can embed private IPv4
  return false;
}

function isBlockedIp(ip) {
  const family = net.isIP(ip);
  if (family === 4) return isBlockedIpv4(ip);
  if (family === 6) return isBlockedIpv6(ip);
  return true;
}

function stripBrackets(hostname) {
  const h = String(hostname || '').trim().toLowerCase();
  return h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
}

async function assertPublicUrl(rawUrl, lookup = (host) => dns.lookup(host, { all: true, verbatim: true })) {
  const u = new URL(rawUrl);
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) {
    throw new Error('Blocked non-http(s) or credentialed URL');
  }
  const host = stripBrackets(u.hostname);
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Blocked local/internal hostname');
  }
  if (net.isIP(host)) {
    if (isBlockedIp(host)) throw new Error(`Blocked non-public IP address: ${host}`);
    return u;
  }
  const records = await lookup(host);
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`DNS resolution returned no records for ${host}`);
  }
  for (const rec of records) {
    const addr = typeof rec === 'string' ? rec : rec?.address;
    if (!addr || isBlockedIp(addr)) {
      throw new Error(`Blocked non-public resolved IP for ${host}`);
    }
  }
  return u;
}

// ── Helpers ────────────────────────────────────────────────────

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function buildUserAgent(browserVersion) {
  const version = browserVersion || '150.0.0.0';
  return `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${version} Safari/537.36`;
}

function buildAntiDetectionScript(userAgent) {
  const ua = JSON.stringify(userAgent);
  return `
    Object.defineProperty(navigator, 'webdriver', { get: () => false });
    Object.defineProperty(navigator, 'plugins', {
      get: () => {
        var arr = [1, 2, 3, 4, 5];
        arr.item = function (i) { return arr[i]; };
        arr.namedItem = function () { return null; };
        arr.refresh = function () {};
        return arr;
      },
    });
    Object.defineProperty(navigator, 'languages', {
      get: function () { return ['zh-CN', 'zh', 'en-US', 'en']; },
    });
    if (!window.chrome) {
      window.chrome = { runtime: {} };
    }
    var _perms = window.navigator.permissions;
    if (_perms && _perms.query) {
      var _origQuery = _perms.query;
      _perms.query = function (parameters) {
        if (parameters.name === 'notifications') {
          return Promise.resolve({ state: Notification.permission, onchange: null });
        }
        return _origQuery.call(_perms, parameters);
      };
    }
    Object.defineProperty(navigator, 'userAgent', {
      get: function () { return ${ua}; },
    });
    Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 8 });
    Object.defineProperty(navigator, 'deviceMemory', { get: () => 8 });
  `;
}

// ── Main logic ─────────────────────────────────────────────────

async function checkUrl(url) {
  try {
    await assertPublicUrl(url);
  } catch (err) {
    process.stdout.write(JSON.stringify({ ok: false, error: err?.message || 'Blocked URL' }));
    return;
  }

  const { chromium } = await import('@playwright/test');
  let lastError;

  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    let browser;
    try {
      browser = await chromium.launch({
        headless: true,
        args: [
          '--disable-blink-features=AutomationControlled',
          '--no-sandbox',
          '--disable-dev-shm-usage',
          '--disable-setuid-sandbox',
          '--disable-infobars',
          '--window-size=1920,1080',
        ],
      });

      const browserVersion = browser.version();
      const userAgent = buildUserAgent(browserVersion);

      const context = await browser.newContext({
        userAgent,
        viewport: { width: 1920, height: 1080 },
        locale: 'zh-CN',
        timezoneId: 'Asia/Shanghai',
        extraHTTPHeaders: {
          'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
        },
      });

      const page = await context.newPage();
      await page.addInitScript(buildAntiDetectionScript(userAgent));

      // Guard every outbound HTTP(S) request and redirect against SSRF.
      let ssrfBlockedError = null;
      await page.route('**/*', async (route) => {
        const req = route.request();
        const reqUrl = req.url();
        if (/^https?:/i.test(reqUrl)) {
          try {
            await assertPublicUrl(reqUrl);
          } catch (err) {
            if (req.isNavigationRequest() && req.frame() === page.mainFrame() && !ssrfBlockedError) {
              ssrfBlockedError = err;
            }
            return route.abort('blockedbyclient');
          }
        }
        return route.continue();
      });

      const response = await page.goto(url, {
        waitUntil: 'domcontentloaded',
        timeout: TIMEOUT_MS,
      });

      if (ssrfBlockedError) {
        throw ssrfBlockedError;
      }
      if (!response) {
        throw new Error('Navigation returned no response');
      }

      const finalUrl = page.url();
      await assertPublicUrl(finalUrl);

      await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {
        console.error(`[check-url] networkidle not reached for ${url} within 5 s – proceeding with current DOM`);
      });

      const body = await page.content();
      const status = response.status();
      const headers = response.headers();
      const contentType = headers['content-type'] || '';

      const result = {
        ok: status >= 200 && status < 400,
        status,
        finalUrl,
        contentType,
        bodyLength: body.length,
        links: await page.locator('a[href]').evaluateAll((anchors) =>
          anchors.slice(0, 5000).map((a) => a.href).filter((href) => /^https?:/.test(href))
        ),
      };

      process.stdout.write(JSON.stringify(result));

      try {
        await browser.close();
      } catch (closeErr) {
        console.error(`[check-url] browser.close() warning: ${closeErr.message}`);
      }
      return;
    } catch (e) {
      if (browser) await browser.close().catch(() => {});
      lastError = e;

      if (String(e?.message || '').startsWith('Blocked ')) {
        break;
      }

      if (attempt < MAX_RETRIES) {
        const backoff = Math.pow(2, attempt);
        console.error(
          `[check-url] Attempt ${attempt + 1}/${MAX_RETRIES + 1} failed for ${url}: ${e.message}. Retrying in ${backoff}s...`
        );
        await sleep(backoff * 1000);
      }
    }
  }

  process.stdout.write(
    JSON.stringify({ ok: false, error: lastError?.message || String(lastError) })
  );
}

module.exports = {
  isBlockedIpv4,
  isBlockedIpv6,
  isBlockedIp,
  assertPublicUrl,
  checkUrl,
};

if (require.main === module) {
  const url = process.argv[2];
  if (!url) {
    process.stdout.write(JSON.stringify({ ok: false, error: 'No URL provided' }));
    process.exit(1);
  }

  checkUrl(url).catch((e) => {
    process.stdout.write(JSON.stringify({ ok: false, error: e?.message || String(e) }));
    process.exit(1);
  });
}
