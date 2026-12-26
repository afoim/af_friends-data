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
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');

// ── Configuration ──────────────────────────────────────────────
const MAX_RETRIES = 2;
const TIMEOUT_MS = 30000;
const MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
const ALLOWED_SUBRESOURCE_NON_HTTP_PROTOCOLS = new Set(['data:', 'blob:', 'about:']);
const STRIPPED_REQ_HEADERS = new Set([
  'accept-encoding',
  'connection',
  'host',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
]);
const STRIPPED_RES_HEADERS = new Set([
  'connection',
  'content-length',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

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

function expandIpv6Groups(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase().split('%')[0];
  if (!ip || net.isIP(ip) !== 6) return null;

  const halves = ip.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1 || net.isIP(tok) !== 4) return null;
        const octets = tok.split('.').map(Number);
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parseSide(halves[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(halves[0]);
  const right = parseSide(halves[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function ipv4FromGroups(hi, lo) {
  return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
}

function isBlockedIpv6(rawIp) {
  const groups = expandIpv6Groups(rawIp);
  if (!groups) return true;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;

  // :: (unspecified) and ::1 (loopback)
  const first7Zero = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0;
  if (first7Zero && (g7 === 0 || g7 === 1)) return true;

  const first5Zero = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  // IPv4-mapped IPv6 (::ffff:a.b.c.d / ::ffff:xxyy:zzww / expanded forms)
  if (first5Zero && g5 === 0xffff) return isBlockedIpv4(ipv4FromGroups(g6, g7));
  // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
  if (first5Zero && g5 === 0) return isBlockedIpv4(ipv4FromGroups(g6, g7));
  // RFC 2765 IPv4-translated (::ffff:0:a.b.c.d)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;

  if ((g0 & 0xfe00) === 0xfc00) return true; // fc00::/7 (unique local)
  if ((g0 & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
  if ((g0 & 0xffc0) === 0xfec0) return true; // fec0::/10 (deprecated site-local)
  if ((g0 & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
  if (g0 === 0x2001 && g1 === 0x0db8) return true; // 2001:db8::/32 (doc)
  if (g0 === 0x2001 && g1 === 0x0000) return true; // 2001::/32 (Teredo)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true; // 100::/64 (discard-only)
  if (g0 === 0x0064 && g1 === 0xff9b) return true; // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64)
  if (g0 === 0x2002) return true; // 2002::/16 (6to4)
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

async function resolvePublicUrl(rawUrl, lookup = (host) => dns.lookup(host, { all: true, verbatim: true })) {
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
    const family = net.isIP(host);
    return { url: u, records: [{ address: host, family }] };
  }
  const records = await lookup(host);
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`DNS resolution returned no records for ${host}`);
  }
  const validated = [];
  for (const rec of records) {
    const addr = typeof rec === 'string' ? rec : rec?.address;
    if (!addr || isBlockedIp(addr)) {
      throw new Error(`Blocked non-public resolved IP for ${host}`);
    }
    const family = net.isIP(addr);
    validated.push({ address: addr, family });
  }
  return { url: u, records: validated };
}

async function assertPublicUrl(rawUrl, lookup = (host) => dns.lookup(host, { all: true, verbatim: true })) {
  const { url } = await resolvePublicUrl(rawUrl, lookup);
  return url;
}

function buildPinnedLookup(records) {
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error('No validated IP records to pin');
  }
  const primary = records[0];
  return (_hostname, options, cb) => {
    const callback = typeof options === 'function' ? options : cb;
    if (options && typeof options === 'object' && options.all) {
      callback(null, records.map((r) => ({ address: r.address, family: r.family })));
      return;
    }
    callback(null, primary.address, primary.family);
  };
}

async function decideRouteAction(reqUrl, lookup = (host) => dns.lookup(host, { all: true, verbatim: true })) {
  let u;
  try {
    u = new URL(reqUrl);
  } catch {
    return { action: 'abort', error: new Error('Blocked invalid request URL') };
  }
  if (u.protocol === 'http:' || u.protocol === 'https:') {
    try {
      const resolved = await resolvePublicUrl(u.href, lookup);
      return { action: 'fulfill-pinned', url: resolved.url, records: resolved.records };
    } catch (err) {
      return { action: 'abort', error: err };
    }
  }
  if (ALLOWED_SUBRESOURCE_NON_HTTP_PROTOCOLS.has(u.protocol)) {
    return { action: 'continue' };
  }
  return { action: 'abort', error: new Error(`Blocked disallowed protocol: ${u.protocol}`) };
}

function fetchPinned(urlObj, records, { method = 'GET', headers = {}, body = null, timeoutMs = TIMEOUT_MS, maxBytes = MAX_RESPONSE_BYTES } = {}) {
  const transport = urlObj.protocol === 'https:' ? https : http;
  const host = stripBrackets(urlObj.hostname);
  const reqHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const lower = k.toLowerCase();
    if (!lower.startsWith(':') && !STRIPPED_REQ_HEADERS.has(lower) && v !== undefined) {
      reqHeaders[lower] = v;
    }
  }
  reqHeaders['accept-encoding'] = 'identity';
  if (body && body.length > 0) {
    reqHeaders['content-length'] = String(body.length);
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, val) => {
      if (settled) return;
      settled = true;
      fn(val);
    };
    const req = transport.request(
      {
        protocol: urlObj.protocol,
        hostname: host,
        port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80),
        path: `${urlObj.pathname}${urlObj.search}`,
        method,
        headers: reqHeaders,
        servername: net.isIP(host) ? undefined : host,
        lookup: net.isIP(host) ? undefined : buildPinnedLookup(records),
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > maxBytes) {
            req.destroy(new Error(`Blocked response exceeding ${maxBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          const outHeaders = {};
          for (const [k, v] of Object.entries(res.headers || {})) {
            const lower = k.toLowerCase();
            if (STRIPPED_RES_HEADERS.has(lower) || v === undefined) continue;
            outHeaders[lower] = Array.isArray(v) ? v.join(', ') : String(v);
          }
          done(resolve, {
            status: res.statusCode || 200,
            headers: outHeaders,
            body: Buffer.concat(chunks),
          });
        });
        res.on('error', (err) => done(reject, err));
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`Pinned request timed out after ${timeoutMs}ms`));
    });
    req.on('error', (err) => done(reject, err));
    if (body && body.length > 0) req.write(body);
    req.end();
  });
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
          '--disable-background-networking',
          '--dns-prefetch-disable',
          '--disable-features=DnsOverHttps',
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

      // Block all outbound WebSocket upgrades (ws:/wss:) to prevent protocol smuggling.
      if (typeof page.routeWebSocket === 'function') {
        await page.routeWebSocket('**/*', (ws) => ws.close());
      }

      // Guard every outbound request and redirect against SSRF, protocol smuggling, and DNS rebinding.
      let ssrfBlockedError = null;
      await page.route('**/*', async (route) => {
        const req = route.request();
        const reqUrl = req.url();
        const decision = await decideRouteAction(reqUrl);
        if (decision.action === 'abort') {
          if (req.isNavigationRequest() && req.frame() === page.mainFrame() && !ssrfBlockedError) {
            ssrfBlockedError = decision.error;
          }
          return route.abort('blockedbyclient');
        }
        if (decision.action === 'fulfill-pinned') {
          try {
            const upstream = await fetchPinned(decision.url, decision.records, {
              method: req.method(),
              headers: req.headers(),
              body: req.postDataBuffer(),
              timeoutMs: TIMEOUT_MS,
            });
            return route.fulfill({
              status: upstream.status,
              headers: upstream.headers,
              body: upstream.body,
            });
          } catch (err) {
            if (String(err?.message || '').startsWith('Blocked ')) {
              if (req.isNavigationRequest() && req.frame() === page.mainFrame() && !ssrfBlockedError) {
                ssrfBlockedError = err;
              }
            }
            return route.abort('failed');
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
  expandIpv6Groups,
  resolvePublicUrl,
  assertPublicUrl,
  buildPinnedLookup,
  decideRouteAction,
  fetchPinned,
  MAX_RESPONSE_BYTES,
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
