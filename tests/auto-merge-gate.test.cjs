const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { ownership, validateChange, applyResults, formatApplyErrors, checkRequests, listAllComments } = require('../.github/scripts/auto-pr.js');
const { isBlockedIp, assertPublicUrl } = require('../.github/scripts/check-url.js');

const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
const fixture = {
  number: 96,
  file: { filename: 'data/friends/test.json', status: 'modified' },
  previous: { url: 'https://old.example' },
  current: {
    name: 'test',
    avatar: 'https://cdn.example/avatar.png',
    url: 'https://new.example',
    backlink: 'https://new.example/links',
  },
  siteBase: 'https://2x.nz/',
};

test('DNS must prove the original domain with an exact TXT value, including chunked records', async () => {
  assert(await ownership('old.example', 96, async () => [['acofork-verification=', '96']]));
  assert(!await ownership('old.example', 96, async () => [['prefix-acofork-verification=96']]));
  assert(!await ownership('old.example', 96, async () => [['acofork-verification=97']]));
});

test('verified external owner updates automatically; no repository collaborator permission needed', async () => {
  let host;
  await validateChange(fixture, {
    ownership: async (h) => { host = h; return true; },
    lookup: publicLookup,
    check: async () => ({ ok: true, links: ['https://www.acofork.com/'] }),
  });
  assert.equal(host, 'old.example');
});

test('failed ownership never reaches browser checks; bad paths and VIP escalation cannot pass', async () => {
  await assert.rejects(() => validateChange(fixture, { ownership: async () => false, check: () => { throw Error('browser must not run'); } }), /TXT/);
  await assert.rejects(() => validateChange({ ...fixture, file: { ...fixture.file, filename: '.github/workflows/a.yml' } }, {}), /JSON/);
  await assert.rejects(() => validateChange({ ...fixture, current: { ...fixture.current, vip: true } }, { ownership: async () => true }), /VIP/);
});

test('every friend update must pass live backlink checks, never old labels', async () => {
  for (const body of ['', '<a href="https://other.example">other</a>']) {
    await assert.rejects(() => validateChange(fixture, { ownership: async () => true, lookup: publicLookup, check: async () => ({ ok: true, body }) }), /双向链接/);
  }
  await assert.rejects(() => validateChange(fixture, { ownership: async () => true, lookup: publicLookup, check: async () => ({ ok: true, body: '<!-- <a href="https://2x.nz/">fake</a> -->', links: [] }) }), /双向链接/);
  await assert.rejects(() => validateChange({ ...fixture, current: { ...fixture.current, backlink: 'https://other.example/links' } }, { ownership: async () => true, lookup: publicLookup, check: async () => ({ ok: true }) }), /域名/);
});

test('SSRF blocks loopback, private, link-local, CGNAT, reserved IPs, and DNS rebinding to them', async () => {
  for (const ip of ['127.0.0.1', '10.0.0.1', '172.16.0.5', '192.168.1.1', '169.254.169.254', '100.64.0.1', '224.0.0.1', '240.0.0.1', '::1', 'fe80::1', 'fc00::1', '::ffff:127.0.0.1', '::ffff:169.254.169.254']) {
    assert.equal(isBlockedIp(ip), true, `${ip} must be blocked`);
  }
  assert.equal(isBlockedIp('93.184.216.34'), false);
  assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false);
  await assert.rejects(() => assertPublicUrl('http://127.0.0.1:8080/'), /Blocked/);
  await assert.rejects(() => assertPublicUrl('http://169.254.169.254/latest/meta-data/'), /Blocked/);
  await assert.rejects(() => assertPublicUrl('http://evil.example/', async () => [{ address: '127.0.0.1', family: 4 }]), /Blocked/);
  await assert.rejects(() => validateChange(fixture, {
    ownership: async () => true,
    lookup: async () => [{ address: '10.0.0.2', family: 4 }],
    check: () => { throw Error('browser must not run for private IP'); },
  }), /Blocked/);
});

test('self-site blacklist matches hostname ignoring port and rejects www.2x.nz', async () => {
  for (const badSite of ['https://www.2x.nz', 'https://2x.nz:8443', 'https://www.acofork.com:443']) {
    await assert.rejects(() => validateChange({
      ...fixture,
      current: { ...fixture.current, url: badSite, backlink: `${badSite}/links` },
    }, {
      ownership: async () => true,
      lookup: publicLookup,
      check: async () => ({ ok: true, links: ['https://2x.nz/'] }),
    }), /自己的网站地址/);
  }
});

test('listAllComments paginates beyond 100 comments', async () => {
  const pagesSeen = [];
  const github = {
    rest: {
      issues: {
        listComments: async ({ page }) => {
          pagesSeen.push(page);
          if (page === 1) return { data: Array.from({ length: 100 }, (_, i) => ({ id: i + 1 })) };
          return { data: [{ id: 101, user: { type: 'Bot' }, body: '<!-- acofork-auto-pr -->\nold' }] };
        },
      },
    },
  };
  const all = await listAllComments(github, { owner: 'o', repo: 'r' }, 96);
  assert.deepEqual(pagesSeen, [1, 2]);
  assert.equal(all.length, 101);
});

test('remove requires DNS ownership but no backlink; merge pins SHA and ignores changed heads', async () => {
  await validateChange({ ...fixture, file: { ...fixture.file, status: 'removed' } }, { ownership: async () => true, check: () => { throw Error('no browser'); } });
  const calls = [];
  let sha = 'a'.repeat(40);
  const github = { rest: { pulls: { get: async () => ({ data: { state: 'open', head: { sha } } }), merge: async (x) => calls.push(x) }, issues: { listComments: async () => ({ data: [] }), createComment: async () => {}, updateComment: async () => {} } } };
  const result = { number: 96, head: sha, passed: true, message: 'pass' };
  await applyResults({ github, context: { repo: { owner: 'o', repo: 'r' } } }, [result]);
  assert.equal(calls[0].sha, sha);
  sha = 'b'.repeat(40);
  await applyResults({ github, context: { repo: { owner: 'o', repo: 'r' } } }, [result]);
  assert.equal(calls.length, 1);
});

test('fork PRs are refused before merge; the error is a fixed message, never a live token or API dump', async () => {
  const github = { rest: { pulls: { get: async () => ({ data: { state: 'open', draft: false, changed_files: 1, head: { sha: 'a'.repeat(40), repo: { full_name: 'someone/fork' } } } }), listFiles: async () => ({ data: [{ filename: 'data/friends/x.json', status: 'added' }] }), merge: async () => { throw Error('network must not be touched'); }, list: async () => ({ data: [] }) }, repos: { getContent: async () => ({ data: { content: Buffer.from('{}').toString('base64'), type: 'file', size: 2 } }) } } };
  const results = await checkRequests({ github, context: { repo: { owner: 'o', repo: 'r' }, eventName: 'pull_request_target', payload: { pull_request: { number: 96 } } } }, { ownership: async () => true, check: async () => ({ ok: true }) });
  assert.equal(results.length, 1);
  assert.equal(results[0].passed, false);
  assert(/副本/.test(results[0].message));
  assert(!/bearer|redacted/.test(results[0].message));
});

test('network/browser checks and write credentials are in separate trusted jobs', () => {
  const source = fs.readFileSync('.github/workflows/auto-pr.yml', 'utf8');
  const check = source.split('  check:')[1].split('  apply:')[0];
  const apply = source.split('  apply:')[1];
  assert(!check.includes('contents: write'));
  assert(apply.includes('contents: write'));
  assert(!apply.includes('playwright install'));
  assert(source.includes('persist-credentials: false'));
  assert(!source.includes('getCollaboratorPermissionLevel'));
  assert(source.includes('schedule:'));
});

test('build.js resolveAvatar rejects protocol-relative URLs', () => {
  const src = fs.readFileSync('scripts/build.js', 'utf8');
  assert.match(src, /avatar\.startsWith\('\/\/'\)/);
});

test('auto-pr.js loads cleanly without @playwright/test installed', () => {
  const Module = require('node:module');
  const origLoad = Module._load;
  const autoPrPath = require.resolve('../.github/scripts/auto-pr.js');
  const checkUrlPath = require.resolve('../.github/scripts/check-url.js');
  const savedAutoPr = require.cache[autoPrPath];
  const savedCheckUrl = require.cache[checkUrlPath];
  delete require.cache[autoPrPath];
  delete require.cache[checkUrlPath];
  Module._load = function patchedLoad(request, parent, isMain) {
    if (request === '@playwright/test' || request === 'playwright') {
      throw new Error(`Cannot find module '${request}'`);
    }
    return origLoad.apply(this, arguments);
  };
  try {
    const loaded = require('../.github/scripts/auto-pr.js');
    assert.equal(typeof loaded.applyResults, 'function');
    assert.equal(typeof loaded.checkRequests, 'function');
  } finally {
    Module._load = origLoad;
    if (savedAutoPr) require.cache[autoPrPath] = savedAutoPr;
    else delete require.cache[autoPrPath];
    if (savedCheckUrl) require.cache[checkUrlPath] = savedCheckUrl;
    else delete require.cache[checkUrlPath];
  }
});

test('check-url.js only propagates SSRF navigation error for mainFrame requests', () => {
  const src = fs.readFileSync('.github/scripts/check-url.js', 'utf8');
  assert.match(src, /req\.isNavigationRequest\(\)\s*&&\s*req\.frame\(\)\s*===\s*page\.mainFrame\(\)/);
  assert.match(src, /return route\.abort\('blockedbyclient'\)/);
});

test('checkRequests paginates beyond 100 open PRs and isolates per-PR failures', async () => {
  const page1 = Array.from({ length: 100 }, (_, i) => ({ number: i + 1 }));
  const page2 = [{ number: 101 }, { number: 102 }];
  const pagesSeen = [];
  const github = {
    rest: {
      pulls: {
        list: async ({ page }) => {
          pagesSeen.push(page);
          return { data: page === 1 ? page1 : page === 2 ? page2 : [] };
        },
        get: async ({ pull_number }) => {
          if (pull_number === 2) throw new Error('boom-pr-2');
          return {
            data: {
              state: 'open',
              draft: false,
              changed_files: 1,
              head: { sha: 'a'.repeat(40), repo: { full_name: 'someone/fork' } },
            },
          };
        },
      },
    },
  };
  const results = await checkRequests(
    { github, context: { repo: { owner: 'o', repo: 'r' }, eventName: 'schedule', payload: {} } },
    {},
  );
  assert.deepEqual(pagesSeen, [1, 2]);
  assert.equal(results.length, 102);
  const failed = results.find(r => r.number === 2);
  assert.equal(failed.passed, false);
  assert.equal(failed.error, true);
  assert.match(failed.message, /boom-pr-2/);
  const last = results.find(r => r.number === 102);
  assert.ok(last, 'PR #102 must be processed beyond the first 100 open PRs');
  assert.match(last.message, /副本/);
});

test('applyResults isolates per-PR failures and skips invalid errored entries without aborting remaining PRs', async () => {
  const merged = [];
  const sha = 'a'.repeat(40);
  const github = {
    rest: {
      pulls: {
        get: async ({ pull_number }) => {
          if (pull_number === 1) throw new Error('transient-500');
          return { data: { state: 'open', head: { sha } } };
        },
        merge: async (args) => merged.push(args.pull_number),
      },
      issues: {
        listComments: async () => ({ data: [] }),
        createComment: async () => {},
        updateComment: async () => {},
      },
    },
  };
  const out = await applyResults(
    { github, context: { repo: { owner: 'o', repo: 'r' } } },
    [
      { number: 99, head: null, passed: false, error: true, message: 'get failed' },
      { number: 1, head: sha, passed: true, message: 'ok' },
      { number: 2, head: sha, passed: true, message: 'ok' },
    ],
  );
  assert.deepEqual(merged, [2]);
  assert.equal(out.errors.length, 2);
  assert.deepEqual(out.errors.map(e => e.number), [99, 1]);
  assert.match(formatApplyErrors(out.errors), /#99: get failed/);
  assert.match(formatApplyErrors(out.errors), /#1: transient-500/);
});

test('auto-pr.yml passes check results via artifact file and fails apply job when errors occur', () => {
  const source = fs.readFileSync('.github/workflows/auto-pr.yml', 'utf8');
  assert.doesNotMatch(source, /CHECK_RESULTS/);
  assert.doesNotMatch(source, /setOutput\(\s*'results'/);
  assert.doesNotMatch(source, /needs\.check\.outputs\.results/);
  assert.match(source, /actions\/upload-artifact@v4/);
  assert.match(source, /actions\/download-artifact@v4/);
  assert.match(source, /check-results\.json/);
  assert.match(source, /core\.setFailed\(/);
  assert.match(source, /formatApplyErrors\(errors\)/);
});

test('listFiles HTTP 500 after SHA retrieval is recorded in apply errors instead of passing as validation rejection', async () => {
  const sha = 'c'.repeat(40);
  const commented = [];
  const github = {
    rest: {
      pulls: {
        get: async () => ({
          data: {
            state: 'open',
            draft: false,
            changed_files: 1,
            head: { sha, repo: { full_name: 'o/r' } },
            base: { sha: 'd'.repeat(40) },
          },
        }),
        listFiles: async () => {
          const err = new Error('HttpError: 500 Internal Server Error');
          err.status = 500;
          throw err;
        },
        merge: async () => { throw Error('must not merge'); },
      },
      issues: {
        listComments: async () => ({ data: [] }),
        createComment: async (args) => commented.push(args),
        updateComment: async (args) => commented.push(args),
      },
    },
  };
  const context = {
    repo: { owner: 'o', repo: 'r' },
    eventName: 'pull_request_target',
    payload: { pull_request: { number: 77 }, repository: { default_branch: 'main' } },
  };
  const results = await checkRequests({ github, context }, {});
  assert.equal(results.length, 1);
  assert.equal(results[0].head, sha);
  assert.equal(results[0].passed, false);
  assert.equal(results[0].error, true);
  assert.match(results[0].message, /500/);

  const out = await applyResults({ github, context }, results);
  assert.equal(out.errors.length, 1);
  assert.equal(out.errors[0].number, 77);
  assert.equal(commented.length, 0, 'API failure must not comment as a normal PR validation rejection');

  // Normal validation rejection (e.g. >1 file changed) stays error-free and comments on the PR.
  github.rest.pulls.listFiles = async () => ({ data: [{ filename: 'a.json' }, { filename: 'b.json' }] });
  const valResults = await checkRequests({ github, context }, {});
  assert.equal(valResults[0].passed, false);
  assert.equal(valResults[0].error, undefined);
  const valOut = await applyResults({ github, context }, valResults);
  assert.equal(valOut.errors.length, 0);
  assert.equal(commented.length, 1);
});

test('P2-12: sponsor without url enters manual review instead of failing URL parse, never auto-merges', async () => {
  const path = require('node:path');
  const sponsorDir = path.join(__dirname, '..', 'data', 'sponsors');
  const files = fs.readdirSync(sponsorDir).filter((f) => f.endsWith('.json'));
  assert.ok(files.length > 0);
  const noUrlSponsors = files
    .map((f) => ({ filename: `data/sponsors/${f}`, data: JSON.parse(fs.readFileSync(path.join(sponsorDir, f), 'utf8')) }))
    .filter((entry) => !entry.data.url);
  assert.equal(noUrlSponsors.length, files.length, 'expected current sponsor fixtures without url');

  for (const entry of noUrlSponsors) {
    // Delete PR -> ManualReviewError (never throws Invalid URL)
    await assert.rejects(
      () => validateChange({
        number: 201,
        file: { filename: entry.filename, status: 'removed' },
        previous: entry.data,
        current: null,
        siteBase: 'https://2x.nz/',
      }, {}),
      (err) => err.needsReview === true && /人工审核/.test(err.message),
    );
    // Modify PR (amount-only, preserving the real original avatar) -> ManualReviewError
    const updated = { ...entry.data, amount: '123 ￥' };
    await assert.rejects(
      () => validateChange({
        number: 202,
        file: { filename: entry.filename, status: 'modified' },
        previous: entry.data,
        current: updated,
        siteBase: 'https://2x.nz/',
      }, {
        lookup: publicLookup,
        check: async () => ({ ok: true }),
      }),
      (err) => err.needsReview === true && /人工审核/.test(err.message),
      `expected manual review for amount-only edit on ${entry.filename}`,
    );
  }

  // Real legacy fixtures (avatar: null and relative /sponsors/img/*.webp): verify non-bypass boundaries
  const anon = JSON.parse(fs.readFileSync(path.join(sponsorDir, '匿名用户.json'), 'utf8'));
  const mjt = JSON.parse(fs.readFileSync(path.join(sponsorDir, '明镜台.json'), 'utf8'));
  assert.equal(anon.avatar, null);
  assert.equal(mjt.avatar, '/sponsors/img/mjt.webp');

  // VIP escalation on legacy-avatar sponsors is still hard-rejected (not manual review)
  for (const [filename, rec] of [['data/sponsors/匿名用户.json', anon], ['data/sponsors/明镜台.json', mjt]]) {
    await assert.rejects(
      () => validateChange({
        number: 210,
        file: { filename, status: 'modified' },
        previous: rec,
        current: { ...rec, vip: true },
        siteBase: 'https://2x.nz/',
      }, { lookup: publicLookup, check: async () => ({ ok: true }) }),
      (err) => !err.needsReview && /VIP/.test(err.message),
    );
  }

  // Blank amount on legacy-avatar sponsor still hard-fails schema validation
  await assert.rejects(
    () => validateChange({
      number: 211,
      file: { filename: 'data/sponsors/明镜台.json', status: 'modified' },
      previous: mjt,
      current: { ...mjt, amount: '' },
      siteBase: 'https://2x.nz/',
    }, { lookup: publicLookup, check: async () => ({ ok: true }) }),
    (err) => !err.needsReview && /amount/.test(err.message),
  );

  // Changing avatar to a different relative path, protocol-relative URL, or null still hard-fails
  for (const badAvatar of ['/sponsors/img/other.webp', '//evil.example/a.png', null]) {
    await assert.rejects(
      () => validateChange({
        number: 212,
        file: { filename: 'data/sponsors/明镜台.json', status: 'modified' },
        previous: mjt,
        current: { ...mjt, avatar: badAvatar },
        siteBase: 'https://2x.nz/',
      }, { lookup: publicLookup, check: async () => ({ ok: true }) }),
      (err) => !err.needsReview,
    );
  }
  await assert.rejects(
    () => validateChange({
      number: 213,
      file: { filename: 'data/sponsors/匿名用户.json', status: 'modified' },
      previous: anon,
      current: { ...anon, avatar: '/sponsors/img/new.webp' },
      siteBase: 'https://2x.nz/',
    }, { lookup: publicLookup, check: async () => ({ ok: true }) }),
    (err) => !err.needsReview,
  );

  // Adding a brand-new sponsor with null or relative avatar still hard-fails
  for (const legacyAvatar of [null, '/sponsors/img/mjt.webp']) {
    await assert.rejects(
      () => validateChange({
        number: 214,
        file: { filename: 'data/sponsors/new-sponsor.json', status: 'added' },
        previous: null,
        current: { name: 'New', avatar: legacyAvatar, date: '2026-01-01', amount: '10 ￥' },
        siteBase: 'https://2x.nz/',
      }, { lookup: publicLookup, check: async () => ({ ok: true }) }),
      (err) => !err.needsReview,
    );
  }

  // VIP escalation on sponsor without url is still hard-rejected (not manual review)
  await assert.rejects(
    () => validateChange({
      number: 203,
      file: { filename: 'data/sponsors/test.json', status: 'modified' },
      previous: { name: 'A', avatar: 'https://cdn.example/a.png', date: '2026-01-01', amount: '10' },
      current: { name: 'A', avatar: 'https://cdn.example/a.png', date: '2026-01-01', amount: '10', vip: true },
      siteBase: 'https://2x.nz/',
    }, { lookup: publicLookup, check: async () => ({ ok: true }) }),
    (err) => !err.needsReview && /VIP/.test(err.message),
  );

  // Sponsor WITH url still enforces strict DNS TXT ownership
  let dnsHost = null;
  await assert.rejects(
    () => validateChange({
      number: 204,
      file: { filename: 'data/sponsors/with-url.json', status: 'removed' },
      previous: { name: 'B', url: 'https://sponsor.example/', avatar: 'https://cdn.example/b.png', date: '2026-01-01', amount: '10' },
      current: null,
      siteBase: 'https://2x.nz/',
    }, {
      ownership: async (h) => { dnsHost = h; return false; },
    }),
    (err) => !err.needsReview && /TXT/.test(err.message),
  );
  assert.equal(dnsHost, 'sponsor.example');

  // Friend without previous url still fails strictly (no manual review bypass)
  await assert.rejects(
    () => validateChange({
      number: 205,
      file: { filename: 'data/friends/no-url.json', status: 'removed' },
      previous: { name: 'F' },
      current: null,
      siteBase: 'https://2x.nz/',
    }, {}),
    (err) => !err.needsReview,
  );

  // Full checkRequests + applyResults flow marks needsReview: true, autoMerge: false, never merges, no apply error
  const sha = 'e'.repeat(40);
  let merged = false;
  const comments = [];
  const github = {
    rest: {
      pulls: {
        get: async () => ({
          data: {
            state: 'open',
            draft: false,
            changed_files: 1,
            head: { sha, repo: { full_name: 'o/r' } },
            base: { sha: 'f'.repeat(40) },
          },
        }),
        listFiles: async () => ({ data: [{ filename: 'data/sponsors/no-url.json', status: 'removed' }] }),
        merge: async () => { merged = true; },
      },
      repos: {
        getContent: async ({ path: p }) => {
          const obj = p === 'config/site.json'
            ? { url: 'https://2x.nz/' }
            : { name: 'Sponsor', avatar: 'https://cdn.example/a.png', date: '2026-01-01', amount: '10' };
          const text = JSON.stringify(obj);
          return { data: { type: 'file', size: text.length, content: Buffer.from(text).toString('base64') } };
        },
      },
      issues: {
        listComments: async () => ({ data: [] }),
        createComment: async (args) => comments.push(args),
        updateComment: async (args) => comments.push(args),
      },
    },
  };
  const context = {
    repo: { owner: 'o', repo: 'r' },
    eventName: 'pull_request_target',
    payload: { pull_request: { number: 206 }, repository: { default_branch: 'main' } },
  };
  const results = await checkRequests({ github, context }, {});
  assert.equal(results.length, 1);
  assert.equal(results[0].passed, false);
  assert.equal(results[0].needsReview, true);
  assert.equal(results[0].autoMerge, false);
  assert.equal(results[0].error, undefined);
  assert.match(results[0].message, /人工审核/);

  const applied = await applyResults({ github, context }, results);
  assert.equal(applied.errors.length, 0);
  assert.equal(merged, false);
  assert.equal(comments.length, 1);

  // Defense-in-depth: applyResults refuses merge if needsReview: true even when passed: true
  await applyResults({ github, context }, [{ number: 206, head: sha, passed: true, needsReview: true, autoMerge: false, message: 'review' }]);
  assert.equal(merged, false);
});

test('R3 P2-25a: sponsor entries enforce http/https protocol validation and route unverified/unsafe URLs away from auto-merge', async () => {
  const { validateEntry, evaluateChangeOwnership, isValidHttpUrl } = require('../.github/scripts/pr-helpers.js');
  const path = require('node:path');
  const { execFileSync } = require('node:child_process');

  const unsafeUrls = [
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'ws://127.0.0.1:9222/',
    'wss://evil.example/socket',
    'file:///etc/passwd',
    'ftp://example.com/file',
    'https://user:pass@example.com/',
    '//evil.example/path',
    'https://example.com/\r\ninjected',
    '   ',
    'not-a-url',
  ];

  for (const bad of unsafeUrls) {
    assert.equal(isValidHttpUrl(bad), false, `expected invalid url: ${bad}`);
    const err = validateEntry({
      kind: 'sponsor',
      path: 'data/sponsors/bad.json',
      data: { name: 'Bad', avatar: 'https://cdn.example/a.png', date: '2026-01-01', amount: '10 ￥', url: bad },
    });
    assert.ok(err && /url/.test(err), `validateEntry must reject sponsor url ${bad}, got ${err}`);

    await assert.rejects(
      () => validateChange({
        number: 301,
        file: { filename: 'data/sponsors/bad.json', status: 'added' },
        previous: null,
        current: { name: 'Bad', avatar: 'https://cdn.example/a.png', date: '2026-01-01', amount: '10 ￥', url: bad },
        siteBase: 'https://2x.nz/',
      }, { lookup: publicLookup, check: async () => ({ ok: true }) }),
      (e) => !e.needsReview && /url/.test(e.message),
      `validateChange must hard-reject unsafe sponsor url ${bad}`,
    );
  }

  // Non-http(s) avatar is also rejected at validateEntry
  assert.ok(validateEntry({
    kind: 'sponsor',
    path: 'data/sponsors/bad-avatar.json',
    data: { name: 'Bad', avatar: 'javascript:alert(1)', date: '2026-01-01', amount: '10 ￥' },
  }));

  // Sponsor modify/delete with non-http(s) previous.url routes to manual_review instead of DNS crash
  const plan = evaluateChangeOwnership({
    kind: 'sponsor',
    status: 'modified',
    previous: { name: 'Old', avatar: 'https://cdn.example/a.png', date: '2026-01-01', amount: '10 ￥', url: 'javascript:alert(1)' },
  });
  assert.equal(plan.mode, 'manual_review');

  // Added sponsor with a valid public http/https url routes to needsReview: true, autoMerge: false
  const sha = 'a'.repeat(40);
  const github = {
    rest: {
      pulls: {
        get: async () => ({
          data: {
            state: 'open',
            draft: false,
            changed_files: 1,
            head: { sha, repo: { full_name: 'o/r' } },
            base: { sha: 'b'.repeat(40) },
          },
        }),
        listFiles: async () => ({ data: [{ filename: 'data/sponsors/new-url.json', status: 'added' }] }),
        merge: async () => { throw Error('sponsor with unverified url must not auto-merge'); },
      },
      repos: {
        getContent: async ({ path: p }) => {
          const obj = p === 'config/site.json'
            ? { url: 'https://2x.nz/' }
            : { name: 'New', avatar: 'https://cdn.example/a.png', date: '2026-01-01', amount: '50 ￥', url: 'https://sponsor.example/' };
          const text = JSON.stringify(obj);
          return { data: { type: 'file', size: text.length, content: Buffer.from(text).toString('base64') } };
        },
      },
    },
  };
  const results = await checkRequests(
    {
      github,
      context: {
        repo: { owner: 'o', repo: 'r' },
        eventName: 'pull_request_target',
        payload: { pull_request: { number: 302 }, repository: { default_branch: 'main' } },
      },
    },
    { lookup: publicLookup, check: async () => ({ ok: true }) },
  );
  assert.equal(results.length, 1);
  assert.equal(results[0].passed, false);
  assert.equal(results[0].needsReview, true);
  assert.equal(results[0].autoMerge, false);

  // Sponsor with private/loopback url is hard-rejected by verifyPublic
  await assert.rejects(
    () => validateChange({
      number: 303,
      file: { filename: 'data/sponsors/ssrf.json', status: 'added' },
      previous: null,
      current: { name: 'SSRF', avatar: 'https://cdn.example/a.png', date: '2026-01-01', amount: '10 ￥', url: 'http://127.0.0.1:8080/' },
      siteBase: 'https://2x.nz/',
    }, { lookup: publicLookup, check: async () => ({ ok: true }) }),
    /Blocked/,
  );

  // build.js rejects unsafe sponsor url & keeps valid repository data passing
  const buildSrc = fs.readFileSync(path.join(__dirname, '..', 'scripts', 'build.js'), 'utf8');
  assert.match(buildSrc, /isValidHttpUrl\(d\.url\)/);
  assert.match(buildSrc, /isValidAvatar\(d\.avatar\)/);
  execFileSync('node', [path.join(__dirname, '..', 'scripts', 'build.js')], { cwd: path.join(__dirname, '..'), stdio: 'pipe' });
});

test('R3 P2-25a: check-url.js blocks expanded IPv6 tricks, ws:/wss: smuggling, and pins resolved IPs', async () => {
  const { isBlockedIpv6, buildPinnedLookup, decideRouteAction, expandIpv6Groups } = require('../.github/scripts/check-url.js');

  // Expanded IPv4-mapped, IPv4-compatible, RFC 2765, Teredo, NAT64, 6to4, discard, site-local
  const blockedV6 = [
    '::',
    '::1',
    '0:0:0:0:0:0:0:1',
    '::ffff:127.0.0.1',
    '0:0:0:0:0:ffff:127.0.0.1',
    '0000:0000:0000:0000:0000:ffff:7f00:0001',
    '0:0:0:0:0:ffff:a9fe:a9fe',
    '::127.0.0.1',
    '::ffff:0:127.0.0.1',
    '64:ff9b::127.0.0.1',
    '0064:ff9b:1::1',
    '2002:7f00:0001::',
    '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
    '2001:0db8::1',
    '0100::1',
    'fec0::1',
    'fd00::1',
    'fe80::1',
    'ff02::1',
  ];
  for (const ip of blockedV6) {
    assert.equal(isBlockedIpv6(ip), true, `expected blocked IPv6: ${ip}`);
  }
  assert.equal(isBlockedIpv6('2606:2800:220:1:248:1893:25c8:1946'), false);
  assert.equal(isBlockedIpv6('0:0:0:0:0:ffff:93.184.216.34'), false);
  assert.equal(expandIpv6Groups('::ffff:127.0.0.1')[5], 0xffff);

  // Protocol smuggling: ws:, wss:, file:, ftp:, gopher: MUST be aborted
  for (const badReqUrl of [
    'ws://93.184.216.34/ws',
    'wss://example.com/ws',
    'ws://127.0.0.1:9222/devtools/browser',
    'file:///etc/passwd',
    'ftp://example.com/a',
    'gopher://127.0.0.1:6379/',
    'not-a-url',
  ]) {
    const decision = await decideRouteAction(badReqUrl, publicLookup);
    assert.equal(decision.action, 'abort', `expected abort for ${badReqUrl}`);
  }

  // Safe non-network subresource schemes continue
  for (const safeUrl of ['data:image/png;base64,AAAA', 'blob:https://example.com/uuid', 'about:blank']) {
    const decision = await decideRouteAction(safeUrl, publicLookup);
    assert.equal(decision.action, 'continue', `expected continue for ${safeUrl}`);
  }

  // Public http(s) uses pinned fulfillment (never route.continue) and blocks DNS rebinding records
  const pubDecision = await decideRouteAction('https://example.com/page', publicLookup);
  assert.equal(pubDecision.action, 'fulfill-pinned');
  assert.deepEqual(pubDecision.records, [{ address: '93.184.216.34', family: 4 }]);

  // Mixed public + private DNS records MUST be aborted
  const rebindDecision = await decideRouteAction('https://rebind.example/', async () => [
    { address: '93.184.216.34', family: 4 },
    { address: '169.254.169.254', family: 4 },
  ]);
  assert.equal(rebindDecision.action, 'abort');

  // Pinned lookup returns exact validated record without invoking DNS again
  const pinnedLookup = buildPinnedLookup(pubDecision.records);
  await new Promise((resolve, reject) => {
    pinnedLookup('rebind.example', {}, (err, addr, fam) => {
      if (err) return reject(err);
      assert.equal(addr, '93.184.216.34');
      assert.equal(fam, 4);
      resolve();
    });
  });
  await new Promise((resolve, reject) => {
    pinnedLookup('rebind.example', { all: true }, (err, recs) => {
      if (err) return reject(err);
      assert.deepEqual(recs, [{ address: '93.184.216.34', family: 4 }]);
      resolve();
    });
  });

  // Verify check-url.js wires routeWebSocket blocking and fetchPinned fulfillment
  const src = fs.readFileSync(require('node:path').join(__dirname, '..', '.github', 'scripts', 'check-url.js'), 'utf8');
  assert.match(src, /page\.routeWebSocket\(/);
  assert.match(src, /fetchPinned\(/);
});
