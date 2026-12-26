'use strict';
const dns = require('node:dns').promises;
const H = require('./pr-helpers.js');
const { assertPublicUrl } = require('./check-url.js');
const MARKER = '<!-- acofork-auto-pr -->';
class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ValidationError';
  }
}
class ManualReviewError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ManualReviewError';
    this.needsReview = true;
  }
}
function httpUrl(value) {
  const u = new URL(value);
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) throw Error('请填写有效的 http/https 网站或头像地址。');
  return u;
}
function isBuildValidLegacyAvatar(value) {
  if (value === null) return true;
  if (typeof value !== 'string') return false;
  if (!/^\/(?!\/)[^\s\\?#]*$/.test(value)) return false;
  return !value.split('/').includes('..');
}
async function ownership(host, number, resolveTxt = dns.resolveTxt) {
  const expected = `acofork-verification=${number}`;
  for (const name of [host, `_acofork-verification.${host}`]) {
    try { if ((await resolveTxt(name)).some(chunks => chunks.join('') === expected)) return true; } catch { /* pending DNS */ }
  }
  return false;
}
async function validateChange({ number, file, current, previous, siteBase }, io = {}) {
  const owns = io.ownership || ownership;
  const check = io.check || H.checkUrlReachability;
  const verifyPublic = io.assertPublicUrl || ((url) => assertPublicUrl(url, io.lookup));
  if (!/^data\/(friends|sponsors)\/[^/]+\.json$/.test(file.filename) || !['added', 'modified', 'removed'].includes(file.status)) throw Error('每个 PR 只能新增、修改或删除一份友链/赞助 JSON。');
  const kind = file.filename.startsWith('data/friends/') ? 'friend' : 'sponsor';
  const ownershipPlan = H.evaluateChangeOwnership({ kind, status: file.status, previous });
  if (ownershipPlan.mode === 'dns') {
    const host = httpUrl(ownershipPlan.url).hostname;
    if (!await owns(host, number)) throw Error(`修改或删除前请验证原网站所有权：在 ${host} 或 _acofork-verification.${host} 添加 TXT 记录 acofork-verification=${number}。验证通过会自动处理，无需重新提交。`);
  }
  if (file.status === 'removed') {
    if (ownershipPlan.mode === 'manual_review') throw new ManualReviewError(ownershipPlan.reason);
    return;
  }
  if (!current || typeof current !== 'object' || Array.isArray(current)) throw Error('JSON 必须是一个对象。');
  const preservedLegacyAvatar =
    file.status === 'modified' &&
    previous &&
    typeof previous === 'object' &&
    !Array.isArray(previous) &&
    current.avatar === previous.avatar &&
    isBuildValidLegacyAvatar(current.avatar);
  const error = H.validateEntry({
    kind,
    data: current,
    path: file.filename,
    allowLegacyAvatar: preservedLegacyAvatar,
  });
  if (error) throw Error(error);
  if (JSON.stringify(current.vip ?? null) !== JSON.stringify(previous?.vip ?? null)) throw Error('VIP 字段不能通过自动申请修改。');
  if (!preservedLegacyAvatar) {
    const avatar = httpUrl(current.avatar);
    await verifyPublic(avatar.href);
    const avatarResult = await check(avatar.href);
    if (!avatarResult.ok) throw Error('头像暂时无法访问，请检查头像地址。');
  }
  if (ownershipPlan.mode === 'manual_review') throw new ManualReviewError(ownershipPlan.reason);
  if (kind === 'sponsor') {
    if (H.hasWebsiteUrl(current)) {
      const sponsorSite = httpUrl(current.url);
      await verifyPublic(sponsorSite.href);
      throw new ManualReviewError('赞助记录包含外部网站地址（url），暂不自动核实与合并，已转为人工审核且不会自动合并。');
    }
    return;
  }
  const site = httpUrl(current.url), backlink = httpUrl(current.backlink);
  if (site.hostname.toLowerCase() !== backlink.hostname.toLowerCase()) throw Error('双向链接页面必须在你的网站域名下。');
  const siteHost = site.hostname.toLowerCase();
  const selfHosts = new Set([new URL(siteBase).hostname.toLowerCase(), 'www.acofork.com', 'acofork.com', '2x.nz', 'www.2x.nz']);
  if (selfHosts.has(siteHost)) throw Error('请填写你自己的网站地址。');
  await verifyPublic(site.href);
  await verifyPublic(backlink.href);
  const home = await check(site.href);
  if (!home.ok) throw Error('网站暂时无法访问，请检查网站地址。');
  const linked = await check(backlink.href);
  const accepted = new Set([siteBase, 'https://www.acofork.com', 'https://acofork.com'].map(url => url.replace(/\/$/, '')));
  if (!linked.ok || !Array.isArray(linked.links) || !linked.links.some(href => accepted.has(String(href).replace(/\/$/, '')))) throw Error('没有找到本站的双向链接，请检查友链页面。');
}
async function content(github, repo, file, ref) {
  const { data } = await github.rest.repos.getContent({ ...repo, path: file, ref });
  if (Array.isArray(data) || data.type !== 'file' || data.size > 32768) throw new ValidationError('只接受小于 32KB 的 JSON 文件。');
  try {
    return JSON.parse(Buffer.from(data.content, 'base64').toString('utf8'));
  } catch (err) {
    throw new ValidationError(String(err?.message || 'JSON 格式无效。'));
  }
}
async function listAllOpenPullNumbers(github, repo) {
  const seen = new Set();
  const numbers = [];
  for (let page = 1; page <= 50; page++) {
    const { data } = await github.rest.pulls.list({ ...repo, state: 'open', per_page: 100, page });
    if (!Array.isArray(data) || data.length === 0) break;
    for (const pr of data) {
      if (Number.isSafeInteger(pr?.number) && !seen.has(pr.number)) {
        seen.add(pr.number);
        numbers.push(pr.number);
      }
    }
    if (data.length < 100) break;
  }
  return numbers;
}
async function checkRequests({ github, context }, io = {}) {
  const repo = context.repo;
  const specified = Number(context.payload.pull_request?.number || context.payload.issue?.number || context.payload.inputs?.pr || 0);
  const numbers = specified ? [specified] : await listAllOpenPullNumbers(github, repo);
  const results = [];
  for (const number of numbers) {
    let prHead = null;
    try {
      const { data: pr } = await github.rest.pulls.get({ ...repo, pull_number: number });
      if (pr.state !== 'open' || pr.draft) continue;
      if (context.eventName === 'issue_comment' && context.payload.comment.user.login !== pr.user.login && !['OWNER', 'MEMBER', 'COLLABORATOR'].includes(context.payload.comment.author_association)) continue;
      prHead = pr.head?.sha || null;
      // The apply job merges with the checks token; a fork head cannot be reached from upstream main, so refuse it before any merge attempt.
      const result = { number, head: prHead, passed: false, needsReview: false, autoMerge: false, message: '' };
      if (pr.head.repo?.full_name !== `${repo.owner}/${repo.repo}`) { result.message = '这个提交来自仓库副本，无法在原始仓库自动合并。请在你的副本同步最新 main 后再提交到原始仓库，或直接联系我们处理。'; results.push(result); continue; }
      const { data: files } = await github.rest.pulls.listFiles({ ...repo, pull_number: number, per_page: 2 });
      if (files.length !== 1 || pr.changed_files !== 1) {
        result.message = '每个 PR 请只修改一份友链/赞助 JSON。';
        results.push(result);
        continue;
      }
      const file = files[0];
      const current = file.status === 'removed' ? null : await content(github, repo, file.filename, pr.head.sha);
      const previous = file.status === 'added' ? null : await content(github, repo, file.filename, pr.base.sha);
      const config = await content(github, repo, 'config/site.json', context.payload.repository.default_branch);
      try {
        await validateChange({ number, file, current, previous, siteBase: config.url }, io);
      } catch (validationError) {
        if (validationError instanceof ManualReviewError || validationError?.needsReview === true) {
          result.passed = false;
          result.needsReview = true;
          result.autoMerge = false;
          result.message = String(validationError.message || '需要人工审核，暂不自动合并。').slice(0, 1500);
          results.push(result);
          continue;
        }
        result.message = String(validationError?.message || '验证未通过。').slice(0, 1500);
        results.push(result);
        continue;
      }
      result.passed = true; result.needsReview = false; result.autoMerge = true; result.message = '验证通过，正在自动合并。';
      results.push(result);
    } catch (error) {
      if (error instanceof ValidationError) {
        results.push({
          number,
          head: prHead,
          passed: false,
          message: String(error.message || '验证未通过。').slice(0, 1500),
        });
        continue;
      }
      results.push({
        number,
        head: prHead,
        passed: false,
        error: true,
        message: String(error?.message || '检查失败，请稍后再试。').slice(0, 1500),
      });
    }
  }
  return results;
}
async function listAllComments(github, repo, issueNumber) {
  const all = [];
  for (let page = 1; page <= 20; page++) {
    const { data: comments } = await github.rest.issues.listComments({ ...repo, issue_number: issueNumber, per_page: 100, page });
    if (!Array.isArray(comments) || comments.length === 0) break;
    all.push(...comments);
    if (comments.length < 100) break;
  }
  return all;
}
function formatApplyErrors(errors) {
  return errors.map(e => `#${e.number}: ${e.message}`).join('; ');
}
async function applyResults({ github, context }, results) {
  const errors = [];
  for (const result of results) {
    const { number, head, passed, message } = result;
    if (result?.error) {
      errors.push({ number, message: String(message || '检查失败') });
      continue;
    }
    if (!Number.isSafeInteger(number) || !/^[a-f0-9]{40}$/.test(head) || typeof passed !== 'boolean') throw Error('Invalid check result');
    try {
      const args = { ...context.repo, pull_number: number };
      const { data: pr } = await github.rest.pulls.get(args);
      if (pr.state !== 'open' || pr.head.sha !== head) continue;
      const body = `${MARKER}\n${message}`;
      const comments = await listAllComments(github, context.repo, number);
      const prior = comments.find(c => c.user?.type === 'Bot' && c.body?.startsWith(MARKER));
      if (prior) { if (prior.body !== body) await github.rest.issues.updateComment({ ...context.repo, comment_id: prior.id, body }); }
      else await github.rest.issues.createComment({ ...context.repo, issue_number: number, body });
      if (passed && result.needsReview !== true && result.autoMerge !== false) await github.rest.pulls.merge({ ...args, sha: head, merge_method: 'squash' });
    } catch (error) {
      errors.push({ number, message: String(error?.message || '处理 PR 失败') });
    }
  }
  if (errors.length > 0 && typeof console?.error === 'function') {
    console.error(`[auto-pr] ${errors.length} PR(s) failed during apply:`, formatApplyErrors(errors));
  }
  return { errors };
}
module.exports = { ManualReviewError, ownership, validateChange, checkRequests, applyResults, formatApplyErrors, listAllComments, listAllOpenPullNumbers };
