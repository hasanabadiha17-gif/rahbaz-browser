import Fastify from 'fastify';
import fastifyStatic from '@fastify/static';
import { load } from 'cheerio';
import ipaddr from 'ipaddr.js';
import { Agent } from 'undici';
import dns from 'node:dns/promises';
import { isIP } from 'node:net';
import { createHmac, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 10000);
const ACCESS_PASSWORD = process.env.ACCESS_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || createHash('sha256').update(ACCESS_PASSWORD).digest('hex');
const SESSION_MS = 12 * 60 * 60 * 1000;
const MAX_BODY = 2 * 1024 * 1024;
const MAX_RESPONSE = 12 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const COOKIE_NAME = 'rahbaz_session';
const sessions = new Map();
const loginAttempts = new Map();

if (!ACCESS_PASSWORD) {
  throw new Error('ACCESS_PASSWORD is missing. Set it in Render Environment Variables.');
}

const app = Fastify({
  logger: true,
  bodyLimit: MAX_BODY,
  requestTimeout: 30000,
  trustProxy: true
});

// Keep arbitrary form bodies available as buffers; the JSON parser remains available for app APIs.
app.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: MAX_BODY }, (_request, body, done) => {
  done(null, body);
});

await app.register(fastifyStatic, {
  root: path.join(__dirname, 'public'),
  prefix: '/',
  index: ['index.html']
});

app.addHook('onSend', async (_request, reply, payload) => {
  reply.header('X-Content-Type-Options', 'nosniff');
  reply.header('Referrer-Policy', 'strict-origin-when-cross-origin');
  reply.header('X-Frame-Options', 'SAMEORIGIN');
  return payload;
});

function hmac(value) {
  return createHmac('sha256', SESSION_SECRET).update(value).digest('base64url');
}

function constantTimeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && timingSafeEqual(aa, bb);
}

function readCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index > 0) out[part.slice(0, index).trim()] = part.slice(index + 1).trim();
  }
  return out;
}

function sessionFromRequest(request) {
  const raw = readCookies(request.headers.cookie)[COOKIE_NAME];
  if (!raw) return null;
  const [sid, signature] = raw.split('.');
  if (!sid || !signature || !constantTimeEqual(signature, hmac(sid))) return null;
  const expiresAt = sessions.get(sid);
  if (!expiresAt || expiresAt < Date.now()) {
    sessions.delete(sid);
    return null;
  }
  return { sid, expiresAt };
}

function makeTicket(sid, expiresAt) {
  const payload = `${sid}.${expiresAt}`;
  return `${payload}.${hmac(payload)}`;
}

function verifyTicket(ticket) {
  if (typeof ticket !== 'string') return null;
  const parts = ticket.split('.');
  if (parts.length !== 3) return null;
  const [sid, expiresText, signature] = parts;
  const expiresAt = Number(expiresText);
  if (!sid || !Number.isSafeInteger(expiresAt) || expiresAt < Date.now()) return null;
  const payload = `${sid}.${expiresAt}`;
  if (!constantTimeEqual(signature, hmac(payload))) return null;
  const sessionExpiry = sessions.get(sid);
  if (!sessionExpiry || sessionExpiry < Date.now() || expiresAt > sessionExpiry) return null;
  return { sid, expiresAt };
}

function requireSession(request, reply) {
  const session = sessionFromRequest(request);
  if (!session) {
    reply.code(401).send({ error: 'برای استفاده، دوباره وارد راه‌باز شوید.' });
    return null;
  }
  return session;
}

function isPublicAddress(address) {
  try {
    const parsed = ipaddr.process(address);
    return parsed.range() === 'unicast';
  } catch {
    return false;
  }
}

async function validateTarget(raw) {
  if (typeof raw !== 'string' || raw.length > 4096) throw Object.assign(new Error('آدرس واردشده معتبر نیست.'), { statusCode: 400 });
  let target;
  try {
    target = new URL(raw);
  } catch {
    throw Object.assign(new Error('آدرس را با https:// یا http:// وارد کن.'), { statusCode: 400 });
  }
  if (!['http:', 'https:'].includes(target.protocol)) throw Object.assign(new Error('فقط آدرس‌های HTTP و HTTPS پشتیبانی می‌شوند.'), { statusCode: 400 });
  if (target.username || target.password) throw Object.assign(new Error('آدرس‌های دارای نام کاربری یا رمز مجاز نیستند.'), { statusCode: 400 });
  if (target.port && !['80', '443'].includes(target.port)) throw Object.assign(new Error('برای امنیت، فقط پورت‌های استاندارد وب مجاز هستند.'), { statusCode: 400 });
  const hostname = target.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local') || hostname.endsWith('.internal') || hostname === 'metadata.google.internal') {
    throw Object.assign(new Error('دسترسی به آدرس‌های محلی مجاز نیست.'), { statusCode: 403 });
  }

  let records;
  if (isIP(hostname)) {
    records = [{ address: hostname, family: isIP(hostname) }];
  } else {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  }
  if (!records.length || records.some((record) => !isPublicAddress(record.address))) {
    throw Object.assign(new Error('این مقصد عمومی و ایمن تشخیص داده نشد و مسدود شد.'), { statusCode: 403 });
  }
  return { target, hostname, records };
}

function pinnedAgent(hostname, records) {
  const chosen = records[0];
  const lookup = (requestedHost, options, callback) => {
    if (String(requestedHost).toLowerCase() !== hostname.toLowerCase()) {
      callback(new Error('DNS lookup خارج از مقصد مجاز رد شد.'));
      return;
    }
    if (options && options.all) {
      callback(null, [{ address: chosen.address, family: chosen.family }]);
    } else {
      callback(null, chosen.address, chosen.family);
    }
  };
  return new Agent({ connect: { lookup, timeout: 12000 } });
}

function makeProxyUrl(targetUrl, ticket) {
  return `/api/proxy?url=${encodeURIComponent(targetUrl)}&ticket=${encodeURIComponent(ticket)}`;
}

function proxyableUrl(value, baseUrl, ticket) {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  if (!trimmed || trimmed.startsWith('#') || /^(?:data:|blob:|javascript:|mailto:|tel:|about:)/i.test(trimmed)) return value;
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (!['http:', 'https:'].includes(resolved.protocol)) return value;
    return makeProxyUrl(resolved.href, ticket);
  } catch {
    return value;
  }
}

function rewriteCss(css, baseUrl, ticket) {
  let output = css.replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (full, quote, value) => {
    const next = proxyableUrl(value, baseUrl, ticket);
    return `url("${String(next).replaceAll('"', '%22')}")`;
  });
  output = output.replace(/@import\s+(?:url\()?\s*(['"])(.*?)\1\s*\)?/gi, (full, quote, value) => {
    const next = proxyableUrl(value, baseUrl, ticket);
    return `@import url("${String(next).replaceAll('"', '%22')}")`;
  });
  return output;
}

function safeInlineJson(value) {
  return JSON.stringify(value).replaceAll('<', '\\u003c').replaceAll('>', '\\u003e').replaceAll('&', '\\u0026');
}

function rewriteHtml(html, finalUrl, ticket) {
  const $ = load(html, { decodeEntities: false });
  $('base').remove();

  const attributeNames = [
    'href', 'src', 'action', 'formaction', 'poster', 'data', 'cite', 'xlink:href',
    'background', 'manifest', 'longdesc', 'profile', 'codebase'
  ];
  for (const name of attributeNames) {
    $(`[${name}]`).each((_index, element) => {
      const oldValue = $(element).attr(name);
      if (oldValue) $(element).attr(name, proxyableUrl(oldValue, finalUrl, ticket));
    });
  }

  $('[srcset], [imagesrcset]').each((_index, element) => {
    for (const name of ['srcset', 'imagesrcset']) {
      const value = $(element).attr(name);
      if (!value) continue;
      const rewritten = value.split(',').map((candidate) => {
        const bits = candidate.trim().split(/\s+/);
        bits[0] = proxyableUrl(bits[0], finalUrl, ticket);
        return bits.join(' ');
      }).join(', ');
      $(element).attr(name, rewritten);
    }
  });

  $('[style]').each((_index, element) => {
    const value = $(element).attr('style');
    if (value) $(element).attr('style', rewriteCss(value, finalUrl, ticket));
  });
  $('style').each((_index, element) => {
    const value = $(element).html();
    if (value) $(element).text(rewriteCss(value, finalUrl, ticket));
  });

  $('meta[http-equiv]').each((_index, element) => {
    if (String($(element).attr('http-equiv')).toLowerCase() === 'refresh') {
      const content = $(element).attr('content') || '';
      const match = content.match(/url\s*=\s*(['"]?)(.*?)\1\s*$/i);
      if (match) $(element).attr('content', content.replace(match[2], proxyableUrl(match[2], finalUrl, ticket)));
    }
  });

  const bootstrap = `
  (function(){
    let TARGET = ${safeInlineJson(finalUrl)};
    const TICKET = ${safeInlineJson(ticket)};
    const PROXY = '/api/proxy';
    function toProxy(input){
      try {
        const raw = (input && typeof input === 'object' && 'url' in input) ? input.url : String(input);
        if (/^(data:|blob:|javascript:|mailto:|tel:)/i.test(raw)) return raw;
        const url = new URL(raw, TARGET);
        if (!['http:','https:'].includes(url.protocol)) return raw;
        return PROXY + '?url=' + encodeURIComponent(url.href) + '&ticket=' + encodeURIComponent(TICKET);
      } catch { return input; }
    }
    try {
      const originalFetch = window.fetch.bind(window);
      window.fetch = function(input, init){
        const mapped = toProxy(input);
        if (mapped === input || (input && typeof input === 'object' && mapped === input.url)) return originalFetch(input, init);
        const options = Object.assign({}, init || {}, { mode: 'cors', credentials: 'omit' });
        if (input instanceof Request && !init) return originalFetch(new Request(mapped, input), options);
        return originalFetch(mapped, options);
      };
    } catch {}
    try {
      const originalOpen = XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open = function(method, url, ...rest){
        return originalOpen.call(this, method, toProxy(url), ...rest);
      };
    } catch {}
    function report(){
      try { parent.postMessage({ type: 'rahbaz-location', url: TARGET }, '*'); } catch {}
    }
    try {
      const push = history.pushState.bind(history);
      history.pushState = function(state, title, next){
        let mapped = next;
        try { if (next) { TARGET = new URL(next, TARGET).href; mapped = toProxy(TARGET); } } catch {}
        const result = push(state, title, mapped);
        report();
        return result;
      };
      const replace = history.replaceState.bind(history);
      history.replaceState = function(state, title, next){
        let mapped = next;
        try { if (next) { TARGET = new URL(next, TARGET).href; mapped = toProxy(TARGET); } } catch {}
        const result = replace(state, title, mapped);
        report();
        return result;
      };
    } catch {}
    window.addEventListener('load', report, { once: true });
  })();`;

  if ($('head').length) $('head').prepend(`<script>${bootstrap}</script>`);
  else $('html').prepend(`<head><script>${bootstrap}</script></head>`);
  return $.html();
}

function setProxyCors(reply) {
  // Tickets, not cookies, authorize subresource/API requests made from the sandboxed page.
  reply.header('Access-Control-Allow-Origin', '*');
  reply.header('Access-Control-Allow-Methods', 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS');
  reply.header('Access-Control-Allow-Headers', 'Content-Type, Range, If-None-Match, If-Modified-Since, Authorization, X-Requested-With, X-CSRF-Token, X-XSRF-Token, X-Api-Key');
  reply.header('Access-Control-Expose-Headers', 'Content-Type, Content-Length, Content-Range, Accept-Ranges, Content-Disposition');
  reply.header('Access-Control-Max-Age', '600');
}

app.get('/healthz', async () => ({ status: 'ok', service: 'rahbaz-personal' }));

app.get('/api/session', async (request) => ({ authenticated: Boolean(sessionFromRequest(request)) }));

app.post('/api/login', async (request, reply) => {
  const ip = request.ip || 'unknown';
  const attempts = loginAttempts.get(ip) || { count: 0, resetAt: Date.now() + 15 * 60 * 1000 };
  if (attempts.resetAt < Date.now()) { attempts.count = 0; attempts.resetAt = Date.now() + 15 * 60 * 1000; }
  if (attempts.count >= 12) return reply.code(429).send({ error: 'تلاش‌های ورود زیاد است؛ ۱۵ دقیقه دیگر دوباره امتحان کن.' });

  const password = typeof request.body?.password === 'string' ? request.body.password : '';
  if (!constantTimeEqual(password, ACCESS_PASSWORD)) {
    attempts.count += 1;
    loginAttempts.set(ip, attempts);
    return reply.code(401).send({ error: 'رمز ورود درست نیست.' });
  }

  loginAttempts.delete(ip);
  const sid = randomBytes(32).toString('base64url');
  const expiresAt = Date.now() + SESSION_MS;
  sessions.set(sid, expiresAt);
  const cookieValue = `${sid}.${hmac(sid)}`;
  reply.header('Set-Cookie', `${COOKIE_NAME}=${cookieValue}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.floor(SESSION_MS / 1000)}`);
  return { ok: true };
});

app.post('/api/logout', async (request, reply) => {
  const session = sessionFromRequest(request);
  if (session) sessions.delete(session.sid);
  reply.header('Set-Cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
  return { ok: true };
});

app.options('/api/proxy', async (_request, reply) => {
  setProxyCors(reply);
  return reply.code(204).send();
});

app.route({
  method: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'],
  url: '/api/proxy',
  bodyLimit: MAX_BODY,
  handler: async (request, reply) => {
    try {
    setProxyCors(reply);
    reply.header('Cache-Control', 'no-store');

    let session = request.query?.ticket ? verifyTicket(request.query.ticket) : null;
    if (!session) session = requireSession(request, reply);
    if (!session) return;
    const ticket = makeTicket(session.sid, Math.min(session.expiresAt, Date.now() + 60 * 60 * 1000));

    let currentUrl = request.query?.url;
    let method = request.method;
    if (typeof currentUrl !== 'string') return reply.code(400).send('آدرس سایت مشخص نشده است.');
    if (!['GET', 'HEAD'].includes(method) && (!request.headers['content-type'] || request.headers['content-type'].length > 160) && method !== 'DELETE') {
      return reply.code(415).send('نوع درخواست پشتیبانی نمی‌شود.');
    }

    let body;
    if (!['GET', 'HEAD'].includes(method)) {
      if (Buffer.isBuffer(request.body)) body = request.body;
      else if (typeof request.body === 'string') body = Buffer.from(request.body);
      else if (request.body && typeof request.body === 'object') body = Buffer.from(JSON.stringify(request.body));
      else body = Buffer.alloc(0);
      if (body.length > MAX_BODY) return reply.code(413).send('حجم فرم بیش از حد مجاز است.');
    }

    let remoteResponse;
    let finalUrl = currentUrl;
    let responseBytes = Buffer.alloc(0);
    let remoteType = 'application/octet-stream';
    let redirects = 0;

    while (true) {
      const checked = await validateTarget(finalUrl);
      const agent = pinnedAgent(checked.hostname, checked.records);
      const headers = {
        'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 RahbazWebProxy/2.0',
        'accept': request.headers.accept || '*/*',
        'accept-language': request.headers['accept-language'] || 'en-US,en;q=0.8',
        'accept-encoding': 'identity'
      };
      for (const key of ['content-type', 'range', 'if-none-match', 'if-modified-since', 'authorization', 'x-requested-with', 'x-csrf-token', 'x-xsrf-token', 'x-api-key']) {
        if (request.headers[key]) headers[key] = request.headers[key];
      }
      if (!['GET', 'HEAD'].includes(method)) {
        headers.origin = checked.target.origin;
        headers.referer = checked.target.href;
      }

      try {
        remoteResponse = await fetch(checked.target, {
          dispatcher: agent,
          redirect: 'manual',
          method,
          headers,
          body: ['GET', 'HEAD'].includes(method) ? undefined : body,
          signal: AbortSignal.timeout(18000)
        });
      } catch (error) {
        await agent.close().catch(() => {});
        throw Object.assign(new Error(`ارتباط با سایت مقصد برقرار نشد: ${error.message}`), { statusCode: 502 });
      }

      const location = remoteResponse.headers.get('location');
      if ([301, 302, 303, 307, 308].includes(remoteResponse.status) && location) {
        if (redirects >= MAX_REDIRECTS) {
          await remoteResponse.body?.cancel().catch(() => {});
          await agent.close().catch(() => {});
          throw Object.assign(new Error('تعداد تغییرمسیرهای سایت مقصد بیش از حد مجاز است.'), { statusCode: 502 });
        }
        await remoteResponse.body?.cancel().catch(() => {});
        await agent.close().catch(() => {});
        finalUrl = new URL(location, checked.target).href;
        redirects += 1;
        if (remoteResponse.status === 303 || ((remoteResponse.status === 301 || remoteResponse.status === 302) && method === 'POST')) {
          method = 'GET';
          body = undefined;
        }
        continue;
      }

      remoteType = remoteResponse.headers.get('content-type') || 'application/octet-stream';
      const contentLength = Number(remoteResponse.headers.get('content-length') || 0);
      if (contentLength > MAX_RESPONSE) {
        await remoteResponse.body?.cancel().catch(() => {});
        await agent.close().catch(() => {});
        return reply.code(413).send('پاسخ سایت مقصد برای نسخه رایگان راه‌باز بیش از حد بزرگ است.');
      }

      try {
        if (method !== 'HEAD' && remoteResponse.body) {
          const chunks = [];
          let total = 0;
          for await (const chunk of remoteResponse.body) {
            const part = Buffer.from(chunk);
            total += part.length;
            if (total > MAX_RESPONSE) throw new Error('پاسخ سایت بیش از سقف ۱۲ مگابایت است.');
            chunks.push(part);
          }
          responseBytes = Buffer.concat(chunks, total);
        }
      } finally {
        await agent.close().catch(() => {});
      }
      break;
    }

    const status = remoteResponse.status;
    reply.code(status);
    for (const key of ['content-language', 'cache-control', 'etag', 'last-modified', 'content-range', 'accept-ranges']) {
      const value = remoteResponse.headers.get(key);
      if (value) reply.header(key, value);
    }

    const lowerType = remoteType.toLowerCase();
    if (lowerType.includes('text/html') || lowerType.includes('application/xhtml+xml')) {
      const rewritten = rewriteHtml(responseBytes.toString('utf8'), finalUrl, ticket);
      reply.header('Content-Type', 'text/html; charset=utf-8');
      reply.header('Content-Security-Policy', 'sandbox allow-scripts allow-forms allow-popups allow-modals allow-downloads');
      reply.header('Referrer-Policy', 'no-referrer');
      reply.header('X-Frame-Options', 'SAMEORIGIN');
      return reply.send(rewritten);
    }

    if (lowerType.includes('text/css')) {
      reply.header('Content-Type', 'text/css; charset=utf-8');
      return reply.send(rewriteCss(responseBytes.toString('utf8'), finalUrl, ticket));
    }

    reply.header('Content-Type', remoteType);
    if (method === 'HEAD') return reply.send();
    return reply.send(responseBytes);
    } catch (error) {
      request.log.warn({ err: error }, 'Proxy request failed');
      if (reply.sent) return;
      return reply.code(Number.isInteger(error.statusCode) ? error.statusCode : 502).send(error.message || 'ارتباط با سایت مقصد برقرار نشد.');
    }
  }
});

// Expired in-memory sessions are removed periodically; the process does not store browsing history.
const cleanup = setInterval(() => {
  const now = Date.now();
  for (const [sid, expiresAt] of sessions) if (expiresAt <= now) sessions.delete(sid);
  for (const [ip, state] of loginAttempts) if (state.resetAt <= now) loginAttempts.delete(ip);
}, 10 * 60 * 1000);
cleanup.unref();

try {
  await app.listen({ port: PORT, host: '0.0.0.0' });
} catch (error) {
  app.log.error(error);
  process.exit(1);
}
