// Cloudflare Workers 自定义入口 —— wrangler.toml 的 main 指向本文件。
//
// OpenNext 生成的 .open-next/worker.js 只导出 fetch，而：
//   * Durable Object 类必须由入口 export 出去才会被注册；
//   * Cloudflare 的定时任务要在入口 export 一个 scheduled。
// 所以这里把 OpenNext 的 fetch 复用过来，再补上上面两样。
//
// 参考：https://opennext.js.org/cloudflare/howtos/custom-worker

// @ts-ignore 构建期由 opennextjs-cloudflare 生成
import openNextWorker from './.open-next/worker.js';
import {
  getAuthInfoFromCookieHeader,
  verifyAuthInfoSignature,
} from './src/lib/auth-signature';
import { timingSafeStringEqual } from './src/lib/secure-compare';
import type {
  DurableObjectNamespace,
  ExecutionContext,
} from './src/worker/cf-runtime';

// 转发 OpenNext 自带的具名导出（DOQueueHandler / DOShardedTagCache / BucketCachePurge）。
// 当前 open-next.config.ts 用的是 dummy 缓存/队列，暂时用不到；但一旦换成真缓存，
// 这些类必须在入口注册，所以这里原样转发。
// @ts-ignore 构建期由 opennextjs-cloudflare 生成
export * from './.open-next/worker.js';

export { WatchRoomHub } from './src/worker/watch-room-hub';

interface Env {
  WATCH_ROOM: DurableObjectNamespace;
  CRON_PASSWORD?: string;
  NEXT_PUBLIC_STORAGE_TYPE?: string;
  PASSWORD?: string;
  SITE_BASE?: string;
  USERNAME?: string;
  [key: string]: unknown;
}

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy':
    'camera=(self), microphone=(self), geolocation=(), payment=(), usb=(), display-capture=(self)',
  'Content-Security-Policy': [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://challenges.cloudflare.com https://static.cloudflareinsights.com https://www.googletagmanager.com https://www.clarity.ms",
    "style-src 'self' 'unsafe-inline' https:",
    "img-src 'self' data: blob: https:",
    "font-src 'self' data: https:",
    "media-src 'self' blob: data: https:",
    "connect-src 'self' https: wss:",
    "frame-src 'self' https:",
    "worker-src 'self' blob:",
    "manifest-src 'self'",
  ].join('; '),
};

function isLocalHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    normalized.endsWith('.localhost')
  );
}

function shouldRedirectToHttps(request: Request, url: URL): boolean {
  if (isLocalHostname(url.hostname)) {
    return false;
  }

  const forwardedProto = request.headers
    .get('x-forwarded-proto')
    ?.split(',')[0]
    ?.trim()
    .toLowerCase();

  return forwardedProto ? forwardedProto === 'http' : url.protocol === 'http:';
}

function getAllowedOrigins(request: Request, env: Env): Set<string> {
  const origins = new Set<string>();

  try {
    origins.add(new URL(request.url).origin);
  } catch {
    // 忽略非法请求 URL，后续没有可用来源时会拒绝 WebSocket。
  }

  if (typeof env.SITE_BASE === 'string' && env.SITE_BASE.trim()) {
    try {
      origins.add(new URL(env.SITE_BASE).origin);
    } catch {
      // 非法 SITE_BASE 不参与白名单。
    }
  }

  return origins;
}

async function authenticateWebSocket(
  request: Request,
  env: Env
): Promise<{ username: string } | null> {
  const origin = request.headers.get('origin');
  if (!origin) {
    return null;
  }

  try {
    if (!getAllowedOrigins(request, env).has(new URL(origin).origin)) {
      return null;
    }
  } catch {
    return null;
  }

  const authInfo = getAuthInfoFromCookieHeader(request.headers.get('cookie'));
  const password = typeof env.PASSWORD === 'string' ? env.PASSWORD : '';
  if (!authInfo || !password) {
    return null;
  }

  const storageType =
    typeof env.NEXT_PUBLIC_STORAGE_TYPE === 'string'
      ? env.NEXT_PUBLIC_STORAGE_TYPE
      : 'localstorage';

  if (storageType === 'localstorage') {
    if (
      !authInfo.password ||
      !timingSafeStringEqual(authInfo.password, password)
    ) {
      return null;
    }

    const username =
      authInfo.username ||
      (typeof env.USERNAME === 'string' ? env.USERNAME : '');
    return username.trim() ? { username: username.trim().slice(0, 128) } : null;
  }

  if (
    !authInfo.username ||
    !authInfo.role ||
    typeof authInfo.timestamp !== 'number' ||
    !authInfo.signature ||
    !authInfo.refreshExpires ||
    Date.now() >= authInfo.refreshExpires
  ) {
    return null;
  }

  if (!(await verifyAuthInfoSignature(authInfo, password))) {
    return null;
  }

  const username = authInfo.username.trim().slice(0, 128);
  return username ? { username } : null;
}

function withSecurityHeaders(response: Response, url: URL): Response {
  if (response.status === 101) {
    return response;
  }

  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    headers.set(name, value);
  }

  if (url.protocol === 'https:') {
    headers.set('Strict-Transport-Security', 'max-age=31536000');
  }

  const nullBodyStatus =
    response.status === 204 ||
    response.status === 205 ||
    response.status === 304;

  return new Response(nullBodyStatus ? null : response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {
    const url = new URL(request.url);

    if (shouldRedirectToHttps(request, url)) {
      const httpsUrl = new URL(request.url);
      httpsUrl.protocol = 'https:';
      return new Response(null, {
        status: 308,
        headers: {
          Location: httpsUrl.toString(),
          'Cache-Control': 'no-store',
        },
      });
    }

    // 观影室的 Socket.IO 连接：整体交给 hub DO。
    // 客户端在 internal 模式下连同源 /socket.io（server-config 默认就是 internal），
    // 所以这里在进 Next 之前拦下来。
    if (
      url.pathname === '/socket.io' ||
      url.pathname.startsWith('/socket.io/')
    ) {
      const identity = await authenticateWebSocket(request, env);
      if (!identity) {
        return withSecurityHeaders(
          new Response('Unauthorized', { status: 401 }),
          url
        );
      }

      const headers = new Headers(request.headers);
      headers.delete('x-moontv-user-name');
      headers.set('x-moontv-user-name', encodeURIComponent(identity.username));

      const id = env.WATCH_ROOM.idFromName('hub');
      const response = await env.WATCH_ROOM.get(id).fetch(
        new Request(request, { headers })
      );
      return withSecurityHeaders(response, url);
    }

    return withSecurityHeaders(
      await openNextWorker.fetch(request, env, ctx),
      url
    );
  },

  // 定时任务：直接内部打一次 /api/cron/<password>。
  // wrangler.toml 里 CRON_WAIT_FOR_COMPLETION="true"，路由会等任务跑完再返回，
  // 所以这里 await（不要用 ctx.waitUntil —— 那是"先返回后台继续"的语义）。
  async scheduled(
    _event: unknown,
    env: Env,
    ctx: ExecutionContext
  ): Promise<void> {
    const password = env.CRON_PASSWORD || 'mtvpls';
    const url = new URL(`/api/cron/${password}`, 'https://internal.invalid');
    await openNextWorker.fetch(new Request(url), env, ctx);
  },
};
