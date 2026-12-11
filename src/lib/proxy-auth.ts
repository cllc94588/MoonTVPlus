import { db } from './db';
import { timingSafeStringEqual } from './secure-compare';

const VALID_TOKEN_CACHE_TTL_MS = 5 * 60_000;
const validTokenCache = new Map<string, number>();

function getCachedTokenState(token: string): boolean | null {
  const expiresAt = validTokenCache.get(token);
  if (!expiresAt) {
    return null;
  }

  if (expiresAt <= Date.now()) {
    validTokenCache.delete(token);
    return null;
  }

  return true;
}

function cacheValidToken(token: string): void {
  if (validTokenCache.size >= 500) {
    const now = Date.now();
    for (const [key, expiresAt] of Array.from(validTokenCache.entries())) {
      if (expiresAt <= now) {
        validTokenCache.delete(key);
      }
    }
  }

  validTokenCache.set(token, Date.now() + VALID_TOKEN_CACHE_TTL_MS);
}

/**
 * 校验 TVBox 订阅 Token。支持全局 Token 和用户级 Token。
 * 该函数只应在 Node.js 运行时（需要访问 D1）中调用。
 */
export async function isValidProxyToken(
  token: string | null | undefined
): Promise<boolean> {
  const value = (token || '').trim();
  if (!value) {
    return false;
  }

  const globalToken = (process.env.TVBOX_SUBSCRIBE_TOKEN || '').trim();
  if (globalToken && timingSafeStringEqual(value, globalToken)) {
    return true;
  }

  if (getCachedTokenState(value)) {
    return true;
  }

  if (
    (process.env.NEXT_PUBLIC_STORAGE_TYPE || 'localstorage') === 'localstorage'
  ) {
    return false;
  }

  try {
    const username = await db.getUsernameByTvboxToken(value);
    if (!username) {
      return false;
    }

    const user = await db.getUserInfoV2(username);
    if (!user || user.banned) {
      return false;
    }

    cacheValidToken(value);
    return true;
  } catch (error) {
    console.error('Proxy token validation failed:', error);
    return false;
  }
}
