import { NextRequest } from 'next/server';

import { isAccessTokenInvalidated } from './access-token-invalidation';
import { parseAuthInfoValue, verifyAuthInfoSignature } from './auth-signature';
import { timingSafeStringEqual } from './secure-compare';

export type AuthInfo = {
  password?: string;
  username?: string;
  signature?: string;
  timestamp?: number;
  role?: 'owner' | 'admin' | 'user';
  tokenId?: string;
  refreshToken?: string;
  refreshExpires?: number;
};

function getAuthTokenFromHeader(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) {
    return '';
  }

  const bearerMatch = trimmed.match(/^Bearer\s+(.+)$/i);
  if (bearerMatch) {
    return bearerMatch[1].trim();
  }

  const tokenMatch = trimmed.match(/^Token\s+(.+)$/i);
  if (tokenMatch) {
    return tokenMatch[1].trim();
  }

  return trimmed;
}

export function parseAuthInfo(value?: string | null): AuthInfo | null {
  return parseAuthInfoValue(value);
}

// 从cookie获取认证信息 (服务端使用)
export function getAuthInfoFromCookie(request: NextRequest): AuthInfo | null {
  const authHeader = request.headers.get('authorization');
  if (authHeader) {
    const headerValue = getAuthTokenFromHeader(authHeader);
    const headerAuthInfo = parseAuthInfo(headerValue);
    if (headerAuthInfo) {
      return isAccessTokenInvalidated(headerAuthInfo) ? null : headerAuthInfo;
    }
  }

  const authCookie = request.cookies.get('auth');

  if (!authCookie) {
    return null;
  }

  const authInfo = parseAuthInfo(authCookie.value);
  return isAccessTokenInvalidated(authInfo) ? null : authInfo;
}

export async function getVerifiedAuthInfo(
  authInfo: AuthInfo | null
): Promise<AuthInfo | null> {
  if (!authInfo) {
    return null;
  }

  const storageType = process.env.NEXT_PUBLIC_STORAGE_TYPE || 'localstorage';

  if (storageType === 'localstorage') {
    if (!authInfo.password || !process.env.PASSWORD) {
      return null;
    }
    return timingSafeStringEqual(authInfo.password, process.env.PASSWORD)
      ? authInfo
      : null;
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

  return (await verifyAuthInfoSignature(authInfo, process.env.PASSWORD || ''))
    ? authInfo
    : null;
}

export async function getVerifiedAuthInfoFromCookie(
  request: NextRequest
): Promise<AuthInfo | null> {
  return getVerifiedAuthInfo(getAuthInfoFromCookie(request));
}

// 从cookie获取认证信息 (客户端使用)
export function getAuthInfoFromBrowserCookie(): AuthInfo | null {
  if (typeof window === 'undefined') {
    return null;
  }

  try {
    // 解析 document.cookie
    const cookies = document.cookie.split(';').reduce((acc, cookie) => {
      const trimmed = cookie.trim();
      const firstEqualIndex = trimmed.indexOf('=');

      if (firstEqualIndex > 0) {
        const key = trimmed.substring(0, firstEqualIndex);
        const value = trimmed.substring(firstEqualIndex + 1);
        if (key && value) {
          acc[key] = value;
        }
      }

      return acc;
    }, {} as Record<string, string>);

    const authCookie = cookies['auth'];
    if (!authCookie) {
      return null;
    }

    return parseAuthInfo(authCookie);
  } catch (error) {
    return null;
  }
}

// 清除浏览器中的认证cookie (客户端使用)
export function clearAuthCookie(): void {
  if (typeof window === 'undefined') {
    return;
  }

  try {
    // 清除 auth cookie，设置过期时间为过去
    document.cookie =
      'auth=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax';
    // 如果有其他域名或路径的cookie，也尝试清除
    document.cookie =
      'auth=; path=/; domain=' +
      window.location.hostname +
      '; expires=Thu, 01 Jan 1970 00:00:00 GMT; SameSite=Lax';
  } catch (error) {
    console.error('[Auth] Failed to clear cookie:', error);
  }
}
