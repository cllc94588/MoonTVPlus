/* eslint-disable no-console */
import { NextRequest, NextResponse } from 'next/server';

import { getAuthInfoFromCookie, parseAuthInfo } from '@/lib/auth';
import { verifyAuthInfoSignature } from '@/lib/auth-signature';
import { db } from '@/lib/db';
import { refreshAccessToken } from '@/lib/middleware-auth';

export const runtime = 'nodejs';

const STORAGE_TYPE =
  (process.env.NEXT_PUBLIC_STORAGE_TYPE as
    | 'localstorage'
    | 'redis'
    | 'upstash'
    | 'kvrocks'
    | undefined) || 'localstorage';

function buildRefreshResponse(authToken?: string | null) {
  const body: Record<string, unknown> = { ok: true };

  if (authToken) {
    body.token = authToken;
    const authInfo = parseAuthInfo(authToken);
    if (authInfo) {
      const { password, ...rest } = authInfo;
      body.auth = rest;
    }
  }

  return NextResponse.json(body);
}

function unauthorizedResponse() {
  return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
}

export async function POST(request: NextRequest) {
  const authInfo = getAuthInfoFromCookie(request);

  if (!authInfo) {
    return unauthorizedResponse();
  }

  if (STORAGE_TYPE === 'localstorage') {
    if (!authInfo.password || authInfo.password !== process.env.PASSWORD) {
      return unauthorizedResponse();
    }

    const authCookie = request.cookies.get('auth');
    if (!authCookie?.value) {
      return unauthorizedResponse();
    }

    const response = buildRefreshResponse(authCookie.value);
    const expires = new Date();
    expires.setDate(expires.getDate() + 60);
    response.cookies.set('auth', authCookie.value, {
      path: '/',
      expires,
      sameSite: 'lax',
      httpOnly: false,
      secure: process.env.NODE_ENV === 'production',
    });
    return response;
  }

  if (
    !authInfo.username ||
    !authInfo.role ||
    !authInfo.timestamp ||
    !authInfo.tokenId ||
    !authInfo.refreshToken ||
    !authInfo.refreshExpires
  ) {
    return unauthorizedResponse();
  }

  if (!(await verifyAuthInfoSignature(authInfo, process.env.PASSWORD || ''))) {
    console.warn('Refresh rejected: invalid auth signature');
    return unauthorizedResponse();
  }

  const now = Date.now();

  if (authInfo.username === process.env.USERNAME) {
    if (authInfo.role !== 'owner') {
      console.warn('Refresh rejected: owner role mismatch');
      return unauthorizedResponse();
    }
  } else {
    const userInfo = await db.getUserInfoV2(authInfo.username);

    if (!userInfo) {
      console.warn('Refresh rejected: user not found');
      return unauthorizedResponse();
    }

    if (userInfo.banned) {
      console.warn('Refresh rejected: user banned');
      return unauthorizedResponse();
    }

    if (userInfo.role !== authInfo.role) {
      console.warn('Refresh rejected: role changed');
      return unauthorizedResponse();
    }
  }

  // 只检查 Refresh Token 是否过期
  if (now >= authInfo.refreshExpires) {
    console.warn('Refresh rejected: refresh token expired');
    return unauthorizedResponse();
  }

  // 只要 Refresh Token 有效，就允许刷新（即使 Access Token 已过期）

  const newAuthData = await refreshAccessToken(
    authInfo.username,
    authInfo.role,
    authInfo.tokenId,
    authInfo.refreshToken,
    authInfo.refreshExpires
  );

  if (!newAuthData) {
    return unauthorizedResponse();
  }

  const response = buildRefreshResponse(newAuthData);
  const expires = new Date(authInfo.refreshExpires);
  response.cookies.set('auth', newAuthData, {
    path: '/',
    expires,
    sameSite: 'lax',
    httpOnly: false,
    secure: process.env.NODE_ENV === 'production',
  });
  return response;
}
