import type { AuthInfo } from './auth';

const encoder = new TextEncoder();

function getSignaturePayload(
  username: string,
  role: string,
  timestamp: number
): string {
  return JSON.stringify({ username, role, timestamp });
}

function hexToBytes(value: string): Uint8Array | null {
  if (!value || value.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(value)) {
    return null;
  }

  const bytes = new Uint8Array(value.length / 2);
  for (let i = 0; i < value.length; i += 2) {
    bytes[i / 2] = Number.parseInt(value.slice(i, i + 2), 16);
  }
  return bytes;
}

export function parseAuthInfoValue(value?: string | null): AuthInfo | null {
  if (!value) {
    return null;
  }

  let decoded = value;

  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    decoded = value;
  }

  if (decoded.includes('%')) {
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      decoded = value;
    }
  }

  try {
    const parsed = JSON.parse(decoded);
    return parsed && typeof parsed === 'object' ? (parsed as AuthInfo) : null;
  } catch {
    return null;
  }
}

export function getAuthInfoFromCookieHeader(
  cookieHeader: string | null
): AuthInfo | null {
  if (!cookieHeader) {
    return null;
  }

  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    const separator = trimmed.indexOf('=');
    if (separator <= 0) {
      continue;
    }

    const name = trimmed.slice(0, separator).trim();
    if (name !== 'auth') {
      continue;
    }

    return parseAuthInfoValue(trimmed.slice(separator + 1).trim());
  }

  return null;
}

export async function generateAuthSignature(
  username: string,
  role: string,
  timestamp: number,
  secret: string
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(getSignaturePayload(username, role, timestamp))
  );

  return Array.from(new Uint8Array(signature))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

export async function verifyAuthInfoSignature(
  authInfo: AuthInfo | null,
  secret: string
): Promise<boolean> {
  if (
    !authInfo ||
    !secret ||
    !authInfo.username ||
    !authInfo.role ||
    typeof authInfo.timestamp !== 'number' ||
    !Number.isFinite(authInfo.timestamp) ||
    !authInfo.signature
  ) {
    return false;
  }

  const signature = hexToBytes(authInfo.signature);
  if (!signature) {
    return false;
  }

  try {
    const key = await crypto.subtle.importKey(
      'raw',
      encoder.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );

    return await crypto.subtle.verify(
      'HMAC',
      key,
      signature,
      encoder.encode(
        getSignaturePayload(
          authInfo.username,
          authInfo.role,
          authInfo.timestamp
        )
      )
    );
  } catch {
    return false;
  }
}
