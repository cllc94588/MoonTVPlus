/* eslint-disable no-console */

import { NextRequest, NextResponse } from 'next/server';

import { getConfig } from '@/lib/config';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic'; // 禁用缓存

export async function GET(request: NextRequest) {
  console.log('server-config called: ', request.url);

  const storageType = process.env.NEXT_PUBLIC_STORAGE_TYPE || 'localstorage';

  const isLiteMode = process.env.MOONTV_LITE === 'true';

  // Lite 镜像不暴露内置观影室能力，避免前端尝试连接本地 Socket.IO 服务
  // 注意：不要暴露 externalServerAuth 到前端，这是敏感凭据
  const watchRoomConfig = isLiteMode
    ? {
        enabled: false,
        serverType: 'external' as const,
        externalServerUrl: undefined,
      }
    : {
        enabled: process.env.WATCH_ROOM_ENABLED === 'true',
        serverType:
          (process.env.WATCH_ROOM_SERVER_TYPE as 'internal' | 'external') ||
          'internal',
        externalServerUrl: process.env.WATCH_ROOM_EXTERNAL_SERVER_URL,
      };

  const siteName =
    storageType === 'localstorage'
      ? process.env.NEXT_PUBLIC_SITE_NAME || 'MoonTVPlus'
      : (await getConfig()).SiteConfig.SiteName;

  // 登录前只需要站点名、登录表单形态和观影室连接参数。
  // 版本、存储后端、功能开关和集成配置不再公开。
  return NextResponse.json(
    {
      SiteName: siteName,
      RequireUsername: storageType !== 'localstorage',
      WatchRoom: watchRoomConfig,
    },
    {
      headers: {
        'Cache-Control': 'no-store',
      },
    }
  );
}
