import * as Sentry from '@sentry/cloudflare';
import type { Env } from './env.js';

/**
 * 共有リンクのトークンは URL のパスに入る（/d/<token>, /api/files/<token>/…, /api/uploads/<token>/…）。
 * トークンは受け取り権限そのものなので、Sentry には送らない。
 */
export function scrubUrl(url: string): string {
  return url
    .replace(/(\/api\/(?:files|uploads)\/)[^/?#]+/g, '$1:token')
    .replace(/(\/d\/)[^/?#]+/g, '$1:token')
    .replace(/[?#].*$/, '');
}

function scrubEvent<T extends Sentry.Event>(event: T): T {
  if (event.request?.url) event.request.url = scrubUrl(event.request.url);
  if (event.request) {
    delete event.request.cookies;
    delete event.request.headers;
    delete event.request.query_string;
    delete event.request.data;
  }
  if (event.transaction) event.transaction = scrubUrl(event.transaction);
  return event;
}

export function sentryOptions(env: Env): Sentry.CloudflareOptions {
  return {
    dsn: env.SENTRY_DSN,
    tracesSampleRate: 0.1,
    // 初期設定は Cookie・ヘッダ・本文まで集めるため、すべて止める（E2E 暗号化サービスなので最小限だけ送る）
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
    },
    beforeSend: (event) => scrubEvent(event),
    beforeSendTransaction: (event) => scrubEvent(event),
  };
}
