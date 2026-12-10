/**
 * 広告 iframe 用の静的ページ（ads.mirator-it.com）。
 * 以前は別 Worker（cryptbox-ads）だったが、管理を一箇所にまとめるため本体 Worker が
 * ホスト名で振り分けて返す。オリジン（ads.mirator-it.com）は本体と別のままなので、
 * ブラウザの同一オリジンポリシーによる隔離は変わらない。
 * 広告主が決まったらこの HTML を差し替える（スクリプトは使わない）。
 */
export const AD_FRAME_HOST = 'ads.mirator-it.com';

const AD_FRAME_HTML = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'">
<title>広告</title>
<style>
  html,body{margin:0;height:100%}
  body{display:flex;align-items:center;justify-content:center;font:13px/1.5 system-ui,-apple-system,"Hiragino Sans",sans-serif;color:#555;background:transparent}
  a{color:#2563eb;text-decoration:none}
  a:hover{text-decoration:underline}
  small{display:block;text-align:center;color:#888;font-size:11px}
</style>
</head>
<body>
<!-- 自前スポンサー枠。広告主が決まったら画像とリンクをここに置く（スクリプトは使わない）。
     このページは ads.mirator-it.com で配信し、CryptBox 本体とはオリジンを分ける。 -->
<div>
  <small>広告</small>
  <a href="https://mirator-it.com/#contact" target="_blank" rel="noopener noreferrer">ここに広告を掲載しませんか？（お問い合わせ）</a>
</div>
</body>
</html>
`;

const AD_FRAME_HEADERS: Record<string, string> = {
  'Content-Type': 'text/html; charset=utf-8',
  'Cache-Control': 'public, max-age=300',
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy':
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors https://cryptbox.mirator-it.com",
};

/** ads ホストへのリクエストに返す。読み取り専用（GET/HEAD 以外は 405） */
export function serveAdFrame(request: Request): Response {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
  }
  const path = new URL(request.url).pathname;
  if (path !== '/' && path !== '/index.html') {
    return new Response('Not Found', { status: 404, headers: AD_FRAME_HEADERS });
  }
  return new Response(request.method === 'HEAD' ? null : AD_FRAME_HTML, { headers: AD_FRAME_HEADERS });
}
