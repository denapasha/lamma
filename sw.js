self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  if (e.request.mode !== 'navigate') return;
  e.respondWith(fetch(e.request.url, { cache: 'no-store' }).catch(() => new Response(
    '<meta charset="utf-8"><meta name="viewport" content="width=device-width"><p dir="rtl">ماكو إنترنت. شبك وحدّث الصفحة.</p>',
    { headers: { 'content-type': 'text/html; charset=utf-8' } })));
});
