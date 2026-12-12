const CACHE = "46-information-shell-v3";
const SHELL = ["/", "/index.html", "/actualites.html", "/media.html", "/predictions.html", "/prediction.html", "/article.html", "/styles.css", "/information.css", "/information.js", "/app.js", "/manifest.webmanifest"];
self.addEventListener("install", event => event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener("activate", event => event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key !== CACHE).map(key => caches.delete(key)))).then(() => self.clients.claim())));
self.addEventListener("fetch", event => {
  const request = event.request, url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/actualites") || url.pathname.startsWith("/api/media")) {
    event.respondWith(fetch(request).then(response => { if (response.ok) caches.open(CACHE).then(cache => cache.put(request, response.clone())); return response; }).catch(async () => (await caches.match(request)) || new Response("[]", {headers:{"Content-Type":"application/json"}})));
    return;
  }
  if (request.mode === "navigate") event.respondWith(fetch(request).then(response => { if (response.ok && /^\/(?:actualites|medias)\//.test(url.pathname)) caches.open(CACHE).then(cache => cache.put(request, response.clone())); return response; }).catch(async () => (await caches.match(request)) || (await caches.match("/article.html")) || (await caches.match("/index.html"))));
});
