// Lightweight PWA service worker for SmartRepay (network-first; never caches API/SSE).
self.addEventListener("install", (event) => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  // Pass through all requests directly to the network so auth, APIs, and SSE stay live.
  if (event.request.method !== "GET") return;
  event.respondWith(fetch(event.request));
});
