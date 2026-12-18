// MotionShield service worker: cache the app shell for offline install.
// It never caches or transmits user data — there is no user data to send;
// the PIN hash lives in localStorage and never leaves the device.
const CACHE = "motionshield-v1";
const SHELL = [
  ".",
  "index.html",
  "styles.css",
  "app.js",
  "motionshield-core.js",
  "manifest.webmanifest",
  "icon.svg",
  "icon-192.png",
  "icon-512.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  // Cache-first for the app shell only; everything else is refused,
  // matching the page CSP (connect-src 'none').
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  event.respondWith(
    caches.match(event.request, { ignoreSearch: true })
      .then((hit) => hit || fetch(event.request))
  );
});
