// Notification & zero-caching pass-through service worker for PWA install, Web Share Target,
// and clean mobile redirect to /signin when a left-open session expires (404).
const APP_SESSION_ROUTES = new Set([
  "/chat",
  "/lock",
  "/verify",
  "/settings",
  "/devices",
  "/devices/add",
  "/owner",
  "/owner/accounts",
  "/owner/invites",
  "/owner/audit",
]);

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET" || event.request.mode !== "navigate") return;
  const reqUrl = new URL(event.request.url);
  if (reqUrl.origin !== self.location.origin || reqUrl.pathname === "/v1/stream") return;

  if (APP_SESSION_ROUTES.has(reqUrl.pathname)) {
    event.respondWith(
      fetch(event.request).then((resp) => {
        if (resp && resp.status === 404) {
          const dest = new URL("/signin?state=expired", self.location.origin).href;
          return Response.redirect(dest, 302);
        }
        return resp;
      })
    );
    return;
  }

  event.respondWith(fetch(event.request));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const c of clients) {
        if ("focus" in c) return c.focus();
      }
      if (self.clients.openWindow) return self.clients.openWindow("/chat");
      return null;
    })
  );
});
