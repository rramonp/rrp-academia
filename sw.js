/* Academia RRP: service worker que descifra la web.
   Todo lo que se pide bajo <base>s/… se busca cifrado en <base>d/<identificador>, se descifra con la clave
   guardada en este dispositivo (IndexedDB) y se entrega con su tipo. Primero la red (con revalidación) y,
   sin conexión, la copia cifrada guardada en la caché. Sin clave, se vuelve a la página de entrada. */
"use strict";
const BASE = new URL("./", self.location).pathname;
const CACHE = "academia-cifrada-v2";
const TIPOS = {
  html: "text/html; charset=utf-8", css: "text/css; charset=utf-8", js: "text/javascript; charset=utf-8",
  json: "application/json; charset=utf-8", txt: "text/plain; charset=utf-8", svg: "image/svg+xml", webp: "image/webp",
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif", pdf: "application/pdf", mp4: "video/mp4",
  woff2: "font/woff2", webmanifest: "application/manifest+json",
};
const texto = new TextEncoder();
let claves = null;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", ev => ev.waitUntil(self.clients.claim()));
self.addEventListener("message", ev => {
  const m = ev.data || {};
  if (m.tipo === "clave") claves = null;
  if (m.tipo === "salir") { claves = null; ev.waitUntil(Promise.all([borrarClave(), caches.delete(CACHE)])); }
});

function abrirBD() {
  return new Promise((ok, mal) => {
    const r = indexedDB.open("academia", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("claves");
    r.onsuccess = () => ok(r.result);
    r.onerror = () => mal(r.error);
  });
}
async function leerClave() {
  const bd = await abrirBD();
  return new Promise(ok => { const t = bd.transaction("claves").objectStore("claves").get("k"); t.onsuccess = () => ok(t.result || null); t.onerror = () => ok(null); });
}
async function borrarClave() {
  const bd = await abrirBD();
  return new Promise(ok => { const t = bd.transaction("claves", "readwrite").objectStore("claves").delete("k"); t.onsuccess = () => ok(); t.onerror = () => ok(); });
}
async function obtenerClaves() {
  if (claves) return claves;
  const bruta = await leerClave();
  if (!bruta) return null;
  const b = new Uint8Array(bruta);
  claves = {
    aes: await crypto.subtle.importKey("raw", b.slice(0, 32), "AES-GCM", false, ["decrypt"]),
    hmac: await crypto.subtle.importKey("raw", b.slice(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]),
  };
  return claves;
}
async function identificador(c, ruta) {
  const firma = new Uint8Array(await crypto.subtle.sign("HMAC", c.hmac, texto.encode("ruta:" + ruta)));
  return Array.from(firma.slice(0, 16), x => x.toString(16).padStart(2, "0")).join("");
}

self.addEventListener("fetch", ev => {
  const url = new URL(ev.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(BASE + "s/") || ev.request.method !== "GET") return;
  ev.respondWith(servir(ev.request, url));
});

async function traer(direccion) {
  const cache = await caches.open(CACHE);
  try {
    const r = await fetch(direccion, { cache: "no-cache" });
    if (r.ok) { cache.put(direccion, r.clone()); return r; }
    if (r.status === 404) return null;
  } catch (error) { /* sin conexión: la copia guardada */ }
  const guardada = await cache.match(direccion);
  if (guardada) return guardada;
  throw new Error("sin conexión");
}

function pagina(titulo, mensaje, estado) {
  const html = `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${titulo}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0e1014;color:#eceef3;font:16px/1.5 system-ui,sans-serif;padding:24px}main{max-width:440px;text-align:center}a{color:#f0c96a}</style></head>
<body><main><h1>${titulo}</h1><p>${mensaje}</p><p><a href="${BASE}s/index.html">Ir al inicio de la Academia</a></p></main></body></html>`;
  return new Response(html, { status: estado, headers: { "Content-Type": TIPOS.html } });
}

async function servir(peticion, url) {
  let ruta = decodeURIComponent(url.pathname.slice((BASE + "s/").length));
  if (ruta === "" || ruta.endsWith("/")) ruta += "index.html";
  else if (!/\.[a-z0-9]+$/i.test(ruta.split("/").pop())) ruta += "/index.html";
  const c = await obtenerClaves();
  if (!c) {
    if (peticion.mode === "navigate") return Response.redirect(BASE + "?volver=" + encodeURIComponent(url.pathname + url.search), 302);
    return new Response("", { status: 401 });
  }
  let respuesta;
  try { respuesta = await traer(BASE + "d/" + await identificador(c, ruta)); }
  catch (error) { return pagina("Sin conexión", "Esta página aún no está guardada en el dispositivo. Ábrela cuando tengas conexión y luego estará disponible sin ella.", 503); }
  if (!respuesta) return pagina("No encontrada", "Esta página no existe en la Academia (quizá cambió de sitio al actualizarla).", 404);
  const blob = new Uint8Array(await respuesta.arrayBuffer());
  let datos;
  try {
    datos = await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12), additionalData: texto.encode(ruta) }, c.aes, blob.slice(12));
  } catch (error) {
    // La frase cambió: la clave guardada ya no vale. Se olvida y se vuelve a pedir la frase.
    claves = null;
    await borrarClave();
    if (peticion.mode === "navigate") return Response.redirect(BASE + "?volver=" + encodeURIComponent(url.pathname + url.search), 302);
    return new Response("", { status: 401 });
  }
  const ext = (ruta.split(".").pop() || "").toLowerCase();
  const cabeceras = { "Content-Type": TIPOS[ext] || "application/octet-stream", "Cache-Control": "no-store", "X-Robots-Tag": "noindex" };
  if (ext === "pdf") cabeceras["Content-Disposition"] = `inline; filename="${ruta.split("/").slice(-2).join("-")}"`;
  return new Response(datos, { status: 200, headers: cabeceras });
}
