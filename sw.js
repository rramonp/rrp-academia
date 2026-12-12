/* Academia RRP: service worker que descifra la web.
   Todo lo que se pide bajo <base>s/… se busca cifrado en <base>d/<identificador>, se descifra con la clave
   guardada en este dispositivo (IndexedDB) y se entrega con su tipo. Primero la red (con revalidación) y,
   sin conexión, la copia cifrada guardada en la caché. Sin clave, se vuelve a la página de entrada.
   Imágenes y demás binarios (2026-12-12): el manifiesto cifrado `__r2__.json` dice la dirección de Cloudflare R2 y el
   objeto de cada archivo (nombre por contenido: nunca cambia, así que primero la caché); si no está en el manifiesto o
   R2 no responde, se busca en <base>d/ como antes. Se descifra igual: R2 solo guarda datos cifrados. */
"use strict";
const BASE = new URL("./", self.location).pathname;
const CACHE = "academia-cifrada-v2";
const CACHE_R2 = "academia-r2-v1";
const BINARIOS = new Set(["webp", "jpg", "jpeg", "png", "gif", "avif", "pdf", "mp4", "woff2"]);
const MANIFIESTO = "__r2__.json";
const TIPOS = {
  html: "text/html; charset=utf-8", css: "text/css; charset=utf-8", js: "text/javascript; charset=utf-8",
  json: "application/json; charset=utf-8", txt: "text/plain; charset=utf-8", svg: "image/svg+xml", webp: "image/webp",
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif", pdf: "application/pdf", mp4: "video/mp4",
  woff2: "font/woff2", webmanifest: "application/manifest+json",
};
const texto = new TextEncoder();
let claves = null;
let manif = null, manifHora = 0, manifPromesa = null;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", ev => ev.waitUntil(self.clients.claim()));
self.addEventListener("message", ev => {
  const m = ev.data || {};
  if (m.tipo === "clave") { claves = null; manif = null; }
  if (m.tipo === "salir") { claves = null; manif = null; ev.waitUntil(Promise.all([borrarClave(), caches.delete(CACHE), caches.delete(CACHE_R2)])); }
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

async function descifrar(c, ruta, respuesta) {
  const blob = new Uint8Array(await respuesta.arrayBuffer());
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12), additionalData: texto.encode(ruta) }, c.aes, blob.slice(12));
}

// El manifiesto de R2, como mucho cada minuto (y siempre tras abrir una página): una sola petición aunque la página
// pida cien imágenes a la vez
async function manifiesto(c) {
  if (manif && Date.now() - manifHora < 60000) return manif;
  if (!manifPromesa) manifPromesa = (async () => {
    try {
      const r = await traer(BASE + "d/" + await identificador(c, MANIFIESTO));
      manif = r ? JSON.parse(texto2.decode(await descifrar(c, MANIFIESTO, r))) : { o: {} };
    } catch (error) { if (!manif) manif = { o: {} }; }
    manifHora = Date.now();
    manifPromesa = null;
    return manif;
  })();
  return manifPromesa;
}
const texto2 = new TextDecoder();

// Un objeto de R2 no cambia nunca (su nombre sale del contenido): la caché primero
async function traerR2(direccion) {
  const cache = await caches.open(CACHE_R2);
  const guardada = await cache.match(direccion);
  if (guardada) return guardada;
  const r = await fetch(direccion, { mode: "cors", credentials: "omit" });
  if (!r.ok) throw new Error("R2 " + r.status);
  cache.put(direccion, r.clone());
  return r;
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
  const ident = await identificador(c, ruta);
  const ext = (ruta.split(".").pop() || "").toLowerCase();
  if (peticion.mode === "navigate") manifHora = 0;
  let respuesta = null;
  if (BINARIOS.has(ext)) {
    const m = await manifiesto(c);
    if (m.url && m.o[ident]) {
      try { respuesta = await traerR2(m.url + "/" + m.o[ident]); } catch (error) { respuesta = null; /* R2 no responde: git */ }
    }
  }
  if (!respuesta) try { respuesta = await traer(BASE + "d/" + ident); }
  catch (error) { return pagina("Sin conexión", "Esta página aún no está guardada en el dispositivo. Ábrela cuando tengas conexión y luego estará disponible sin ella.", 503); }
  if (!respuesta) return pagina("No encontrada", "Esta página no existe en la Academia (quizá cambió de sitio al actualizarla).", 404);
  let datos;
  try {
    datos = await descifrar(c, ruta, respuesta);
  } catch (error) {
    // La frase cambió: la clave guardada ya no vale. Se olvida y se vuelve a pedir la frase.
    claves = null;
    await borrarClave();
    if (peticion.mode === "navigate") return Response.redirect(BASE + "?volver=" + encodeURIComponent(url.pathname + url.search), 302);
    return new Response("", { status: 401 });
  }
  const cabeceras = { "Content-Type": TIPOS[ext] || "application/octet-stream", "Cache-Control": "no-store", "X-Robots-Tag": "noindex" };
  if (ext === "pdf") cabeceras["Content-Disposition"] = `inline; filename="${ruta.split("/").slice(-2).join("-")}"`;
  return new Response(datos, { status: 200, headers: cabeceras });
}
