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
const ESPERA_RED = 4000; // ms antes de enseñar la copia guardada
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
  // «Guardar sin conexión» de los lectores (2026-12-16): qué falta por guardar de una lista de rutas, y soltar las que sobran
  if ((m.tipo === "faltan" || m.tipo === "soltar") && ev.ports[0]) ev.waitUntil(repasar(m.tipo, m.rutas || []).then(x => ev.ports[0].postMessage(x)));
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
  const guardada = await cache.match(direccion);
  const red = fetch(direccion, { cache: "no-cache" }).then(r => {
    if (r.ok) cache.put(direccion, r.clone()).catch(() => {}); // sin sitio en el dispositivo: se sirve igual
    return r;
  }).catch(() => undefined); // sin conexión
  // Con la red muy lenta (cobertura mala), a los 4 s vale la copia guardada; la nueva queda para la próxima vez
  const r = await (guardada ? Promise.race([red, new Promise(ok => setTimeout(ok, ESPERA_RED))]) : red);
  if (r && r.ok) return r;
  if (r && r.status === 404) return null;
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
    /* Un fallo al pedirlo (un corte de un segundo en el móvil) no se guarda: antes dejaba un manifiesto vacío durante
       un minuto y todas las imágenes de la página salían rotas (2026-12-13). Dos intentos y, si no, el último bueno */
    let bueno = false;
    for (let intento = 0; intento < 2 && !bueno; intento++) {
      try {
        if (intento) await new Promise(ok => setTimeout(ok, 700));
        const r = await traer(BASE + "d/" + await identificador(c, MANIFIESTO));
        if (r) { manif = JSON.parse(texto2.decode(await descifrar(c, MANIFIESTO, r))); bueno = true; }
      } catch (error) { /* se reintenta */ }
    }
    if (!manif) manif = { o: {} };
    manifHora = bueno ? Date.now() : 0;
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
  // Tres intentos antes de darla por perdida: en git ya no están las imágenes, así que rendirse es dejarla rota
  let ultimo;
  for (let intento = 0; intento < 3; intento++) {
    try {
      if (intento) await new Promise(ok => setTimeout(ok, 500 * intento));
      const r = await fetch(direccion, { mode: "cors", credentials: "omit" });
      if (!r.ok) throw new Error("R2 " + r.status);
      cache.put(direccion, r.clone()).catch(() => {});
      return r;
    } catch (error) { ultimo = error; if (!navigator.onLine) break; }
  }
  throw ultimo;
}

const IMAGENES = new Set(["webp", "jpg", "jpeg", "png", "gif", "avif"]);
function imagenBloqueada() {
  const lineas = navigator.onLine
    ? ["Tu conexión no llega al servidor de imágenes (Cloudflare).", "En días de fútbol, los operadores lo bloquean (LaLiga).", "Prueba con otra red (datos o wifi) o vuelve al acabar el partido."]
    : ["No tienes conexión y esta imagen aún no", "está guardada en el dispositivo.", "Saldrá sola al volver a abrir la página con conexión."];
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 480" width="640" height="480"><rect width="640" height="480" fill="#1b1e25"/>
<text x="320" y="200" fill="#f0c96a" font-family="system-ui,sans-serif" font-size="30" text-anchor="middle">Imagen no disponible ahora</text>
<text x="320" y="250" fill="#eceef3" font-family="system-ui,sans-serif" font-size="20" text-anchor="middle">${lineas[0]}</text>
<text x="320" y="282" fill="#eceef3" font-family="system-ui,sans-serif" font-size="20" text-anchor="middle">${lineas[1]}</text>
<text x="320" y="330" fill="#9aa1ad" font-family="system-ui,sans-serif" font-size="18" text-anchor="middle">${lineas[2]}</text></svg>`;
  return new Response(svg, { status: 200, headers: { "Content-Type": "image/svg+xml", "Cache-Control": "no-store" } });
}

function pagina(titulo, mensaje, estado) {
  const reintentar = estado === 503;
  const html = `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${titulo} · Academia RRP</title>
<script>try{var t=localStorage.getItem("acad-tema");if(t)document.documentElement.dataset.theme=t}catch(e){}${reintentar ? 'addEventListener("online",function(){location.reload()})' : ""}</script>
<style>:root{--f:#f6f5f2;--x:#1c1f26;--s:#555c69;--b:#1d4f91;--l:#c9ccd3}:root[data-theme="dark"]{--f:#0e1014;--x:#eceef3;--s:#b4bac6;--b:#f0c96a;--l:#3a404c}
@media(prefers-color-scheme:dark){:root:not([data-theme="light"]){--f:#0e1014;--x:#eceef3;--s:#b4bac6;--b:#f0c96a;--l:#3a404c}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--f);color:var(--x);font:1rem/1.55 system-ui,sans-serif;padding:24px 16px}
main{max-width:440px;text-align:center}h1{font-size:1.6rem;line-height:1.2;margin:0 0 10px}p{margin:0 0 20px;color:var(--s)}div{display:flex;flex-wrap:wrap;gap:12px;justify-content:center}
a,button{display:inline-flex;align-items:center;min-height:48px;padding:10px 20px;border:1px solid var(--l);border-radius:24px;background:none;color:var(--b);font:inherit;font-weight:650;text-decoration:none;cursor:pointer}</style></head>
<body><main><h1>${titulo}</h1><p>${mensaje}</p><div>${reintentar ? `<button type="button" onclick="location.reload()">Reintentar</button><a href="${BASE}s/favoritas/index.html">Tus guías guardadas</a>` : `<a href="${BASE}s/index.html?buscar">Buscar en la Academia</a>`}<a href="${BASE}s/index.html">Ir al inicio</a></div></main></body></html>`;
  return new Response(html, { status: estado, headers: { "Content-Type": TIPOS.html } });
}

async function repasar(tipo, rutas) {
  const c = await obtenerClaves(), faltan = [];
  if (!c) return rutas;
  const textos = await caches.open(CACHE), imagenes = await caches.open(CACHE_R2);
  for (const camino of rutas) {
    const ruta = camino.slice((BASE + "s/").length), ident = await identificador(c, ruta);
    const propia = BASE + "d/" + ident, binario = BINARIOS.has((ruta.split(".").pop() || "").toLowerCase());
    const m = binario ? await manifiesto(c) : null;
    const enR2 = m && m.url && m.o[ident] ? m.url + "/" + m.o[ident] : "";
    if (tipo === "soltar") { if (enR2) await imagenes.delete(enR2); await textos.delete(propia); continue; }
    const esta = (enR2 && await imagenes.match(enR2)) || await textos.match(propia)
      || (!binario && await textos.match(BASE + "d/" + await identificador(c, "gz:" + ruta)));
    if (!esta) faltan.push(camino);
  }
  return faltan;
}

async function servir(peticion, url) {
  let ruta = decodeURIComponent(url.pathname.slice((BASE + "s/").length));
  if (ruta === "" || ruta.endsWith("/")) ruta += "index.html";
  else if (!/\.[a-z0-9]+$/i.test(ruta.split("/").pop())) ruta += "/index.html";
  // Los códices pasaron de Reglas a Ejércitos (2026-12-16): un enlace guardado sigue llevando a su ficha
  const codice = ruta.match(/^biblioteca\/reglas\/([^/]+\/.+)$/);
  if (codice && peticion.mode === "navigate") return Response.redirect(BASE + "s/biblioteca/ejercitos/codices/" + codice[1] + url.search, 302);
  const c = await obtenerClaves();
  if (!c) {
    if (peticion.mode === "navigate") return Response.redirect(BASE + "?volver=" + encodeURIComponent(url.pathname + url.search), 302);
    return new Response("", { status: 401 });
  }
  const ident = await identificador(c, ruta);
  const ext = (ruta.split(".").pop() || "").toLowerCase();
  if (peticion.mode === "navigate") manifHora = 0;
  let respuesta = null;
  let r2Caido = false;
  if (BINARIOS.has(ext)) {
    let m = await manifiesto(c);
    // Una imagen recién publicada que no está en el manifiesto guardado: se pide otra vez antes de darla por perdida
    if (m.url && !m.o[ident] && Date.now() - manifHora > 3000) { manifHora = 0; m = await manifiesto(c); }
    if (m.url && m.o[ident]) {
      try { respuesta = await traerR2(m.url + "/" + m.o[ident]); } catch (error) { respuesta = null; r2Caido = true; /* R2 no responde: git */ }
    }
  }
  // El texto, comprimido (cinco veces menos en los datos grandes). Si no está publicado así, o no se puede descomprimir
  // o descifrar, el archivo de siempre (cada uno lleva dentro su ruta firmada: no se puede servir uno por otro).
  // Con la red muy lenta, `traer` puede dar una página nueva con un dato guardado de antes: los datos que cambian de
  // forma llevan versión y quien los lee los vuelve a pedir (`reglas-buscar.json` en reglas.js)
  if (!BINARIOS.has(ext) && self.DecompressionStream) {
    try {
      const gz = await traer(BASE + "d/" + await identificador(c, "gz:" + ruta));
      if (gz) return entregar(await new Response(new Blob([await descifrar(c, "gz:" + ruta, gz)]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer(), ruta, ext);
    } catch (error) { /* el de siempre */ }
  }
  if (!respuesta) try { respuesta = await traer(BASE + "d/" + ident); }
  catch (error) { respuesta = null; if (!r2Caido) return pagina("Sin conexión", "Esta página aún no está guardada en el dispositivo. Las que ya has abierto se ven también sin conexión; esta se abrirá sola en cuanto vuelva la conexión.", 503); }
  // Las imágenes no están en git: si R2 no responde, una imagen que lo explica en vez de un icono roto.
  // Causa habitual (2026-12-13): los operadores españoles bloquean direcciones de Cloudflare durante los partidos de LaLiga.
  if (!respuesta && r2Caido && IMAGENES.has(ext)) return imagenBloqueada();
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
  return entregar(datos, ruta, ext);
}

function entregar(datos, ruta, ext) {
  const cabeceras = { "Content-Type": TIPOS[ext] || "application/octet-stream", "Cache-Control": "no-store", "X-Robots-Tag": "noindex" };
  if (ext === "pdf") cabeceras["Content-Disposition"] = `inline; filename="${ruta.split("/").slice(-2).join("-")}"`;
  return new Response(datos, { status: 200, headers: cabeceras });
}
