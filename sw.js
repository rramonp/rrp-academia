/* Academia RRP: service worker que descifra la web y la abre al momento.
   Todo lo que se pide bajo <base>s/… se busca cifrado en <base>d/<identificador>, se descifra con la clave guardada en este
   dispositivo (IndexedDB) y se entrega con su tipo. Sin clave, se vuelve a la página de entrada.

   Textos (2026-12-23, «la web se abre al momento, aun con mala red»): cada página ya vista tiene su RECETA: qué versión de su
   HTML, su estilo, su código y sus datos van juntas. Se abre con ella sin esperar a la red y, por detrás, `alDia` mira si hay
   algo nuevo, lo baja ENTERO y solo entonces cambia la receta: nunca se juntan un HTML y unos recursos de versiones distintas.
   Cada texto se guarda por su contenido (`<identificador>/<huella>`), y `__textos__.json` (lo escribe `academia_cifrado`) dice
   la huella que toca a cada ruta. La página pregunta «¿estoy al día?» (`plataforma.js`) y es quien avisa.
   La caché antigua (`academia-cifrada-v2`, hasta el 2026-12-23) solo se lee: vale mientras una página no tenga receta.

   Imágenes y demás binarios (2026-12-12): el manifiesto cifrado `__r2__.json` dice la dirección de Cloudflare R2 y el
   objeto de cada archivo (nombre por contenido: nunca cambia, así que primero la caché); si no está en el manifiesto o
   R2 no responde, se busca en <base>d/ como antes. Se descifra igual: R2 solo guarda datos cifrados. */
"use strict";
const BASE = new URL("./", self.location).pathname;
const CACHE = "academia-cifrada-v2"; // la de antes: solo se lee
const CACHE_T = "academia-textos-v3";
const CACHE_R2 = "academia-r2-v1";
const BINARIOS = new Set(["webp", "jpg", "jpeg", "png", "gif", "avif", "pdf", "mp4", "woff2"]);
const MANIFIESTO = "__r2__.json";
const TEXTOS = "__textos__.json";
const ESPERA_RED = 2000; // ms antes de enseñar una copia guardada sin receta
const PLAZO = 20000; // ms sin respuesta: se da por perdida una petición
const SIN_FOTOS = 6000; // ms sin que conteste el servidor de imágenes
const DISCREPA = 15 * 60000; // ms: el servidor de GitHub puede dar un archivo de antes hasta 10 min tras publicar
const TIPOS = {
  html: "text/html; charset=utf-8", css: "text/css; charset=utf-8", js: "text/javascript; charset=utf-8",
  json: "application/json; charset=utf-8", txt: "text/plain; charset=utf-8", svg: "image/svg+xml", webp: "image/webp",
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif", pdf: "application/pdf", mp4: "video/mp4",
  woff2: "font/woff2", webmanifest: "application/manifest+json",
};
const texto = new TextEncoder(), aTexto = new TextDecoder();
const espera = ms => new Promise(ok => setTimeout(ok, ms));
let claves = null;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", ev => ev.waitUntil(self.clients.claim()));
self.addEventListener("message", ev => {
  const m = ev.data || {}, puerto = ev.ports[0];
  const contestar = (promesa, siFalla) => ev.waitUntil(promesa.catch(() => siFalla).then(x => puerto && puerto.postMessage(x)));
  // «Guardar sin conexión» de los lectores (2026-12-16): qué falta por guardar de una lista de rutas, y soltar las que sobran
  if ((m.tipo === "faltan" || m.tipo === "soltar") && puerto) contestar(repasar(m.tipo, m.rutas || []), m.rutas || []);
  // ¿Está al día la página que se ve? (`plataforma.js`)
  if (m.tipo === "al-dia" && puerto) contestar(alDia(m.ruta).then(x => ({ ...x, cambios: !!x.red && distinta(m.v, x.v) })), { red: false });
  if (m.tipo === "imagenes" && puerto) contestar(probarFotos(), { bien: false });
  // Lo que se está pintando, guardado solo (2026-12-23)
  if (m.tipo === "guardar-proyectos" && puerto) contestar(guardarProyectos(m.lista || [], m.manual || [], m.soloQuitar), { completo: false });
  if (m.tipo === "guardado" && puerto) contestar(estadoGuardado(m.id), { completo: false });
  // Toda la web escrita, guardada sola con wifi (2026-12-24)
  if (m.tipo === "guardar-todo" && puerto) contestar(guardarTodo(), { completo: false });
  if (m.tipo === "todo-estado" && puerto) contestar(estadoTodo(), { completo: false });
  if (m.tipo === "quitar-todo" && puerto) contestar(quitarTodo(), { completo: false });
  if (m.tipo === "clave") olvidar();
  if (m.tipo === "salir") { olvidar(); ev.waitUntil(Promise.all([borrarClave(), caches.delete(CACHE), caches.delete(CACHE_T), caches.delete(CACHE_R2), vaciarPaginas()])); }
});
function olvidar() { claves = null; manif = null; recetas.clear(); clientes.clear(); ultimaHuella.clear(); textosVistos.clear(); cortos.clear(); textosUltimo = null; textosHora = 0; }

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

/* ---------- Lo que se sabe de cada página: base aparte, porque la de la clave la abre también la entrada con su versión 1 ---------- */
const ALMACENES = ["recetas", "clientes", "ultimo", "varios"];
let bdPaginas = null;
function abrirPaginas() {
  return bdPaginas ||= new Promise((ok, mal) => {
    const r = indexedDB.open("academia-paginas", 1);
    r.onupgradeneeded = () => { for (const a of ALMACENES) r.result.createObjectStore(a); };
    r.onsuccess = () => { r.result.onclose = r.result.onversionchange = () => { r.result.close(); bdPaginas = null; }; ok(r.result); };
    r.onerror = r.onblocked = () => { bdPaginas = null; mal(r.error || new Error("base ocupada")); };
  });
}
// Sin base (sin sitio, navegación privada) todo sigue: se guarda solo en memoria y la red manda
async function leer(almacen, clave) {
  try {
    const bd = await abrirPaginas();
    return await new Promise((ok, mal) => { const t = bd.transaction(almacen).objectStore(almacen).get(clave); t.onsuccess = () => ok(t.result); t.onerror = () => mal(t.error); });
  } catch { return undefined; }
}
async function escribir(almacen, clave, valor) {
  try {
    const bd = await abrirPaginas();
    return await new Promise(ok => {
      const t = bd.transaction(almacen, "readwrite"), a = t.objectStore(almacen);
      if (valor === undefined) a.delete(clave); else a.put(valor, clave);
      t.oncomplete = () => ok(true); t.onerror = t.onabort = () => ok(false);
    });
  } catch { return false; }
}
async function todo(almacen) {
  const bd = await abrirPaginas();
  return new Promise((ok, mal) => {
    const a = bd.transaction(almacen).objectStore(almacen), k = a.getAllKeys(), v = a.getAll();
    v.onsuccess = () => ok(k.result.map((x, i) => [x, v.result[i]])); v.onerror = () => mal(v.error);
  });
}
async function vaciarPaginas() {
  try { const bd = await abrirPaginas(); await new Promise(ok => { const t = bd.transaction(ALMACENES, "readwrite"); for (const a of ALMACENES) t.objectStore(a).clear(); t.oncomplete = t.onerror = t.onabort = ok; }); } catch { /* nada guardado */ }
}

self.addEventListener("fetch", ev => {
  const url = new URL(ev.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(BASE + "s/") || ev.request.method !== "GET") return;
  ev.respondWith(servir(ev, ev.request, url));
});

/* ---------- Bajar y guardar un texto ---------- */
let propiaBien = 0; // cuándo contestó por última vez el servidor de la web (para saber si lo que falla son solo las fotos)
async function pedir(direccion, opciones = {}) {
  const corte = new AbortController(), t = setTimeout(() => corte.abort(), opciones.plazo || PLAZO);
  try { return await fetch(direccion, { ...opciones, signal: corte.signal }); } finally { clearTimeout(t); }
}
async function descifrar(c, ruta, bytes) {
  const blob = new Uint8Array(bytes);
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12), additionalData: texto.encode(ruta) }, c.aes, blob.slice(12));
}
async function abrirBytes(c, ruta, bytes, forma) {
  if (forma !== "gz") return descifrar(c, ruta, bytes);
  return new Response(new Blob([await descifrar(c, "gz:" + ruta, bytes)]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer();
}
async function huella(datos) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", datos)).slice(0, 5), x => x.toString(16).padStart(2, "0")).join("");
}
const cortos = new Map();
async function corto(c, ruta) {
  if (!cortos.has(ruta)) cortos.set(ruta, (await identificador(c, ruta)).slice(0, 10));
  return cortos.get(ruta);
}
const caja = (id, h) => BASE + "v/" + id + "/" + h;
const ultimaHuella = new Map();
async function ultima(id) { if (!ultimaHuella.has(id)) { const h = await leer("ultimo", id); if (h) ultimaHuella.set(id, h); } return ultimaHuella.get(id); }
async function hay(id, h) { return !!(h && await (await caches.open(CACHE_T)).match(caja(id, h))); }
async function deCaja(c, ruta, id, h) {
  if (!h) return null;
  const r = await (await caches.open(CACHE_T)).match(caja(id, h));
  if (!r) return null;
  try { return await abrirBytes(c, ruta, await r.arrayBuffer(), r.headers.get("x-forma")); } catch { return null; }
}
async function guardar(id, h, bytes, forma) {
  const poner = async () => (await caches.open(CACHE_T)).put(caja(id, h), new Response(bytes.slice(0), { headers: { "x-forma": forma } }));
  try { await poner(); }
  catch { try { await hacerSitio(); await poner(); } catch { return false; } }
  ultimaHuella.set(id, h); escribir("ultimo", id, h);
  return true;
}
// Sin sitio: fuera la caché de antes y las versiones que ya no usa ninguna página. Nunca lo guardado a mano ni las fotos
async function hacerSitio() { await caches.delete(CACHE); await limpiarVersiones(); }

const bajando = new Map();
/* El texto, comprimido (cinco veces menos en los datos grandes). Si no está publicado así, o no se puede descomprimir
   o descifrar, el archivo de siempre (cada uno lleva dentro su ruta firmada: no se puede servir uno por otro).
   Devuelve {datos, h, guardado}, o null si no existe; sin red, falla */
function bajar(c, ruta) {
  if (!bajando.has(ruta)) bajando.set(ruta, bajarYa(c, ruta).finally(() => bajando.delete(ruta)));
  return bajando.get(ruta);
}
async function bajarYa(c, ruta) {
  for (const forma of self.DecompressionStream ? ["gz", "plano"] : ["plano"]) {
    const r = await pedir(BASE + "d/" + await identificador(c, (forma === "gz" ? "gz:" : "") + ruta), { cache: "no-cache" });
    propiaBien = Date.now();
    if (r.status === 404) continue;
    if (!r.ok) throw new Error("servidor " + r.status);
    const bytes = await r.arrayBuffer();
    let datos;
    try { datos = await abrirBytes(c, ruta, bytes, forma); }
    catch { if (forma === "gz") continue; if (!await claveVale(c)) throw new ClaveCambiada(); throw new Error("archivo a medias"); }
    const h = await huella(datos);
    return { datos, h, guardado: await guardar(await corto(c, ruta), h, bytes, forma) };
  }
  return null;
}
class ClaveCambiada extends Error {}
// ¿Sigue abriendo la web la clave de este dispositivo? Solo se olvida si el servidor dice que no
async function claveVale(c) {
  try {
    const r = await pedir(BASE + "clave.json", { cache: "no-store" });
    if (!r.ok) return true;
    const b = Uint8Array.from(atob((await r.json()).comprobar), x => x.charCodeAt(0));
    try { await descifrar(c, "__comprobar__", b); return true; } catch { claves = null; await borrarClave(); return false; }
  } catch { return true; }
}

/* ---------- Qué versión toca a cada ruta (`__textos__.json`) ---------- */
const textosVistos = new Map(); // huella → {ruta corta: huella}
let textosHora = 0, textosUltimo = null, textosEnCurso = null;
function pedirTextos(c, fresco) {
  if (!fresco && textosUltimo && Date.now() - textosHora < 15000) return Promise.resolve(textosUltimo);
  return textosEnCurso ||= (async () => {
    try {
      const x = await bajar(c, TEXTOS);
      if (!x) return null; // una web publicada antes de esto
      const f = JSON.parse(aTexto.decode(x.datos)).f;
      textosVistos.set(x.h, f); textosHora = Date.now(); textosUltimo = { h: x.h, f };
      const guardados = (await leer("varios", "textos")) || [];
      if (guardados[0] !== x.h) await escribir("varios", "textos", [x.h, ...guardados.filter(y => y !== x.h)].slice(0, 4));
      return textosUltimo;
    } finally { textosEnCurso = null; }
  })();
}
async function textosDe(c, h) {
  if (!h) return null;
  if (!textosVistos.has(h)) {
    const d = await deCaja(c, TEXTOS, await corto(c, TEXTOS), h);
    if (!d) return null;
    textosVistos.set(h, JSON.parse(aTexto.decode(d)).f);
  }
  return textosVistos.get(h);
}

/* ---------- Recetas: {ruta, h: {id: huella}, r: {id: ruta}, deps, vis, m, v, t} ---------- */
const recetas = new Map(), clientes = new Map();
async function leerReceta(ruta) {
  if (!recetas.has(ruta)) { const r = await leer("recetas", ruta); if (r && !recetas.has(ruta)) recetas.set(ruta, r); }
  return recetas.get(ruta) || null;
}
async function ponerReceta(r) { recetas.set(r.ruta, r); await escribir("recetas", r.ruta, r); }
async function entera(r) { return (await Promise.all(r.deps.map(id => hay(id, r.h[id])))).every(Boolean); }
// Un recurso que la página pide después (el buscador, un dato): queda en su receta, y la próxima vez va con ella
function anotar(receta, id, ruta, h) {
  if (receta.h[id] === h) return;
  receta.h[id] = h; receta.r[id] = ruta;
  if (recetas.get(receta.ruta) === receta) escribir("recetas", receta.ruta, receta);
}
// Lo que una página necesita para verse entera: su estilo, su código y los datos que pide nada más abrirse
function dependencias(datos, ruta) {
  if (!ruta.endsWith(".html")) return [];
  const html = aTexto.decode(datos), xs = new Map();
  const poner = (x, vis) => {
    if (/^(https?:|data:|\/\/)/.test(x)) return;
    const r = decodeURIComponent(new URL(x, "https://x/" + ruta).pathname.slice(1));
    if (!xs.has(r)) xs.set(r, { ruta: r, vis });
  };
  for (const m of html.matchAll(/<(?:script|link)\b[^>]*?\s(?:src|href)="([^"?#]+\.(?:js|css|svg))[^"]*"/g)) poner(m[1], false);
  for (const m of html.matchAll(/fetch\("([\w./-]+\.json)"\)/g)) poner(m[1], true);
  return [...xs.values()];
}
// Versión que se VE: el HTML y sus datos. Un cambio solo de estilo o código entra en la siguiente visita, sin avisar
const version = (id, r) => [r.h[id], ...r.vis.map(x => r.h[x] || "")].join(".");
function distinta(a, b) {
  if (!a || !b) return false;
  const x = a.split("."), y = b.split(".");
  return x[0] !== y[0] || x.some((h, i) => h && y[i] && h !== y[i]);
}

class Mezcla extends Error {}
/* La receta nueva de una página recién bajada. Todo o nada: si algo no llega o no es de la misma publicación, falla */
async function componer(c, ruta, x, textos, anterior, soloEstilo) {
  const id = await corto(c, ruta), fiable = textos && textos.f[id] === x.h;
  const r = { ruta, h: { [id]: x.h }, r: { [id]: ruta }, deps: [id], vis: [], m: fiable ? textos.h : "", v: "", t: Date.now() };
  let cabe = x.guardado;
  const suyas = dependencias(x.datos, ruta), ya = new Set(suyas.map(d => d.ruta));
  const otras = Object.entries((anterior && anterior.r) || {}).filter(([k, y]) => k !== id && !ya.has(y) && !(anterior.deps || []).includes(k)).map(([, y]) => ({ ruta: y, otra: true }));
  await Promise.all([...suyas, ...otras].map(async d => {
    const k = await corto(c, d.ruta), toca = fiable ? textos.f[k] : "";
    if (!d.otra) { r.deps.push(k); r.r[k] = d.ruta; }
    if (d.vis) r.vis.push(k);
    if (fiable && !toca) { if (!d.otra) r.deps = r.deps.filter(y => y !== k); return; } // ya no se publica
    if (toca && await hay(k, toca)) { r.h[k] = toca; r.r[k] = d.ruta; return; }
    // Al abrir por primera vez solo se espera al estilo (sin él no se pinta); lo demás lo pide la página y se anota
    if (soloEstilo && !d.ruta.endsWith(".css")) { if (toca) r.h[k] = toca; return; }
    const y = await bajar(c, d.ruta);
    if (!y) { r.deps = r.deps.filter(z => z !== k); return; }
    if (toca && y.h !== toca) throw new Mezcla();
    r.h[k] = y.h; r.r[k] = d.ruta; cabe = cabe && y.guardado;
  }));
  r.vis.sort(); r.v = version(id, r);
  return { r, cabe };
}

const poniendo = new Map();
/* Pone al día una página por detrás. {red, v, t}: `red` falso si no se ha podido mirar; `v`, la versión que saldrá al abrirla */
function alDia(ruta) {
  if (!poniendo.has(ruta)) poniendo.set(ruta, alDiaYa(ruta).finally(() => poniendo.delete(ruta)));
  return poniendo.get(ruta);
}
async function alDiaYa(ruta) {
  const c = await obtenerClaves();
  if (!c) return { red: false };
  const vieja = await leerReceta(ruta), id = await corto(c, ruta);
  if (vieja && navigator.onLine && Date.now() - vieja.t < 15000 && await entera(vieja)) return { red: true, v: vieja.v, t: vieja.t };
  try {
    let [textos, x] = await Promise.all([pedirTextos(c), bajar(c, ruta)]);
    if (x && textos && textos.f[id] !== x.h) { await espera(1500); textos = await pedirTextos(c, true); x = await bajar(c, ruta); } // recién publicado
    if (!x) {
      if (!await claveVale(c)) return { red: true, v: "clave", t: Date.now() };
      if (!textos || textos.f[id]) return { red: false };
      recetas.delete(ruta); await escribir("recetas", ruta, undefined); // la página ya no existe
      return { red: true, v: "fuera", t: Date.now() };
    }
    /* La página y la lista no cuadran: o la publicación aún está llegando (se deja lo guardado, que es coherente) o alguien
       publicó sin la lista. Si dura, se baja todo de nuevo sin ella */
    if (textos && textos.f[id] !== x.h) {
      const visto = await leer("varios", "discrepa:" + ruta);
      if (!visto || visto.h !== x.h) { await escribir("varios", "discrepa:" + ruta, { h: x.h, t: Date.now() }); if (vieja) return { red: false }; }
      else if (vieja && Date.now() - visto.t < DISCREPA) return { red: false };
    } else escribir("varios", "discrepa:" + ruta, undefined);
    const { r, cabe } = await componer(c, ruta, x, textos, vieja);
    refrescarManifiesto(c, textos).catch(() => {});
    if (!cabe) { // sin sitio: la próxima vez, de la red; lo guardado de antes ya no vale y se quedaría para siempre
      recetas.delete(ruta); await escribir("recetas", ruta, undefined);
      return { red: true, v: r.v, t: r.t, lleno: true };
    }
    // Lo que la página abierta haya pedido mientras tanto no se pierde
    const ahora = recetas.get(ruta);
    if (ahora && ahora.v === r.v) for (const [k, h] of Object.entries(ahora.h)) if (!r.h[k] && (!textos || textos.f[k] === h)) { r.h[k] = h; r.r[k] = ahora.r[k]; }
    await ponerReceta(r);
    await soltarAntigua(c, ruta, r);
    if (!vieja || vieja.m !== r.m) programarLimpieza();
    return { red: true, v: r.v, t: r.t };
  } catch (error) {
    if (error instanceof ClaveCambiada) return { red: true, v: "clave", t: Date.now() };
    return { red: false };
  }
}
// Con receta, la copia de antes de esta página (su HTML y sus datos) sobra; el estilo y el código los usan otras sin receta aún
async function soltarAntigua(c, ruta, r) {
  if (!await caches.has(CACHE)) return;
  const antes = await caches.open(CACHE);
  for (const x of [ruta, ...r.vis.map(k => r.r[k])]) for (const p of ["gz:", ""]) await antes.delete(BASE + "d/" + await identificador(c, p + x));
}
let limpieza = 0;
function programarLimpieza() { if (Date.now() - limpieza > 60000) { limpieza = Date.now(); setTimeout(() => limpiarVersiones().catch(() => {}), 4000); } }
async function limpiarVersiones() {
  const usadas = new Set(), poner = r => { for (const [id, h] of Object.entries((r && r.h) || {})) usadas.add(caja(id, h)); };
  for (const [, r] of await todo("recetas")) poner(r);
  for (const r of recetas.values()) poner(r);
  for (const [id, x] of await todo("clientes")) { if (Date.now() - x.t < 60000 || await self.clients.get(id)) poner(x.receta); else { clientes.delete(id); await escribir("clientes", id, undefined); } }
  for (const [id, h] of await todo("ultimo")) usadas.add(caja(id, h));
  for (const [id, h] of ultimaHuella) usadas.add(caja(id, h));
  const c = await obtenerClaves();
  if (c) { const id = await corto(c, TEXTOS); for (const h of (await leer("varios", "textos")) || []) usadas.add(caja(id, h)); }
  const guardada = await caches.open(CACHE_T);
  for (const k of await guardada.keys()) if (!usadas.has(new URL(k.url).pathname)) await guardada.delete(k);
}

/* ---------- La copia de antes (hasta el 2026-12-23) ---------- */
async function deAntes(c, ruta) {
  if (!await caches.has(CACHE)) return null;
  const guardada = await caches.open(CACHE);
  for (const forma of self.DecompressionStream ? ["gz", "plano"] : ["plano"]) {
    const r = await guardada.match(BASE + "d/" + await identificador(c, (forma === "gz" ? "gz:" : "") + ruta));
    if (r) try { return await abrirBytes(c, ruta, await r.arrayBuffer(), forma); } catch { /* la otra */ }
  }
  return null;
}

/* ---------- Abrir una página ---------- */
// Con qué receta se abrió cada ventana: aunque la página se ponga al día por detrás, la abierta sigue con lo suyo
async function apuntarCliente(id, receta) {
  if (!id) return;
  clientes.set(id, receta); await escribir("clientes", id, { receta, t: Date.now() });
}
async function recetaDe(id) {
  if (!id) return null;
  if (!clientes.has(id)) {
    const x = await leer("clientes", id), ventana = x ? null : await self.clients.get(id);
    let r = x && x.receta;
    // El navegador no dijo qué ventana abría: la receta de su dirección
    if (!r && ventana && ventana.url.includes(BASE + "s/")) r = await leerReceta(decodeURIComponent(new URL(ventana.url).pathname.slice((BASE + "s/").length)).replace(/(^|\/)$/, "$1index.html"));
    const viva = r && !r.antes && await leerReceta(r.ruta);
    if (r) clientes.set(id, viva && viva.v === r.v ? viva : r);
  }
  return clientes.get(id) || null;
}
async function primera(c, ruta) {
  const [x, listos] = await Promise.all([bajar(c, ruta), pedirTextos(c).catch(() => null)]);
  if (!x) return null;
  const id = await corto(c, ruta);
  let textos = listos;
  if (textos && textos.f[id] !== x.h) textos = await pedirTextos(c, true).catch(() => null);
  let hecho;
  try { hecho = await componer(c, ruta, x, textos, null, true); }
  catch (error) { if (!(error instanceof Mezcla)) throw error; hecho = await componer(c, ruta, x, null, null, true); } // a medio publicar: todo de la red
  if (hecho.cabe) await ponerReceta(hecho.r);
  return { datos: x.datos, r: hecho.r };
}
async function navegar(ev, c, ruta) {
  const receta = await leerReceta(ruta), id = await corto(c, ruta), cliente = ev.resultingClientId;
  const guardada = receta && await deCaja(c, ruta, id, receta.h[id]);
  const abrir = async (datos, r) => {
    if (r.auto) { delete r.auto; if (recetas.get(ruta) === r) escribir("recetas", ruta, r); }
    await apuntarCliente(cliente, r); return entregar(conVersion(datos, r), ruta, "html");
  };
  if (guardada && await entera(receta)) { ev.waitUntil(alDia(ruta)); return abrir(guardada, receta); }
  const antes = guardada ? null : await deAntes(c, ruta);
  const red = primera(c, ruta).then(x => x || { nada: true }, error => ({ error }));
  ev.waitUntil(red.then(x => x.r && espera(1500).then(() => alDia(ruta)))); // y el resto de la receta, cuando ya ha pedido lo suyo
  const copia = guardada || antes;
  const x = await (copia ? Promise.race([red, espera(navigator.onLine ? ESPERA_RED : 0).then(() => null)]) : red);
  if (x && x.datos) return abrir(x.datos, x.r);
  if (x && x.error instanceof ClaveCambiada) return null;
  if (copia && !(x && x.nada)) {
    if (guardada) return abrir(guardada, receta);
    const r = { ruta, antes: true, h: { [id]: await huella(antes) }, r: {}, deps: [], vis: [], t: 0 };
    for (const d of dependencias(antes, ruta)) if (d.vis) { const k = await corto(c, d.ruta), y = await deAntes(c, d.ruta); r.vis.push(k); if (y) r.h[k] = await huella(y); }
    r.vis.sort(); r.v = version(id, r); r.h = {};
    return abrir(antes, r);
  }
  if (x && x.nada) return await claveVale(c) ? pagina("No encontrada", "Esta página no existe en la Academia (quizá cambió de sitio al actualizarla).", 404) : null;
  return pagina("Sin conexión", "Esta página aún no está guardada en el dispositivo. Las que ya has abierto se ven también sin conexión; esta se abrirá sola en cuanto vuelva la conexión.", 503);
}
// La página sabe qué versión enseña y de cuándo es (`plataforma.js` pregunta con ella)
function conVersion(datos, r) {
  const cola = texto.encode(`<script>self.ACAD_PAG=${JSON.stringify({ v: r.v, t: r.t, r: r.ruta })}</script>`);
  const todo = new Uint8Array(datos.byteLength + cola.length);
  todo.set(new Uint8Array(datos)); todo.set(cola, datos.byteLength);
  return todo;
}

/* ---------- Un texto que pide una página abierta ---------- */
async function recurso(c, ruta, receta) {
  const id = await corto(c, ruta);
  if (receta && receta.antes) {
    const d = await deAntes(c, ruta);
    if (d) return d;
  } else if (receta) {
    const toca = receta.h[id] || ((await textosDe(c, receta.m)) || {})[id];
    const d = await deCaja(c, ruta, id, toca);
    if (d) { anotar(receta, id, ruta, toca); return d; }
    /* No está guardado: de la red. Si ya es de otra publicación se da igual (la página abierta es la de antes y le falta),
       pero no entra en su receta. Código o estilo viejos con una página nueva, nunca: antes sin ellos. Un dato que se pide
       aparte (el buscador) sí puede ser el último guardado cuando no hay red */
    try {
      const x = await bajar(c, ruta);
      if (x) { if (x.guardado && (!toca || toca === x.h)) anotar(receta, id, ruta, x.h); return x.datos; }
      return null;
    } catch (error) { if (toca && (!ruta.endsWith(".json") || receta.deps.includes(id))) throw error; }
  }
  // Una ventana abierta con el service worker anterior, o algo que no lleva versión: la red y, si tarda, lo último guardado
  const guardado = await deCaja(c, ruta, id, await ultima(id)) || await deAntes(c, ruta);
  const red = bajar(c, ruta);
  if (!guardado) { const x = await red; return x && x.datos; }
  red.catch(() => {});
  const x = await Promise.race([red.catch(() => undefined), espera(navigator.onLine ? ESPERA_RED * 2 : 0)]);
  return x ? x.datos : x === null ? null : guardado;
}

/* ---------- Imágenes ---------- */
let manif = null, manifHora = 0, manifPromesa = null;
// El manifiesto de R2: el guardado, al momento; el nuevo, solo si ha cambiado (`__textos__.json` lo dice) o falta una imagen
async function manifiesto(c) {
  if (manif) return manif;
  const id = await corto(c, MANIFIESTO), d = await deCaja(c, MANIFIESTO, id, await ultima(id)) || await deAntes(c, MANIFIESTO);
  if (d && !manif) manif = JSON.parse(aTexto.decode(d));
  return manif || refrescarManifiesto(c);
}
function refrescarManifiesto(c, textos) {
  return manifPromesa ||= (async () => {
    try {
      const id = await corto(c, MANIFIESTO);
      if (textos && textos.f[id] && textos.f[id] === await ultima(id) && await hay(id, textos.f[id])) return manif;
      /* Un fallo al pedirlo (un corte de un segundo en el móvil) no se guarda: antes dejaba un manifiesto vacío durante
         un minuto y todas las imágenes de la página salían rotas (2026-12-13). Dos intentos y, si no, el último bueno */
      let bueno = false;
      for (let intento = 0; intento < 2 && !bueno; intento++) {
        try {
          if (intento) await espera(700);
          const x = await bajar(c, MANIFIESTO);
          if (x) manif = JSON.parse(aTexto.decode(x.datos));
          bueno = true;
        } catch { /* se reintenta */ }
      }
      manifHora = bueno ? Date.now() : 0;
      return manif || { o: {} };
    } finally { manifPromesa = null; }
  })();
}
async function objeto(c, ruta) {
  const ident = await identificador(c, ruta);
  let m = await manifiesto(c);
  // Una imagen recién publicada que no está en el manifiesto guardado: se pide otra vez antes de darla por perdida
  if (!(m.url && m.o[ident]) && Date.now() - manifHora > 3000) m = await refrescarManifiesto(c) || m;
  return m.url && m.o[ident] ? m.url + "/" + m.o[ident] : "";
}

/* Servidor de imágenes caído o bloqueado (los operadores españoles bloquean direcciones de Cloudflare en los partidos de
   LaLiga, 2026-12-13). Si en 6 s no contesta a nadie, la página lo dice en UNA línea, cada foto deja un hueco discreto y,
   cuando vuelve, se piden solas (2026-12-23: antes el hueco vacío duraba más de un minuto) */
const fotos = { bien: 0, mal: 0, una: "", estado: "", rotas: new Set() };
async function decir(mensaje) { for (const v of await self.clients.matchAll({ type: "window" })) v.postMessage(mensaje); }
async function fotosMal(direccion) {
  fotos.una = direccion;
  if (fotos.mal || !navigator.onLine) { if (fotos.mal) fotos.mal = Date.now(); return; }
  fotos.mal = Date.now();
  // ¿Solo las fotos o toda la conexión? Se mira si la web contesta
  if (Date.now() - propiaBien > 8000) try { if ((await pedir(BASE + "robots.txt", { cache: "no-store", plazo: 3000 })).ok) propiaBien = Date.now(); } catch { /* tampoco */ }
  if (!fotos.mal) return;
  fotos.estado = Date.now() - propiaBien < 12000 ? "bloqueadas" : "lentas";
  decir({ tipo: "imagenes", estado: fotos.estado });
}
function fotosBien() {
  fotos.bien = Date.now();
  if (!fotos.mal) return;
  fotos.mal = 0; decir({ tipo: "imagenes", estado: "vuelven", rutas: [...fotos.rotas] }); fotos.rotas.clear();
}
async function probarFotos() {
  if (!fotos.mal) return { bien: true, rutas: [...fotos.rotas] };
  try { const r = await pedir(fotos.una, { mode: "cors", credentials: "omit", cache: "no-store", plazo: 6000 }); if (r.ok) fotosBien(); } catch { /* aún no */ }
  if (fotos.mal) fotos.mal = Date.now();
  return { bien: !fotos.mal, estado: fotos.estado };
}
const pidiendo = new Map();
// Un objeto de R2 no cambia nunca (su nombre sale del contenido): la caché primero
async function traerR2(direccion) {
  const guardada = await (await caches.open(CACHE_R2)).match(direccion);
  if (guardada) return guardada;
  if (fotos.mal && Date.now() - fotos.mal < 60000) throw new Error("imágenes bloqueadas");
  if (!pidiendo.has(direccion)) pidiendo.set(direccion, bajarR2(direccion).finally(() => pidiendo.delete(direccion)));
  const pedida = pidiendo.get(direccion), inicio = Date.now();
  let lista = false;
  const vigia = (async () => {
    while (!lista) { await espera(500); if (!lista && Date.now() - Math.max(inicio, fotos.bien) > SIN_FOTOS) throw new Error("no contesta"); }
  })();
  vigia.catch(() => {});
  try { return (await Promise.race([pedida, vigia])).clone(); }
  catch (error) { pedida.catch(() => {}); await fotosMal(direccion); throw error; }
  finally { lista = true; }
}
async function bajarR2(direccion, esperar) {
  // Tres intentos antes de darla por perdida: en git ya no están las imágenes, así que rendirse es dejarla rota
  let ultimo;
  for (let intento = 0; intento < 3; intento++) {
    try {
      if (intento) await espera(500 * intento);
      const r = await pedir(direccion, { mode: "cors", credentials: "omit" });
      if (!r.ok) throw new Error("R2 " + r.status);
      fotosBien();
      const copia = r.clone();
      const guardada = caches.open(CACHE_R2).then(k => k.put(direccion, copia));
      if (esperar) await guardada; else guardada.catch(() => {}); // sin sitio en el dispositivo: se sirve igual
      return r;
    } catch (error) { ultimo = error; if (!navigator.onLine) break; }
  }
  throw ultimo;
}

const IMAGENES = new Set(["webp", "jpg", "jpeg", "png", "gif", "avif"]);
// Un hueco discreto, sin letra (la explicación, una sola vez, la da la página). Sin medidas propias: conserva el sitio de la foto
function imagenBloqueada() {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%"><rect width="100%" height="100%" fill="#7d8596" fill-opacity=".2"/>
<svg x="50%" y="50%" overflow="visible"><path transform="translate(-18 -18) scale(1.5)" d="M4 4.5h16v15H4zM4 16l4.5-4.5 4 4 2.5-2.5 5 5M15 9h.01" fill="none" stroke="#7d8596" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg></svg>`;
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
  const imagenes = await caches.open(CACHE_R2);
  for (const camino of rutas) {
    const ruta = camino.startsWith(BASE + "s/") ? camino.slice((BASE + "s/").length) : camino;
    if (BINARIOS.has((ruta.split(".").pop() || "").toLowerCase())) {
      const enR2 = await objeto(c, ruta);
      if (tipo === "soltar") { if (enR2) await imagenes.delete(enR2); }
      else if (!(enR2 && await imagenes.match(enR2))) faltan.push(camino);
      continue;
    }
    if (tipo === "soltar") continue; // los textos son poco y los usan otras páginas
    const id = await corto(c, ruta), receta = ruta.endsWith(".html") ? await leerReceta(ruta) : null;
    if (!(receta ? await entera(receta) : await hay(id, await ultima(id)) && !ruta.endsWith(".html")) && !await deAntes(c, ruta)) faltan.push(camino);
  }
  return faltan;
}

/* ---------- Lo que se está pintando, guardado solo (2026-12-23) ----------
   `lista` sale de `recursos/sin-red.json` ([{id, paginas, fotos}], lo escribe `sin_red_web.py`): solo los proyectos en curso.
   Al terminar uno deja de venir y sus fotos se borran, salvo las que use otro o las guardadas a mano (`manual`) */
let guardando = null;
function guardarProyectos(lista, manual, soloQuitar) { return guardando ||= guardarProyectosYa(lista, manual, soloQuitar).finally(() => { guardando = null; }); }
async function guardarProyectosYa(lista, manual, soloQuitar) {
  const c = await obtenerClaves();
  if (!c) return { completo: false };
  const antes = (await leer("varios", "guardados")) || {};
  if (soloQuitar) lista = lista.filter(p => antes[p.id]);
  if (soloQuitar && lista.length === Object.keys(antes).length) return { completo: false };
  const ahora = {}, usan = new Set();
  for (const p of lista) {
    const oids = [];
    for (const f of p.fotos) { const o = await objeto(c, f); if (o) oids.push(o); }
    ahora[p.id] = { t: (antes[p.id] || {}).t || 0, oids, paginas: p.paginas, fotos: p.fotos };
    oids.forEach(o => usan.add(o));
  }
  for (const camino of manual) { const r = camino.slice((BASE + "s/").length); if (BINARIOS.has((r.split(".").pop() || "").toLowerCase())) { const o = await objeto(c, r); if (o) usan.add(o); } }
  const imagenes = await caches.open(CACHE_R2);
  for (const p of Object.values(antes)) for (const o of p.oids) if (!usan.has(o)) await imagenes.delete(o);
  await escribir("varios", "guardados", ahora);
  if (soloQuitar) return { completo: false };
  let completo = true;
  for (const p of lista) {
    for (const ruta of p.paginas) if (!(await alDia(ruta)).red) completo = false;
    const cola = [...ahora[p.id].oids];
    const uno = async () => { for (let o; (o = cola.shift());) {
      if (await imagenes.match(o)) continue;
      const red = navigator.connection;
      if (red && red.type === "cellular") { completo = false; return; } // ha salido de casa a mitad
      try { await bajarR2(o, true); } catch { completo = false; return; }
    } };
    await Promise.all([uno(), uno(), uno()]);
    if (completo) { completo = !(await repasar("faltan", [...p.paginas, ...p.fotos])).length; }
    if (completo) ahora[p.id].t = Date.now();
    await escribir("varios", "guardados", ahora);
  }
  return { completo };
}
async function estadoGuardado(id) {
  const p = ((await leer("varios", "guardados")) || {})[id];
  if (!p || !p.t) return { completo: false };
  return { completo: !(await repasar("faltan", [...p.paginas, ...p.fotos])).length, t: p.t };
}

/* ---------- Toda la web escrita, guardada sola con wifi (2026-12-24) ----------
   `recursos/sin-red-todo.json` ({mb, paginas, sueltos}, lo escribe `sin_red_web.py`) dice todas las páginas y los textos que se
   piden aparte (el buscador, las reglas). Cada página queda con su receta, como si se hubiera abierto; lo que ya está guardado y
   no ha cambiado no se vuelve a pedir, así que tras una publicación solo baja lo nuevo. Las recetas hechas aquí llevan `auto`
   hasta que la página se abre: «Quitarla» borra solo esas. Las fotos no entran */
const LISTA_TODO = "recursos/sin-red-todo.json";
let guardandoTodo = null;
function guardarTodo() { return guardandoTodo ||= guardarTodoYa().finally(() => { guardandoTodo = null; }); }
async function guardarTodoYa() {
  const c = await obtenerClaves();
  if (!c) return { completo: false };
  let textos, lista;
  try {
    textos = await pedirTextos(c, true);
    const x = textos && await bajar(c, LISTA_TODO);
    if (!x) return { completo: false, falta: true }; // una web publicada antes de esto
    if (textos.f[await corto(c, LISTA_TODO)] !== x.h) return { completo: false, falta: true }; // la publicación aún está llegando
    lista = JSON.parse(aTexto.decode(x.datos));
  } catch { return { completo: false }; }
  const antes = (await leer("varios", "todo")) || {};
  if (antes.t && antes.m === textos.h) return { completo: true, t: antes.t, mb: antes.mb };
  const tengo = new Map();
  const esta = (id, h) => { const k = id + "/" + h; if (!tengo.has(k)) tengo.set(k, hay(id, h)); return tengo.get(k); };
  const seguir = () => navigator.onLine && (navigator.connection || {}).type !== "cellular"; // ha salido de casa a mitad
  let completo = true, lleno = false;
  const sueltos = new Set(antes.s || []); // los bajados aquí: «Quitarla» los suelta
  async function pagina_(ruta) {
    const id = await corto(c, ruta), toca = textos.f[id];
    if (!toca) return; // ya no se publica
    const vieja = await leerReceta(ruta);
    if (vieja && !vieja.antes && vieja.h[id] === toca && (await Promise.all(vieja.deps.map(async k => textos.f[k] === vieja.h[k] && await esta(k, vieja.h[k])))).every(Boolean)) {
      if (vieja.m === textos.h) return;
      // Sigue igual en esta publicación: misma versión, comprobada hoy. Objeto nuevo: una ventana abierta conserva el suyo
      const r = { ...vieja, h: {}, r: {}, m: textos.h, t: Date.now() };
      for (const [k, h] of Object.entries(vieja.h)) if (textos.f[k] === h) { r.h[k] = h; r.r[k] = vieja.r[k]; }
      await ponerReceta(r);
      return;
    }
    const d = await esta(id, toca) ? await deCaja(c, ruta, id, toca) : null;
    const x = d ? { datos: d, h: toca, guardado: true } : await bajar(c, ruta);
    if (!x || x.h !== toca) { completo = false; return; }
    const { r, cabe } = await componer(c, ruta, x, textos, vieja);
    if (!cabe) { lleno = true; return; }
    if (!vieja || vieja.auto) r.auto = true;
    await ponerReceta(r);
    await soltarAntigua(c, ruta, r);
  }
  async function suelto(ruta) {
    const id = await corto(c, ruta), toca = textos.f[id];
    if (!toca || await esta(id, toca)) return;
    const x = await bajar(c, ruta);
    if (!x || x.h !== toca) completo = false; else if (!x.guardado) lleno = true; else sueltos.add(id);
  }
  const cola = [...(lista.paginas || []).map(r => [pagina_, r]), ...(lista.sueltos || []).map(r => [suelto, r])];
  const uno = async () => { for (let x; (x = cola.shift());) {
    if (lleno || !seguir()) { completo = false; return; }
    try { await x[0](x[1]); } catch { completo = false; if (!seguir()) return; }
  } };
  await Promise.all([uno(), uno(), uno(), uno()]);
  if (lleno) completo = false;
  const t = completo ? Date.now() : 0;
  await escribir("varios", "todo", { m: completo ? textos.h : "", t: t || antes.t || 0, mb: lista.mb, n: (lista.paginas || []).length, s: [...sueltos] });
  programarLimpieza();
  return { completo, t, mb: lista.mb, lleno };
}
// {completo: se guardó entera alguna vez; alDia: y es la de la última publicación que este dispositivo conoce}
async function estadoTodo() {
  const e = await leer("varios", "todo");
  if (!e || !e.t) return { completo: false, alDia: false };
  const ultimo = textosUltimo ? textosUltimo.h : ((await leer("varios", "textos")) || [])[0];
  return { completo: true, alDia: e.m === ultimo, t: e.t, mb: e.mb };
}
async function quitarTodo() {
  for (const [ruta, r] of await todo("recetas")) if (r && r.auto) {
    recetas.delete(ruta); await escribir("recetas", ruta, undefined);
    for (const k of [r.deps[0], ...r.vis]) { ultimaHuella.delete(k); await escribir("ultimo", k, undefined); }
  }
  for (const k of ((await leer("varios", "todo")) || {}).s || []) { ultimaHuella.delete(k); await escribir("ultimo", k, undefined); }
  await escribir("varios", "todo", undefined);
  await limpiarVersiones();
  return { completo: false };
}

/* ---------- Entregar ---------- */
async function servir(ev, peticion, url) {
  let ruta = decodeURIComponent(url.pathname.slice((BASE + "s/").length));
  const abre = peticion.mode === "navigate";
  if (ruta === "" || ruta.endsWith("/")) ruta += "index.html";
  else if (!/\.[a-z0-9]+$/i.test(ruta.split("/").pop())) ruta += "/index.html";
  // Los códices pasaron de Reglas a Ejércitos (2026-12-16): un enlace guardado sigue llevando a su ficha
  const codice = ruta.match(/^biblioteca\/reglas\/([^/]+\/.+)$/);
  if (codice && abre) return Response.redirect(BASE + "s/biblioteca/ejercitos/codices/" + codice[1] + url.search, 302);
  const c = await obtenerClaves();
  const sinClave = () => abre ? Response.redirect(BASE + "?volver=" + encodeURIComponent(url.pathname + url.search), 302) : new Response("", { status: 401 });
  if (!c) return sinClave();
  const ext = (ruta.split(".").pop() || "").toLowerCase();
  if (BINARIOS.has(ext)) return binario(c, peticion, url, ruta, ext);
  try {
    if (abre && ext === "html") return await navegar(ev, c, ruta) || sinClave();
    let datos;
    if (ext === "html") { // una página pedida sin abrirla (para guardarla): se guarda entera, con lo que necesita
      await alDia(ruta);
      const r = await leerReceta(ruta), id = await corto(c, ruta);
      datos = await deCaja(c, ruta, id, r ? r.h[id] : await ultima(id)) || await deAntes(c, ruta);
      if (!datos) { const x = await bajar(c, ruta); datos = x && x.datos; }
    } else datos = await recurso(c, ruta, abre ? null : await recetaDe(ev.clientId));
    if (datos) return entregar(datos, ruta, ext);
    return pagina("No encontrada", "Esta página no existe en la Academia (quizá cambió de sitio al actualizarla).", 404);
  } catch (error) {
    if (error instanceof ClaveCambiada) return sinClave();
    return pagina("Sin conexión", "Esto aún no está guardado en el dispositivo.", 503);
  }
}
async function binario(c, peticion, url, ruta, ext) {
  let fallo = false;
  const direccion = await objeto(c, ruta).catch(() => "");
  if (direccion) {
    try { return entregar(await descifrar(c, ruta, await (await traerR2(direccion)).arrayBuffer()), ruta, ext); } catch { fallo = true; /* R2 no responde */ }
  }
  // Las imágenes no están en git: solo lo que el manifiesto no conoce se busca allí
  if (!fallo) try {
    const r = await pedir(BASE + "d/" + await identificador(c, ruta), { cache: "no-cache" });
    if (r.ok) return entregar(await descifrar(c, ruta, await r.arrayBuffer()), ruta, ext);
    if (r.status === 404 && manif && manif.url && !manif.o[await identificador(c, ruta)]) return pagina("No encontrada", "Esto no existe en la Academia.", 404);
    fallo = true;
  } catch { fallo = true; }
  if (IMAGENES.has(ext) && peticion.destination === "image") { fotos.rotas.add(url.pathname); return imagenBloqueada(); }
  return pagina("Sin conexión", "Esta imagen aún no está guardada en el dispositivo.", 503);
}

function entregar(datos, ruta, ext) {
  const cabeceras = { "Content-Type": TIPOS[ext] || "application/octet-stream", "Cache-Control": "no-store", "X-Robots-Tag": "noindex" };
  if (ext === "pdf") cabeceras["Content-Disposition"] = `inline; filename="${ruta.split("/").slice(-2).join("-")}"`;
  return new Response(datos, { status: 200, headers: cabeceras });
}
