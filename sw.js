// Family portal service worker: decrypts the published snapshot in the browser and answers the
// app's requests. Read-only: any write request is refused. Nothing decrypted is cached on disk.
const DB = 'adi-family', STORE = 'k'
let state = null // { key, manifest, site }
let lastCheck = 0

const idb = (mode, fn) => new Promise((res, rej) => {
  const o = indexedDB.open(DB, 1)
  o.onupgradeneeded = () => o.result.createObjectStore(STORE)
  o.onerror = () => rej(o.error)
  o.onsuccess = () => {
    const tx = o.result.transaction(STORE, mode)
    const r = fn(tx.objectStore(STORE))
    tx.oncomplete = () => res(r && r.result)
    tx.onerror = () => rej(tx.error)
  }
})

async function decrypt(key, name) {
  const res = await fetch(`/b/${name}.bin`, { cache: 'no-store' })
  if (!res.ok) throw new Error('missing ' + name)
  const buf = new Uint8Array(await res.arrayBuffer())
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12))
  return new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer()
}

async function openWith(key) {
  const site = await (await fetch('/site.json', { cache: 'no-store' })).json()
  const manifest = JSON.parse(new TextDecoder().decode(await decrypt(key, site.m)))
  return { key, manifest, site: site.m }
}

const importKey = (raw) => crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt'])

async function ensure() {
  if (state) {
    // a new publish replaces site.json; reload the manifest when it changed (checked at most once a minute)
    if (Date.now() - lastCheck > 60e3) {
      lastCheck = Date.now()
      try {
        const site = await (await fetch('/site.json', { cache: 'no-store' })).json()
        if (site.m !== state.site) state = await openWith(state.key)
      } catch { /* offline or password changed: keep current */ }
    }
    return state
  }
  const saved = await idb('readonly', (s) => s.get('key')).catch(() => null)
  if (!saved || saved.until < Date.now()) return null
  try { state = await openWith(saved.raw ? await importKey(saved.raw) : saved.key) } catch { state = null }
  return state
}

async function lock() {
  state = null
  await idb('readwrite', (s) => s.delete('key')).catch(() => {})
}

self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()))

self.addEventListener('message', (e) => {
  const port = e.ports[0]
  const d = e.data || {}
  if (d.type === 'status') ensure().then((s) => port.postMessage({ unlocked: !!s }), () => port.postMessage({ unlocked: false }))
  if (d.type === 'unlock') {
    (async () => {
      let s
      try {
        s = await openWith(await importKey(d.raw))
      } catch (x) {
        // AES-GCM authentication failure = wrong password; anything else is a loading problem
        return port.postMessage({ ok: false, reason: x && x.name === 'OperationError' ? 'password' : 'load', detail: String((x && x.message) || x) })
      }
      state = s
      const until = Date.now() + (d.remember ? 30 * 86400e3 : 12 * 3600e3)
      // raw bytes (not a CryptoKey) - storable in IndexedDB on every browser, including iOS Safari
      await idb('readwrite', (st) => st.put({ raw: d.raw, until }, 'key')).catch(() => {})
      port.postMessage({ ok: true })
    })()
  }
})

const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })

function filterDocs(list, q) {
  const p = new URLSearchParams(q)
  const has = (v, s) => String(v || '').toLowerCase().includes(String(s).toLowerCase())
  return list.filter((d) =>
    (!p.get('category') || d.category === p.get('category')) &&
    (!p.get('tag') || (d.tags || []).includes(p.get('tag'))) &&
    (!p.get('date_from') || (d.doc_date || '') >= p.get('date_from')) &&
    (!p.get('date_to') || (d.doc_date || '') <= p.get('date_to')) &&
    (!p.get('q') || has(d.name, p.get('q')) || has(d.notes, p.get('q')) || has((d.tags || []).join(' '), p.get('q'))))
}

async function serve(req) {
  const url = new URL(req.url)
  const path = url.pathname
  const isApi = path.startsWith('/api/')
  if (isApi && req.method !== 'GET') {
    if (path === '/api/auth/logout') { await lock(); return json({ ok: true }) }
    return json({ detail: 'זוהי גרסת צפייה בלבד – לא ניתן לבצע שינויים.' }, 403)
  }
  const s = await ensure()
  if (!s) {
    if (req.mode === 'navigate') return fetch('/index.html')
    return json({ detail: 'locked' }, 401)
  }
  const files = s.manifest.files
  let key = req.mode === 'navigate' ? '/__app.html' : path + (path === '/api/documents' ? '' : url.search)
  if (/^\/api\/records\/[^/]+\/[^/]+\/history$/.test(path)) return json([])
  const entry = files[key] || files[path]
  if (!entry) return isApi ? json({ detail: 'המידע הזה אינו כלול בגרסת המשפחה.' }, 404) : fetch(req)
  let body = await decrypt(s.key, entry.b)
  if (path === '/api/documents' && url.search) body = new TextEncoder().encode(JSON.stringify(filterDocs(JSON.parse(new TextDecoder().decode(body)), url.search)))
  return new Response(body, { headers: { 'Content-Type': entry.t, 'Cache-Control': 'no-store', ...(entry.h || {}) } })
}

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url)
  if (url.origin !== self.location.origin) return
  const p = url.pathname
  if (e.request.mode === 'navigate' || p.startsWith('/api/') || p.startsWith('/assets/')) e.respondWith(serve(e.request))
})
