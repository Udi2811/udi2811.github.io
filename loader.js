// Family portal loader: derives the key from the password, hands the raw key bytes to the service
// worker (CryptoKey objects can't be posted to a service worker on iOS Safari), then reloads into the app.
const $ = (id) => document.getElementById(id)
const err = (m) => { $('err').textContent = m }

const ua = navigator.userAgent
const IOS = /iPhone|iPad|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)
const IN_APP = /FBAN|FBAV|Instagram|WhatsApp|Line\/|GSA\/|Gmail|Outlook|Telegram|; wv\)/i.test(ua)
const MSG_UNSUPPORTED = IOS
  ? (IN_APP
    ? 'הקישור נפתח בתוך אפליקציה (וואטסאפ/מייל). לחצו על ⋯ או על סמל השיתוף ובחרו "פתח ב-Safari".'
    : 'יש לפתוח ב-Safari רגיל (לא בגלישה פרטית), בגרסת iOS 16.4 ומעלה (הגדרות › כללי › עדכון תוכנה).')
  : (IN_APP ? 'פתחו את הקישור בדפדפן Chrome (⋮ › "פתח ב-Chrome").' : 'הדפדפן אינו נתמך. נסו Chrome / Safari עדכני (לא בגלישה פרטית).')

const supported = 'serviceWorker' in navigator && window.isSecureContext && !!(window.crypto && crypto.subtle) &&
  typeof DecompressionStream !== 'undefined' && typeof indexedDB !== 'undefined'

async function worker() {
  await navigator.serviceWorker.register('/sw.js', { scope: '/' })
  const reg = await navigator.serviceWorker.ready
  return navigator.serviceWorker.controller || reg.active
}

const timeout = (ms) => new Promise((res) => setTimeout(() => res(null), ms))
const ready = supported ? Promise.race([worker().catch(() => null), timeout(12000)]) : Promise.resolve(null)

const ask = async (msg, transfer = []) => {
  const w = await ready
  if (!w) throw new Error('no service worker')
  return new Promise((res, rej) => {
    const ch = new MessageChannel()
    const t = setTimeout(() => rej(new Error('timeout')), 90000)
    ch.port1.onmessage = (e) => { clearTimeout(t); res(e.data) }
    w.postMessage(msg, [ch.port2, ...transfer])
  })
}

$('f').addEventListener('submit', async (e) => {
  e.preventDefault()
  $('go').disabled = true
  err('בודק… (עשוי לקחת כמה שניות)')
  try {
    if (!(await ready)) { err(MSG_UNSUPPORTED); $('go').disabled = false; return }
    const site = await (await fetch('/site.json', { cache: 'no-store' })).json()
    const salt = Uint8Array.from(atob(site.salt), (c) => c.charCodeAt(0))
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode($('pw').value.trim()), 'PBKDF2', false, ['deriveBits'])
    const raw = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: site.iter, hash: 'SHA-256' }, base, 256)
    const r = await ask({ type: 'unlock', raw, remember: $('remember').checked })
    if (r.ok) { sessionStorage.removeItem('adi-r'); location.reload(); return }
    err(r.reason === 'password' ? 'סיסמה שגויה' : `שגיאה בטעינה: ${r.detail || ''} – רעננו ונסו שוב.`)
  } catch (x) {
    err(`שגיאה: ${(x && x.message) || x} – רעננו את הדף ונסו שוב.`)
  }
  $('go').disabled = false
})

ready.then(async (w) => {
  if (!w) { err(MSG_UNSUPPORTED); return }
  try {
    // one reload without a controller is allowed (Safari may only take control on the next load); never loop
    if ((await ask({ type: 'status' })).unlocked && (navigator.serviceWorker.controller || !sessionStorage.getItem('adi-r'))) {
      sessionStorage.setItem('adi-r', '1')
      location.reload()
    }
  } catch { /* stay on the form */ }
})
