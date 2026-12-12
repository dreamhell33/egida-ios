/*
 * Égida · Puente web (PWA) — reimplementa en JavaScript el puente nativo `NB` / `window.FinanceNative`
 * para que el MISMO `app.js` + assets + módulos funcionen igual en Safari/iOS sin app nativa.
 *
 * Problema clave (igual que en la versión nativa): `app.js` llama a varios métodos de forma
 * SÍNCRONA y espera el valor de retorno (NB.load(), NB.asset(path), NB.tech(), NB.lic(), ...).
 * Las APIs web (IndexedDB, Web Crypto, fetch) son asíncronas. Solución:
 *   window.EgidaBridge.init()  PRECARGA (await) estado, licencia, PIN, índice de módulos, etc.
 *   y recién entonces index.html inyecta app.js. Así los getters leen de memoria, síncronos.
 *   asset(path) usa además un XHR síncrono same-origin con caché en memoria.
 *   Las operaciones intrínsecamente asíncronas (pickZip, OCR, backup) devuelven void y luego
 *   invocan los callbacks window.egida* / window.finance* (mismas firmas que en Android).
 *
 * NOTA (base "Finance Mobile"): se conservan los nombres finance-*, FinanceNative y KINDS tal cual.
 */
(function () {
  'use strict';

  // ----------------------------------------------------------------- IndexedDB mínimo
  var DBN = 'egida', DBV = 1;
  var S_KV = 'kv', S_MOD = 'modulos', S_NOTAS = 'notas', S_IMG = 'img', S_INBOX = 'inbox', S_BIB = 'biblioteca';
  var _db = null;

  function openDB() {
    return new Promise(function (res, rej) {
      var r = indexedDB.open(DBN, DBV);
      r.onupgradeneeded = function () {
        var db = r.result;
        [S_KV, S_MOD, S_NOTAS, S_IMG, S_INBOX, S_BIB].forEach(function (s) {
          if (!db.objectStoreNames.contains(s)) db.createObjectStore(s);
        });
      };
      r.onsuccess = function () { res(r.result); };
      r.onerror = function () { rej(r.error); };
    });
  }
  function tx(store, mode) { return _db.transaction(store, mode).objectStore(store); }
  function idbGet(store, key) {
    return new Promise(function (res) { var q = tx(store, 'readonly').get(key); q.onsuccess = function () { res(q.result); }; q.onerror = function () { res(undefined); }; });
  }
  function idbSet(store, key, val) {
    return new Promise(function (res) { var q = tx(store, 'readwrite').put(val, key); q.onsuccess = function () { res(true); }; q.onerror = function () { res(false); }; });
  }
  function idbDel(store, key) {
    return new Promise(function (res) { var q = tx(store, 'readwrite').delete(key); q.onsuccess = function () { res(true); }; q.onerror = function () { res(false); }; });
  }
  function idbKeys(store) {
    return new Promise(function (res) { var q = tx(store, 'readonly').getAllKeys(); q.onsuccess = function () { res(q.result || []); }; q.onerror = function () { res([]); }; });
  }

  // ----------------------------------------------------------------- Web Crypto
  var subtle = (window.crypto && window.crypto.subtle) || null;
  function buf(s) { return new TextEncoder().encode(s); }
  function str(b) { return new TextDecoder().decode(b); }
  function b64(bytes) { var s = ''; var a = new Uint8Array(bytes); for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); }
  function unb64(s) { var bin = atob(s); var a = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; }
  function unb64url(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return unb64(s); }
  function hex(bytes) { var a = new Uint8Array(bytes), o = ''; for (var i = 0; i < a.length; i++) o += ('0' + a[i].toString(16)).slice(-2); return o; }
  async function sha256hex(s) { return hex(await subtle.digest('SHA-256', buf(s))); }

  // SHA-256 SÍNCRONO (para el gate de PIN, que app.js llama con retorno inmediato).
  // Implementación compacta y verificada (geraintluff, dominio público). Entrada: byte-string.
  var sha256 = function (ascii) {
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    var mp = Math.pow, mw = mp(2, 32), i, j, result = '', words = [], abl = ascii.length * 8;
    var h = sha256.h = sha256.h || [], k = sha256.k = sha256.k || [], pc = k.length, comp = {};
    for (var c = 2; pc < 64; c++) {
      if (!comp[c]) { for (i = 0; i < 313; i += c) comp[i] = c; h[pc] = (mp(c, .5) * mw) | 0; k[pc++] = (mp(c, 1 / 3) * mw) | 0; }
    }
    ascii += '\x80'; while (ascii.length % 64 - 56) ascii += '\x00';
    for (i = 0; i < ascii.length; i++) { j = ascii.charCodeAt(i); if (j >> 8) return; words[i >> 2] |= j << ((3 - i) % 4) * 8; }
    words[words.length] = (abl / mw) | 0; words[words.length] = abl;
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16), oldHash = h; h = h.slice(0, 8);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2], a = h[0], e = h[4];
        var t1 = h[7] + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & h[5]) ^ ((~e) & h[6])) + k[i]
          + (w[i] = (i < 16) ? w[i] : (w[i - 16] + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))) | 0);
        var t2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & h[1]) ^ (a & h[2]) ^ (h[1] & h[2]));
        h = [(t1 + t2) | 0].concat(h); h[4] = (h[4] + t1) | 0;
      }
      for (i = 0; i < 8; i++) h[i] = (h[i] + oldHash[i]) | 0;
    }
    for (i = 0; i < 8; i++) for (j = 3; j + 1; j--) { var b = (h[i] >> (j * 8)) & 255; result += ((b < 16) ? 0 : '') + b.toString(16); }
    return result;
  };
  function syncSha256hex(s) { return sha256(unescape(encodeURIComponent(s))); }

  // Clave AES-GCM del dispositivo (persistida en IDB). Equivale a la clave del Keystore en Android.
  var _aesKey = null;
  async function deviceKey() {
    if (_aesKey) return _aesKey;
    var raw = await idbGet(S_KV, 'aesKey');
    if (raw) { _aesKey = await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']); return _aesKey; }
    _aesKey = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    var exp = await subtle.exportKey('raw', _aesKey);
    await idbSet(S_KV, 'aesKey', exp);
    return _aesKey;
  }
  async function seal(text) {
    var k = await deviceKey(), iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, buf(text));
    var out = new Uint8Array(iv.length + ct.byteLength); out.set(iv, 0); out.set(new Uint8Array(ct), iv.length);
    return out.buffer;
  }
  async function unseal(bytes) {
    try { var k = await deviceKey(), a = new Uint8Array(bytes); var iv = a.slice(0, 12), ct = a.slice(12);
      return str(await subtle.decrypt({ name: 'AES-GCM', iv: iv }, k, ct)); } catch (e) { return ''; }
  }

  // DER (X9.62) → raw r||s (P1363) que exige WebCrypto para verificar ECDSA.
  function derToP1363(der) {
    var d = new Uint8Array(der), i = 0;
    if (d[i++] !== 0x30) return null; if (d[i] & 0x80) i += (d[i] & 0x7f) + 1; else i++;
    function rdInt() { if (d[i++] !== 0x02) return null; var len = d[i++]; var v = d.slice(i, i + len); i += len;
      while (v.length > 32 && v[0] === 0) v = v.slice(1); var out = new Uint8Array(32); out.set(v, 32 - v.length); return out; }
    var r = rdInt(), s = rdInt(); if (!r || !s) return null;
    var o = new Uint8Array(64); o.set(r, 0); o.set(s, 32); return o.buffer;
  }

  // ----------------------------------------------------------------- Estado en memoria (precargado)
  var _state = '', _pinHash = null, _recovQ = '', _recovCodeHash = null, _recovAnsHash = null, _lic = { valid: false, tech: false }, _ent = { ok: false, keys: {} }, _install = '';
  var _assetCache = {};

  // ----------------------------------------------------------------- asset(): XHR síncrono + caché
  function assetSync(path) {
    if (path in _assetCache) return _assetCache[path];
    var out = '';
    try {
      var x = new XMLHttpRequest();
      x.open('GET', path, false);              // síncrono (same-origin): el equivalente web del puente
      x.send(null);
      if (x.status >= 200 && x.status < 300) out = x.responseText;
    } catch (e) { out = ''; }
    _assetCache[path] = out;
    return out;
  }

  // ----------------------------------------------------------------- Licencia (ECDSA P-256)
  // Mismo formato que Android: EGI1.<B>.<S> (Base64 url-safe sin padding); payload por "|";
  // firma DER; claves en assets/license_issuers.txt (Base64 ESTÁNDAR, SPKI).  ⚠ token url-safe, claves estándar.
  async function issuerKeys() {
    var text = assetSync('license_issuers.txt'), out = [];
    var lines = text.split(/\r?\n/);
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i].trim(); if (!line || line[0] === '#') continue;
      try {
        var der = unb64(line);                 // Base64 ESTÁNDAR
        var key = await subtle.importKey('spki', der, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
        var id = hex(await subtle.digest('SHA-256', der)).slice(0, 16);
        out.push({ id: id, key: key });
      } catch (e) { /* línea inválida */ }
    }
    return out;
  }

  var PLAN = { TRIAL_30D: 'TRIAL_30D', YEAR_1: 'YEAR_1', PERPETUA: 'PERPETUA' };
  function ymd(d) { return d.getUTCFullYear() + '-' + ('0' + (d.getUTCMonth() + 1)).slice(-2) + '-' + ('0' + d.getUTCDate()).slice(-2); }
  function expires(plan, emitida) {
    if (plan === 'PERPETUA') return '9999-12-31';
    var p = emitida.split('-'); var d = new Date(Date.UTC(+p[0], +p[1] - 1, +p[2]));
    if (plan === 'TRIAL_30D') { d.setUTCDate(d.getUTCDate() + 30); return ymd(d); }
    if (plan === 'YEAR_1') { d.setUTCFullYear(d.getUTCFullYear() + 1); return ymd(d); }
    return null;
  }

  async function verifyToken(token) {
    var status = { valid: false, tech: false, id: _install };   // app.js usa st.id (código del equipo)
    if (!token) return status;
    if (token.length > 1600) return status;
    var parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== 'EGI1') return status;
    try {
      var payload = unb64url(parts[1]), sigDer = unb64url(parts[2]);
      var f = str(payload).split('|');
      if (!(f.length === 9 || f.length === 10) || f[0] !== 'EGI1' || f[1] !== 'egida') return status;
      var rec = { licId: f[2], installationId: f[3], plan: f[4], emitida: f[5], vence: f[6], issuerId: f[7], grados: f[8], colegio: f.length === 10 ? f[9] : '' };
      var raw = derToP1363(sigDer); if (!raw) return status;
      var keys = await issuerKeys(); var match = null;
      for (var i = 0; i < keys.length; i++) if (keys[i].id === rec.issuerId) { match = keys[i].key; break; }
      if (!match) { Object.assign(status, rec); return status; }
      var ok = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, match, raw, payload);
      if (!ok) { Object.assign(status, rec); return status; }
      // Enlace al equipo (en web es un id persistido, no hardware → más débil; ver README).
      if (rec.installationId !== _install) { Object.assign(status, rec); return status; }
      // Vencimiento recomputado + reloj.
      if (expires(rec.plan, rec.emitida) !== String(rec.vence).slice(0, 10)) { Object.assign(status, rec); return status; }
      var today = ymd(new Date());
      if (today >= String(rec.vence).slice(0, 10)) { Object.assign(status, rec); return status; }
      status.valid = true; Object.assign(status, rec);
    } catch (e) { /* inválido */ }
    return status;
  }

  // ----------------------------------------------------------------- Entitlement de paquetes (firmado)
  // Token EGIENT1.<B>.<S>:  B = base64url(JSON { v:1, iid, iss, lic, keys:{ packageId: claveAES-B64 } });
  //                          S = firma DER (ECDSA P-256 / SHA-256) sobre los BYTES del JSON (igual que la licencia).
  // Entrega las claves AES de los paquetes que el profesor pagó. Atado al equipo (iid) y firmado por el Técnico,
  // así que nadie lo falsifica ni lo usa en otro equipo. Tamaño libre (no es el token EGI1 de ≤1600).
  async function verifyEntitlement(token) {
    var ent = { ok: false, keys: {}, iid: '', iss: '', lic: '' };
    if (!token) return ent;
    var parts = token.split('.');
    if (parts.length !== 3 || parts[0] !== 'EGIENT1') return ent;
    try {
      var payload = unb64url(parts[1]), sigDer = unb64url(parts[2]);
      var o = JSON.parse(str(payload));
      if (o.v !== 1 || !o.keys) return ent;
      var raw = derToP1363(sigDer); if (!raw) return ent;
      var keys = await issuerKeys(), match = null;
      for (var i = 0; i < keys.length; i++) if (keys[i].id === o.iss) { match = keys[i].key; break; }
      if (!match) return ent;
      if (!(await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, match, raw, payload))) return ent;
      if (o.iid !== _install) return ent;     // atado al equipo (igual que la licencia)
      ent.ok = true; ent.keys = o.keys; ent.iid = o.iid; ent.iss = o.iss; ent.lic = o.lic || '';
    } catch (e) { /* inválido */ }
    return ent;
  }

  // ----------------------------------------------------------------- callbacks hacia app.js
  function cb() {
    var args = Array.prototype.slice.call(arguments), name = args.shift();
    setTimeout(function () { try { if (typeof window[name] === 'function') window[name].apply(window, args); } catch (e) {} }, 0);
  }
  function pick(accept, cbFile) {
    var inp = document.createElement('input'); inp.type = 'file'; if (accept) inp.accept = accept;
    inp.style.position = 'fixed'; inp.style.left = '-9999px';
    inp.onchange = function () { cbFile(inp.files && inp.files[0]); document.body.removeChild(inp); };
    document.body.appendChild(inp); inp.click();
  }

  // ================================================================= NB (el puente)
  var NB = {
    // ---- estado / núcleo ----
    load: function () { return _state; },
    save: function (json) { _state = json; seal(json).then(function (b) { idbSet(S_KV, 'state', b); }); },
    asset: function (path) { return assetSync(path); },
    bar: function (hexColor, dark) {
      var m = document.querySelector('meta[name="theme-color"]'); if (m) m.setAttribute('content', hexColor);
      document.documentElement.style.background = hexColor;
    },

    // ---- sistema / compartir ----
    dial: function (n) { location.href = 'tel:' + String(n).replace(/[^+0-9]/g, ''); },
    open: function (url) { window.open(url, '_blank', 'noopener'); },
    copy: function (t) { if (navigator.clipboard) navigator.clipboard.writeText(t); },
    share: function (t) { if (navigator.share) navigator.share({ text: t }).catch(function () {}); else if (navigator.clipboard) navigator.clipboard.writeText(t); },
    shareFile: function (name, content, text) {
      try {
        var data = content, mime = 'text/plain';
        var m = String(content).match(/^data:([^;]+);base64,(.*)$/);
        var blob = m ? new Blob([unb64(m[2])], { type: m[1] }) : new Blob([content], { type: mime });
        var file = new File([blob], name, { type: blob.type });
        if (navigator.canShare && navigator.canShare({ files: [file] })) { navigator.share({ files: [file], text: text || '' }); return; }
        var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; a.click();
      } catch (e) {}
    },

    // ---- evidencias ----
    evDir: function () { return 'EGIDA/Evidencias'; },
    evFolders: function () { return '[]'; },                      // TODO: carpetas en IDB
    evCreateFolder: function (name) { return true; },             // TODO
    evCapture: function (name) { pick('image/*', function (f) { cb('egidaEv', !!f); }); },

    // ---- biblioteca / documentos / módulos ----
    libTree: function () { return _libTree; },
    openDoc: function (path) { var u = _bibUrls[path]; if (u) { window.open(u, '_blank'); return true; } cb('egidaPdf', false); return false; },
    modFolder: function () { return '[' + _modTexts.join(',') + ']'; }, // app.js hace JSON.parse → array de módulos importados

    // ---- PIN / acceso (SHA-256 síncrono + IDB) ----
    hasPin: function () { return !!_pinHash; },
    setPin: function (pin) { _pinHash = syncSha256hex(pin); idbSet(S_KV, 'pin', _pinHash); },
    checkPin: function (pin) { return !!_pinHash && syncSha256hex(pin) === _pinHash; },
    clearPin: function () { _pinHash = null; idbDel(S_KV, 'pin'); },
    newRecovery: function () { var c = ('' + Math.floor(100000 + Math.random() * 900000)); _recovCodeHash = syncSha256hex(c); idbSet(S_KV, 'recoveryCode', _recovCodeHash); return c; },
    recoveryQuestion: function () { return _recovQ; },
    recoveryWait: function () { return 0; },
    setRecoveryAnswer: function (q, a) { _recovQ = q; _recovAnsHash = syncSha256hex(a); idbSet(S_KV, 'recoveryQ', q); idbSet(S_KV, 'recoveryA', _recovAnsHash); },
    resetPin: function (code, pin) { if (_recovCodeHash && syncSha256hex(code) === _recovCodeHash) { this.setPin(pin); return true; } return false; },
    resetPinAnswer: function (answer, pin) { if (_recovAnsHash && syncSha256hex(answer) === _recovAnsHash) { this.setPin(pin); return true; } return false; },

    // ---- licencias ----
    lic: function () { return JSON.stringify(_lic); },
    tech: function () { return !!_lic.tech; },
    activate: function (text) {
      // Acepta la LICENCIA (EGI1.) y/o el ENTITLEMENT de paquetes (EGIENT1.), separados por espacio/salto/"~".
      // Verificación ECDSA asíncrona → re-render al terminar. (TODO: verificador P-256 síncrono para respuesta inmediata.)
      var raw = String(text || '').trim();
      var toks = raw.split(/[\s~]+/).filter(Boolean), hadLic = false, hadEnt = false;
      function reRender() { try { if (window.render) window.render(); } catch (e) {} }
      for (var i = 0; i < toks.length; i++) {
        var t = toks[i];
        if (t.indexOf('EGI1.') === 0) {
          hadLic = true; idbSet(S_KV, 'license', t);
          (function (tk) { verifyToken(tk).then(function (s) { _lic = s; if (s.valid) reRender(); else if (typeof alert === 'function') alert('Licencia no válida o no corresponde a este equipo.'); }); })(t);
        } else if (t.indexOf('EGIENT1.') === 0) {
          hadEnt = true; idbSet(S_KV, 'entitlement', t);
          (function (tk) { verifyEntitlement(tk).then(function (e) { _ent = e; if (e.ok) reRender(); }); })(t);
        }
      }
      if (!hadLic && !hadEnt) {    // texto sin prefijo reconocible → intentar como licencia (compat)
        idbSet(S_KV, 'license', raw);
        verifyToken(raw).then(function (s) { _lic = s; if (s.valid) reRender(); else if (typeof alert === 'function') alert('Licencia no válida o no corresponde a este equipo.'); });
      }
      return JSON.stringify({ ok: false, msg: 'Verificando…' });
    },
    issue: function () { return '{"error":"solo Técnico — iOS es Cliente"}'; }, // iOS Cliente-only

    // ---- alarmas / calendario ----
    setAlerts: function (json) { if ('Notification' in window && Notification.permission !== 'granted') Notification.requestPermission(); /* TODO: Web Push para PWA iOS 16.4+ */ },
    calAdd: function (title, desc, dateIso) {
      var dt = String(dateIso).replace(/[-:]/g, '').replace(/\.\d+/, '');
      var ics = 'BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nDTSTART:' + dt + '\nSUMMARY:' + title + '\nDESCRIPTION:' + (desc || '') + '\nEND:VEVENT\nEND:VCALENDAR';
      this.shareFile('egida.ics', 'data:text/calendar;base64,' + btoa(unescape(encodeURIComponent(ics))), '');
    },

    // ---- imagen / escaneo / OCR ----
    pickImage: function (kind) {
      pick('image/*', function (f) {
        if (!f) { cb('financeImg', kind, false); return; }
        rescaleToJpeg(f, kind === 'logo' ? 1000 : 1800).then(function (dataUrl) {
          idbSet(S_IMG, kind, dataUrl).then(function () { _img[kind] = dataUrl; cb('financeImg', kind, true); });
        }).catch(function () { cb('financeImg', kind, false); });
      });
    },
    imgData: function (kind) { return _img[kind] || ''; },
    imgDel: function (kind) { delete _img[kind]; idbDel(S_IMG, kind); },
    shareImage: function (kind, text) { if (_img[kind]) this.shareFile(kind + '.jpg', _img[kind], text || ''); },
    scanCode: function () {
      // TODO: BarcodeDetector no está en Safari iOS → usar zxing-wasm (vendor/). Por ahora, cancela.
      if ('BarcodeDetector' in window) { pick('image/*', function (f) { detectBarcode(f); }); }
      else cb('financeCode', null);
    },
    scan: function (source) {
      // OCR: Vision/ML Kit no existen en web → Tesseract.js (vendor/). Esqueleto: toma imagen y, si hay motor, reconoce.
      pick('image/*', function (f) {
        if (window.Tesseract && f) { runOCR(f); } else { cb('financeOcr', null); }
      });
    },

    // ---- impresión ----
    btList: function () { return '[]'; },                        // Web Bluetooth no está en Safari iOS
    btPrint: function (addr, text, cols) { cb('financeBt', false, 'impresión térmica BT no disponible en iOS web'); },
    print: function (html, title) {
      var w = window.open('', '_blank');
      if (!w) return;
      w.document.write('<!DOCTYPE html><title>' + (title || 'Égida') + '</title>' + html);
      w.document.close(); w.focus(); setTimeout(function () { w.print(); }, 250);
    },

    // ---- buzón ----
    inboxState: function () { return JSON.stringify({ granted: true, count: _inbox.length }); },
    inboxAsk: function () { pick(null, function (f) { if (f) importInbox(f); }); },
    inboxList: function () { return JSON.stringify(_inbox.map(function (n) { return { name: n }; })); },
    inboxOpen: function (name) { var u = _inboxUrls[name]; if (u) window.open(u, '_blank'); },
    inboxDone: function (name) { idbDel(S_INBOX, name); _inbox = _inbox.filter(function (n) { return n !== name; }); },
    inboxDir: function () { return 'EGIDA/Inbox'; },
    inboxFind: function () { return JSON.stringify(_inbox); },
    inboxOpenPath: function (rel) { this.inboxOpen(rel); },

    // ---- planillas Excel ----
    pickSheet: function () {
      pick('.xlsx,.xls,.csv', function (f) {
        if (!f) { cb('financeFile', '', null); return; }
        var r = new FileReader();
        r.onload = function () { var b64v = String(r.result).split(',')[1] || ''; cb('financeFile', f.name, b64v); };
        r.readAsDataURL(f);
      });
    },
    notasImport: function () { cb('egidaNotas', 0); },           // TODO: parsear xlsx (SheetJS vendor/) → egidaNotas(n)
    notasList: function () { return JSON.stringify(_notas.map(function (n) { return { name: n }; })); },
    notasOpen: function (name) { var u = _notasUrls[name]; if (u) { window.open(u, '_blank'); return true; } return false; },
    notasBackup: function (name) { return true; },               // TODO: copiar en IDB
    notasDelete: function (name) { idbDel(S_NOTAS, name); _notas = _notas.filter(function (n) { return n !== name; }); return true; },

    // ---- backup cifrado ----
    exportBackup: function (password) { makeBackup(password, true); },
    autoBackup: function (password) { makeBackup(password, false); },
    importBackup: function (password) {
      pick('.ebk,application/json', function (f) {
        if (!f) { cb('financeBackup', 'import', false); return; }
        var r = new FileReader();
        r.onload = function () { restoreBackup(r.result, password); };
        r.readAsText(f);
      });
    },

    // ---- módulos / actualizaciones ----
    pickZip: function () {
      pick('.zip,.egz,application/zip,application/json', function (f) {
        if (!f) { cb('egidaZip', 0); return; }
        installPackage(f).then(function (n) { cb('egidaZip', n); }).catch(function () { cb('egidaZip', 0); });
      });
    },
    updCheck: function () {
      fetch(UPDATE_URL).then(function (r) { return r.text(); }).then(function (t) { cb('egidaUpd', 'check', t); })
        .catch(function () { cb('egidaUpd', 'check', '{}'); });
    },
    updApply: function (destino, url) {
      var abs = /^https?:/i.test(url) ? url : CONTENT_BASE + url;   // acepta url absoluta o relativa al repo
      fetch(abs).then(function (r) { return r.arrayBuffer(); }).then(function (ab) {
        return installPackage(ab).then(function (n) { cb('egidaUpd', 'apply', destino + '|' + n); });
      }).catch(function () { cb('egidaUpd', 'apply', destino + '|0'); });
    },
    // Catálogo de paquetes cifrados: baja index.json del repo (evita CORS del WebView file://). Async → callback egidaCatalog.
    catalog: function () {
      fetch(CATALOG_URL).then(function (r) { return r.text(); }).then(function (t) { cb('egidaCatalog', t); })
        .catch(function () { cb('egidaCatalog', '[]'); });
    },
    // Ids de paquete que el entitlement autoriza (sin exponer las llaves). Síncrono.
    entKeys: function () {
      try { return JSON.stringify(_ent && _ent.ok ? Object.keys(_ent.keys || {}) : []); } catch (e) { return '[]'; }
    },
    // Base del repo de contenido (igual en Android y web), para que app.js sea platform-agnostic.
    contentBase: function () { return CONTENT_BASE; }
  };

  // ----------------------------------------------------------------- helpers de módulos / imágenes / backup
  var CONTENT_BASE = 'https://raw.githubusercontent.com/dreamhell33/egida-contenido/main/';
  var UPDATE_URL = CONTENT_BASE + 'version.json';   // canal de contenido LIBRE (PIAR/MEN, .zip)
  var CATALOG_URL = CONTENT_BASE + 'index.json';    // catálogo de paquetes PAGADOS (.egz cifrados)
  // Contador de alcance (como Amire): cada "descarga" del asset `ping` de GitHub ≈ una instalación iOS.
  // El Técnico (Android) lo lee por la Releases API; iOS solo lo INCREMENTA una vez por equipo.
  var COUNTER_PING = 'https://github.com/dreamhell33/egida-contenido/releases/download/ios-counter/ping';
  var _img = {}, _notas = [], _notasUrls = {}, _inbox = [], _inboxUrls = {}, _libTree = '[]', _bibUrls = {}, _modTexts = [];

  // Reconstruye _modTexts + caché de módulos importados desde IDB (evita duplicados tras reimportar).
  async function reloadMods() {
    var keys = await idbKeys(S_MOD); _modTexts = [];
    for (var i = 0; i < keys.length; i++) { var t = await idbGet(S_MOD, keys[i]); _modTexts.push(t); _assetCache['modulos/' + keys[i]] = t; }
  }

  // .zip en claro (compat): guarda cada .json en IDB.
  async function importZip(fileOrBlob) {
    var zip = await JSZip.loadAsync(fileOrBlob), n = 0, names = Object.keys(zip.files);
    for (var i = 0; i < names.length; i++) {
      var name = names[i], entry = zip.files[name];
      if (entry.dir || !/\.json$/i.test(name)) continue;
      var base = name.split('/').pop();
      await idbSet(S_MOD, base, await entry.async('string'));
      n++;
    }
    return n;
  }

  // .egz cifrado: descifra con la clave del entitlement (solo si la licencia lo autoriza) e instala sus módulos.
  async function installEgz(obj) {
    if (!_ent.ok || !_ent.keys[obj.pkg]) return 0;   // paquete no pagado / sin entitlement → no se abre
    var k = await subtle.importKey('raw', unb64(_ent.keys[obj.pkg]), 'AES-GCM', false, ['decrypt']);
    var pt = str(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(obj.iv) }, k, unb64(obj.ct)));
    var pkgObj = JSON.parse(pt), arr = pkgObj.modulos || [], n = 0;
    for (var i = 0; i < arr.length; i++) {
      var nm = (arr[i].id ? String(arr[i].id) : (obj.pkg + '_' + i)) + '.json';
      await idbSet(S_MOD, nm, JSON.stringify(arr[i])); n++;
    }
    return n;
  }

  // Punto único de instalación: detecta .egz cifrado (JSON empieza por '{') vs .zip en claro.
  async function installPackage(src) {
    var ab = src instanceof ArrayBuffer ? src : (src && src.arrayBuffer ? await src.arrayBuffer() : null);
    if (!ab) return 0;
    var n = 0, u = new Uint8Array(ab);
    if (u[0] === 0x7b) {                              // '{' → posible paquete cifrado EGZ
      var o = null; try { o = JSON.parse(str(u)); } catch (e) {}
      if (o && o.typ === 'EGZ') { try { n = await installEgz(o); } catch (e) { n = 0; } await reloadMods(); return n; }
    }
    if (window.JSZip) { n = await importZip(ab); await reloadMods(); }
    return n;
  }

  function rescaleToJpeg(file, maxSide) {
    return new Promise(function (res, rej) {
      var img = new Image();
      img.onload = function () {
        var sc = Math.min(1, maxSide / Math.max(img.width, img.height));
        var w = Math.max(1, Math.round(img.width * sc)), h = Math.max(1, Math.round(img.height * sc));
        var c = document.createElement('canvas'); c.width = w; c.height = h;
        var g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, w, h); g.drawImage(img, 0, 0, w, h);
        res(c.toDataURL('image/jpeg', 0.85));
      };
      img.onerror = rej; img.src = URL.createObjectURL(file);
    });
  }

  function detectBarcode(file) {
    var d = new window.BarcodeDetector();
    createImageBitmap(file).then(function (bmp) { return d.detect(bmp); })
      .then(function (codes) { cb('financeCode', codes && codes[0] ? codes[0].rawValue : null); })
      .catch(function () { cb('financeCode', null); });
  }
  function runOCR(file) {
    window.Tesseract.recognize(file, 'spa').then(function (r) { cb('financeOcr', (r && r.data && r.data.text) || null); })
      .catch(function () { cb('financeOcr', null); });
  }

  // Copia COMPLETA: datos/horario (estado) + licencia + paquetes (módulos) + imágenes.
  async function snapshot() {
    var snap = { v: 2, state: _state, license: (await idbGet(S_KV, 'license')) || '', entitlement: (await idbGet(S_KV, 'entitlement')) || '', install: _install, modulos: {}, img: { carta: _img.carta || '', logo: _img.logo || '' } };
    var mk = await idbKeys(S_MOD);
    for (var i = 0; i < mk.length; i++) snap.modulos[mk[i]] = await idbGet(S_MOD, mk[i]);
    return snap;
  }
  async function makeBackup(password, share) {
    try {
      var salt = crypto.getRandomValues(new Uint8Array(16));
      var km = await subtle.importKey('raw', buf(password), 'PBKDF2', false, ['deriveKey']);
      var key = await subtle.deriveKey({ name: 'PBKDF2', salt: salt, iterations: 100000, hash: 'SHA-256' }, km, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
      var iv = crypto.getRandomValues(new Uint8Array(12));
      var plaintext = JSON.stringify(await snapshot());
      var ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, buf(plaintext));
      var payload = JSON.stringify({ v: 2, salt: b64(salt), iv: b64(iv), blob: b64(ct) });
      NB.shareFile('egida-backup.ebk', payload, '');
      cb('financeBackup', share ? 'export' : 'auto', true);
    } catch (e) { cb('financeBackup', share ? 'export' : 'auto', false); }
  }
  async function restoreBackup(textJson, password) {
    try {
      var o = JSON.parse(textJson);
      var km = await subtle.importKey('raw', buf(password), 'PBKDF2', false, ['deriveKey']);
      var key = await subtle.deriveKey({ name: 'PBKDF2', salt: unb64(o.salt), iterations: 100000, hash: 'SHA-256' }, km, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      var pt = str(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.iv) }, key, unb64(o.blob)));
      var snap = null; try { snap = JSON.parse(pt); } catch (e) {}
      if (snap && snap.v === 2) {
        if (snap.install) { _install = snap.install; await idbSet(S_KV, 'install', snap.install); }   // conserva el id → licencia/entitlement siguen válidos tras reinstalar
        _state = snap.state || ''; await idbSet(S_KV, 'state', await seal(_state));
        if (snap.license) { await idbSet(S_KV, 'license', snap.license); _lic = await verifyToken(snap.license); }
        if (snap.entitlement) { await idbSet(S_KV, 'entitlement', snap.entitlement); _ent = await verifyEntitlement(snap.entitlement); }
        var names = Object.keys(snap.modulos || {});
        for (var i = 0; i < names.length; i++) { await idbSet(S_MOD, names[i], snap.modulos[names[i]]); }
        await reloadMods();
        if (snap.img) { _img.carta = snap.img.carta || ''; _img.logo = snap.img.logo || ''; if (_img.carta) idbSet(S_IMG, 'carta', _img.carta); if (_img.logo) idbSet(S_IMG, 'logo', _img.logo); }
      } else {
        _state = pt; await idbSet(S_KV, 'state', await seal(pt));   // copia v1 (solo datos)
      }
      cb('financeBackup', 'import', true);
    } catch (e) { cb('financeBackup', 'import', false); }
  }
  function importInbox(file) {
    var r = new FileReader();
    r.onload = function () { idbSet(S_INBOX, file.name, r.result).then(function () { _inbox.push(file.name); _inboxUrls[file.name] = URL.createObjectURL(file); }); };
    r.readAsArrayBuffer(file);
  }

  // Ping de instalación iOS (contador de alcance). Solo en PWA INSTALADA y una vez por equipo.
  function pingInstall() {
    try {
      var standalone = (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
      if (!standalone) return;
      if (localStorage.getItem('egida_ping_done')) return;
      fetch(COUNTER_PING + '?t=' + Date.now(), { mode: 'no-cors', cache: 'no-store' })
        .then(function () { try { localStorage.setItem('egida_ping_done', '1'); } catch (e) {} })
        .catch(function () {});   // si no hay red, se reintenta en el próximo arranque
    } catch (e) {}
  }

  // ----------------------------------------------------------------- init (PRECARGA)
  async function init() {
    if (!subtle) throw new Error('Web Crypto no disponible (requiere https o localhost)');
    _db = await openDB();
    // Pide almacenamiento PERSISTENTE (no desalojable). En PWA instalada, iOS lo mantiene separado de Safari.
    if (navigator.storage && navigator.storage.persist) { try { await navigator.storage.persist(); } catch (e) {} }
    // estado
    var st = await idbGet(S_KV, 'state'); _state = st ? await unseal(st) : '';
    // installationId (web: id persistido, no hardware)
    _install = await idbGet(S_KV, 'install');
    if (!_install) { _install = hex(crypto.getRandomValues(new Uint8Array(16))); await idbSet(S_KV, 'install', _install); }
    // PIN / recuperación
    _pinHash = (await idbGet(S_KV, 'pin')) || null;
    _recovQ = (await idbGet(S_KV, 'recoveryQ')) || '';
    _recovCodeHash = (await idbGet(S_KV, 'recoveryCode')) || null;
    _recovAnsHash = (await idbGet(S_KV, 'recoveryA')) || null;
    // licencia + entitlement de paquetes
    _lic = await verifyToken((await idbGet(S_KV, 'license')) || '');
    _ent = await verifyEntitlement((await idbGet(S_KV, 'entitlement')) || '');
    // módulos importados (phone): modFolder() devuelve el ARRAY de objetos a app.js
    await reloadMods();
    // imágenes (carta/logo)
    _img.carta = (await idbGet(S_IMG, 'carta')) || '';
    _img.logo = (await idbGet(S_IMG, 'logo')) || '';
    // notas / inbox (nombres)
    _notas = await idbKeys(S_NOTAS); _inbox = await idbKeys(S_INBOX);

    window.NB = NB;
    window.FinanceNative = NB;   // nombre heredado: MISMO objeto
    pingInstall();               // contador de alcance iOS (una vez por equipo, solo instalada)
    return true;
  }

  window.EgidaBridge = { init: init, NB: NB };
})();
