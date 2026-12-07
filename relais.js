// Relais sans Mac : les téléphones se trouvent avec un code de soirée, via ntfy.sh (comme l'app survie).
// Les messages sont chiffrés (AES-GCM, clé tirée du code) et compressés : ntfy ne voit rien.
// hypothèse : une offre WebRTC compressée tient sous la limite de 4 Ko d'un message ntfy.
async function relais(code, me, onMsg) {
  const enc = new TextEncoder(), b64 = a => btoa(String.fromCharCode(...new Uint8Array(a))), ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('multicam:' + code)));
  const sujet = 'multicam-' + [...h.slice(0, 12)].map(x => x.toString(16).padStart(2, '0')).join('');
  const base = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({name: 'PBKDF2', salt: enc.encode('multicam-soiree'), iterations: 100000, hash: 'SHA-256'},
    base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
  const zip = async (data, way) => new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(way)).arrayBuffer());
  const send = async (to, data) => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const z = await zip(JSON.stringify({to, from: me, data}), new CompressionStream('deflate-raw'));
    return fetch('https://ntfy.sh/' + sujet, {method: 'POST', body: b64(iv) + '.' + b64(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, z))});
  };
  const es = new EventSource('https://ntfy.sh/' + sujet + '/sse');
  es.onmessage = async e => {
    try {
      const m = JSON.parse(e.data); if (m.event !== 'message') return;
      const [iv, c] = m.message.split('.');
      const z = await crypto.subtle.decrypt({name: 'AES-GCM', iv: ub64(iv)}, key, ub64(c));
      const o = JSON.parse(new TextDecoder().decode(await zip(z, new DecompressionStream('deflate-raw'))));
      if (o.from !== me && (o.to === me || o.to === '*')) onMsg(o);
    } catch {}
  };
  return {send, es};
}
const STUN = {iceServers: [{urls: 'stun:stun.l.google.com:19302'}]};
