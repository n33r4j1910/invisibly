// Landing page scene: ONE fixed 3D scene behind the whole story. Scroll chapters drive its state.
// Chapters: 0 cloud link cut, 1 rings appear (offline), 2 hero, 3 quiet, 4 change, 5 fixed, 6 offline, 7 protected.
// three.js 0.185.0 (MIT) is vendored next to this file. No network, no tracking. Sample data only.
import * as THREE from './three.module.min.js';

const canvas = document.getElementById('c3d');
const labelsEl = document.getElementById('labels3d');
const root = document.documentElement;
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;

let renderer;
try { renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'low-power' }); } catch (e) { renderer = null; }
if (!renderer) { root.classList.add('nogl'); throw new Error('no webgl'); }
renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
renderer.setClearColor(0x000000, 0);

const scene = new THREE.Scene();
const camera = new THREE.PerspectiveCamera(38, 1, 0.1, 100);
const world = new THREE.Group();
scene.add(world);

// ---------- helpers ----------
function glowTex() {
  const s = 64, c = document.createElement('canvas'); c.width = c.height = s;
  const g = c.getContext('2d'), r = g.createRadialGradient(s / 2, s / 2, 0, s / 2, s / 2, s / 2);
  r.addColorStop(0, 'rgba(255,255,255,1)'); r.addColorStop(0.25, 'rgba(255,255,255,.55)'); r.addColorStop(1, 'rgba(255,255,255,0)');
  g.fillStyle = r; g.fillRect(0, 0, s, s);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
}
const GLOW = glowTex();
const sprite = (color, size, opacity = 1) => {
  const s = new THREE.Sprite(new THREE.SpriteMaterial({ map: GLOW, color, transparent: true, opacity, depthWrite: false, blending: THREE.AdditiveBlending }));
  s.scale.set(size, size, 1); return s;
};
const add = THREE.AdditiveBlending;
const C = (h) => new THREE.Color(h);
const GREEN = C(0x4ade80), RED = C(0xff4d5e), AMBER = C(0xfbbf24), BLUE = C(0x60a5fa), VIOLET = C(0xa78bfa), GREY = C(0x6b7a99), GREY2 = C(0xa9b6d3);

// ---------- rings ----------
// one ring per group of checks: Accounts 2, Hardware 4, Social engineering 4, Persistence 6, Active attacks 7, Security controls 16, Network 20
const RINGS = [{ r: 1.1, c: 0xf472b6 }, { r: 1.9, c: 0xfbbf24 }, { r: 2.7, c: 0xfb923c }, { r: 3.5, c: 0xa78bfa }, { r: 4.3, c: 0x38bdf8 }, { r: 5.1, c: 0x4ade80 }, { r: 5.9, c: 0x60a5fa }];
const ringMats = [];
RINGS.forEach((o, i) => {
  const m = new THREE.MeshBasicMaterial({ color: o.c, transparent: true, opacity: 0.75, side: THREE.DoubleSide, blending: add, depthWrite: false });
  const ring = new THREE.Mesh(new THREE.RingGeometry(o.r - 0.012, o.r + 0.012, 160), m);
  ring.rotation.x = -Math.PI / 2; ring.position.y = i * 0.07; world.add(ring);
  const dm = new THREE.MeshBasicMaterial({ color: o.c, transparent: true, opacity: 0.04, side: THREE.DoubleSide, blending: add, depthWrite: false });
  const disc = new THREE.Mesh(new THREE.CircleGeometry(o.r, 96), dm);
  disc.rotation.x = -Math.PI / 2; disc.position.y = i * 0.07 - 0.005; world.add(disc);
  ringMats.push({ m, dm, base: C(o.c) });
});
{ // tick ring
  const pts = [], R = 6.7;
  for (let i = 0; i < 120; i++) { const a = i / 120 * Math.PI * 2, l = i % 5 === 0 ? 0.16 : 0.07;
    pts.push(new THREE.Vector3(Math.cos(a) * R, 0, Math.sin(a) * R), new THREE.Vector3(Math.cos(a) * (R + l), 0, Math.sin(a) * (R + l))); }
  world.add(new THREE.LineSegments(new THREE.BufferGeometry().setFromPoints(pts), new THREE.LineBasicMaterial({ color: 0x4a6aa8, transparent: true, opacity: 0.45 })));
}
{ const g = new THREE.GridHelper(26, 52, 0x1d2c4d, 0x121c33); g.position.y = -0.25; g.material.transparent = true; g.material.opacity = 0.5; scene.add(g); }

// ---------- 59 dots ----------
let seed = 59;
const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
const PER_RING = [2, 4, 4, 6, 7, 16, 20];
const dots = [];
RINGS.forEach((o, ri) => { const n = PER_RING[ri];
  for (let k = 0; k < n; k++) dots.push({ ri, ang: (k / n) * Math.PI * 2 + rnd() * 0.4, r: o.r + (rnd() - 0.5) * 0.35, label: null }); });
const NAMED = [[5, 205, 'Firewall'], [5, 150, 'Antivirus'], [5, 300, 'Defender real-time'], [6, 235, 'Network'], [3, 100, 'Programs & startup'], [6, 330, 'Web lookups']];
NAMED.forEach(([ri, deg, label]) => {
  let best = null, bd = 181;
  dots.forEach(d => { if (d.ri !== ri || d.label) return; const diff = Math.abs(((d.ang * 180 / Math.PI - deg + 540) % 360) - 180); if (diff < bd) { bd = diff; best = d; } });
  if (best) best.label = label;
});
let hero = null; // the dot we "attack"
dots.forEach(d => {
  const h = 0.25 + rnd() * 0.7, y0 = d.ri * 0.07;
  const pos = new THREE.Vector3(Math.cos(d.ang) * d.r, y0 + h, Math.sin(d.ang) * d.r);
  d.col = GREEN.clone();
  d.glow = sprite(0x4ade80, d.label ? 0.52 : 0.36); d.glow.position.copy(pos); world.add(d.glow);
  const core = sprite(0xffffff, d.label ? 0.17 : 0.12, 0.95); core.position.copy(pos); world.add(core);
  d.stemMat = new THREE.LineBasicMaterial({ color: 0x4ade80, transparent: true, opacity: 0.3 });
  world.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(pos.x, y0, pos.z), pos]), d.stemMat));
  d.pos = pos; d.phase = rnd() * 6.28; d.core = core;
  if (d.label === 'Defender real-time') hero = d;
  if (d.label === 'Firewall' || d.label === 'Antivirus' || d.label === 'Defender real-time') {
    d.lit = true; d.halo = sprite(0x4ade80, 2.2, 0); d.halo.position.copy(pos); world.add(d.halo);
  }
});

// ---------- core ----------
const coreMat = new THREE.MeshBasicMaterial({ color: 0x86efac, wireframe: true, transparent: true, opacity: 0.95, blending: add });
const core = new THREE.Mesh(new THREE.IcosahedronGeometry(0.62, 1), coreMat); core.position.y = 0.55; world.add(core);
const coreGlow = sprite(0x4ade80, 3.1, 0.7); coreGlow.position.y = 0.55; world.add(coreGlow);
const coreBright = sprite(0xffffff, 0.9, 0.9); coreBright.position.y = 0.55; world.add(coreBright);
const sweep = new THREE.Mesh(new THREE.RingGeometry(0.1, 6.3, 64, 1, 0, 0.9),
  new THREE.MeshBasicMaterial({ color: 0x7dd3fc, transparent: true, opacity: 0.09, side: THREE.DoubleSide, blending: add, depthWrite: false }));
sweep.rotation.x = -Math.PI / 2; sweep.position.y = 0.4; world.add(sweep);

// ---------- shockwave (change / fix) ----------
const wave = new THREE.Mesh(new THREE.RingGeometry(0.96, 1, 96), new THREE.MeshBasicMaterial({ color: 0xff4d5e, transparent: true, opacity: 0, side: THREE.DoubleSide, blending: add, depthWrite: false }));
wave.rotation.x = -Math.PI / 2; world.add(wave);
let waveT = -1, waveCol = RED;
function pulseWave(col) { waveT = 0; waveCol = col; wave.material.color.copy(col); wave.position.set(hero.pos.x, hero.pos.y - 0.2, hero.pos.z); }

// ---------- privacy shell ----------
const shell = new THREE.Mesh(new THREE.IcosahedronGeometry(6.8, 2), new THREE.MeshBasicMaterial({ color: 0xa78bfa, wireframe: true, transparent: true, opacity: 0, blending: add, depthWrite: false }));
shell.position.y = 1.2; world.add(shell);

// ---------- intro: a connected world whose cloud link gets cut ----------
const fade = []; // {m, base, k}: everything in the intro fades with cur.intro
const fadeItem = (m, base) => { const it = { m, base, k: 1 }; fade.push(it); return it; };
const globe = new THREE.Group(); globe.position.y = 0.9; scene.add(globe);
const gMat = new THREE.MeshBasicMaterial({ color: 0x60a5fa, wireframe: true, transparent: true, opacity: 0, blending: add, depthWrite: false });
globe.add(new THREE.Mesh(new THREE.IcosahedronGeometry(2.7, 2), gMat)); fadeItem(gMat, 0.2);
const CLOUD = new THREE.Vector3(3.4, 2.5, -1.2);
const gNodes = [];
for (let i = 0; i < 72; i++) {
  const y = 1 - (i / 71) * 2, rr = Math.sqrt(1 - y * y), a = i * 2.399963;
  const p = new THREE.Vector3(Math.cos(a) * rr, y, Math.sin(a) * rr).multiplyScalar(2.7);
  const g = sprite(0x60a5fa, 0.34, 0); g.position.copy(p); globe.add(g);
  gNodes.push({ p, it: fadeItem(g.material, 0.85), ph: rnd() * 6.28 });
}
const cloudParts = [[0, 0, 1.9], [-0.9, -0.25, 1.4], [0.95, -0.3, 1.5], [0.2, 0.55, 1.2]].map(([x, y, sz]) => {
  const c = sprite(0x93c5fd, sz, 0); c.position.set(CLOUD.x + x, CLOUD.y + y, CLOUD.z); scene.add(c); return { c, it: fadeItem(c.material, 0.8) };
});
const cloudCore = sprite(0xffffff, 0.5, 0); cloudCore.position.copy(CLOUD); scene.add(cloudCore); fadeItem(cloudCore.material, 0.9);
// the 4 globe nodes that face the cloud get a link each
const dir = CLOUD.clone().sub(globe.position).normalize();
const linkNodes = gNodes.map((n, i) => ({ i, d: n.p.clone().normalize().dot(dir) })).sort((a, b) => b.d - a.d).slice(0, 4).map(o => gNodes[o.i]);
const links = linkNodes.map(n => {
  const mk = () => {
    const m = new THREE.LineBasicMaterial({ color: 0x60a5fa, transparent: true, opacity: 0, blending: add, depthWrite: false });
    const l = new THREE.Line(new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(), new THREE.Vector3()]), m); scene.add(l);
    return { l, m, it: fadeItem(m, 0.7) };
  };
  const pk = sprite(0xffffff, 0.2, 0); scene.add(pk);
  return { n, a: mk(), b: mk(), pk, pkIt: fadeItem(pk.material, 0.95) };
});
const flash = sprite(0xff4d5e, 2.2, 0); scene.add(flash); const flashIt = fadeItem(flash.material, 1);
const sa = new THREE.Vector3(), sb = new THREE.Vector3(), mid = new THREE.Vector3(), off = new THREE.Vector3();
function setLine(o, p, q) { const a = o.l.geometry.attributes.position; a.setXYZ(0, p.x, p.y, p.z); a.setXYZ(1, q.x, q.y, q.z); a.needsUpdate = true; }
// 0 = link up, 1 = cut. Cycles so the cut keeps happening while the visitor reads.
function cutAt(t) { const c = (t % 9) / 9; return c < 0.4 ? 0 : c < 0.48 ? (c - 0.4) / 0.08 : c < 0.9 ? 1 : 1 - (c - 0.9) / 0.1; }
function animateIntro(t) {
  const cut = reduce ? 1 : cutAt(t);
  globe.rotation.y = reduce ? 0.3 : Math.sin(t * 0.25) * 0.25; globe.updateMatrixWorld(true);
  const col = BLUE.clone().lerp(RED, cut);
  cloudParts.forEach(o => o.c.material.color.copy(C(0x93c5fd).lerp(GREY, cut)));
  gNodes.forEach(n => { n.it.k = 0.7 + Math.sin(t * 1.6 + n.ph) * 0.3; });
  links.forEach((o, k) => {
    sa.copy(o.n.p).applyMatrix4(globe.matrixWorld); sb.copy(CLOUD).add(off.set((k - 1.5) * 0.35, (k % 2 ? 0.2 : -0.2), 0));
    const gap = 0.16 * cut;
    setLine(o.a, sa, mid.copy(sa).lerp(sb, 0.5 - gap)); setLine(o.b, mid.copy(sa).lerp(sb, 0.5 + gap), sb);
    o.a.m.color.copy(col); o.b.m.color.copy(col); o.b.it.k = 1 - 0.6 * cut; o.a.it.k = 1 - 0.3 * cut;
    const f = (t * 0.45 + k * 0.25) % 1; o.pk.position.copy(sa).lerp(sb, f); o.pkIt.k = cut > 0.05 ? 0 : 1;
  });
  flash.position.copy(sa).lerp(sb, 0.5); flashIt.k = reduce ? 0 : Math.max(0, 1 - Math.abs((t % 9) / 9 - 0.46) * 14);
}

// ---------- internet node (outside the rotating world) ----------
const net = sprite(0x60a5fa, 0.9, 0.9); net.position.set(4.4, 2.0, -3.6); scene.add(net);
const netCore = sprite(0xffffff, 0.24, 1); netCore.position.copy(net.position); scene.add(netCore);
const netLineGeo = new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(0, 0.6, 0), net.position]);
const netLine = new THREE.Line(netLineGeo, new THREE.LineDashedMaterial({ color: 0x60a5fa, dashSize: 0.22, gapSize: 0.16, transparent: true, opacity: 0.55 }));
netLine.computeLineDistances(); scene.add(netLine);

// ---------- labels ----------
function label(text, cls, pill) { const el = document.createElement('div'); el.className = 'lb ' + (cls || ''); el.innerHTML = '<i></i><b>' + text + '</b>' + (pill ? '<u class="pill"></u>' : ''); labelsEl.appendChild(el); return el; }
function setPill(el, on, txt) { const u = el.querySelector('.pill'); if (u) { u.className = 'pill ' + (on ? 'on' : 'off'); u.textContent = txt; } }
const L = {
  hero: label('Defender real-time', ''),
  fw: label('Firewall', ''), av: label('Antivirus', ''), net: label('Network', ''),
  web: label('Internet', 'blue', true), shell: label('Saved data, encrypted on this PC', 'violet'), cloud: label('Cloud protection', 'blue', true),
  pc: label('Your PC', ''), core: label('Invisibly', '', true),
};
const anchors = {};
dots.forEach(d => { if (d.label === 'Firewall') anchors.fw = d; if (d.label === 'Antivirus') anchors.av = d; if (d.label === 'Network') anchors.net = d; });

// ---------- chapter state ----------
// 0 cloud cut, 1 rings appear, 2 hero, 3 quiet, 4 change, 5 fixed, 6 offline, 7 protected
const V = { dx: 0.22, dy: 0, zoom: 0.72 };
const base = { core: GREEN, heroCol: GREEN, ring: 0, shell: 0, net: 1, netShow: 1, intro: 0, map: 1, lit: 0, view: V };
const S = [
  { ...base, intro: 1, map: 0, netShow: 0, net: 0, view: { dx: 0.22, dy: 0, zoom: 0.82 }, labels: ['cloud', 'pc'] },
  { ...base, net: 0, labels: ['core', 'web'] },
  { ...base, view: { dx: 0.25, dy: 0, zoom: 0.62 }, labels: ['fw', 'av'] },
  { ...base, view: { dx: 0.22, dy: 0, zoom: 0.7 }, labels: ['fw', 'av', 'net', 'web'] },
  { ...base, core: RED, heroCol: RED, labels: ['hero'] },
  { ...base, labels: ['hero'] },
  { ...base, net: 0, labels: ['core', 'web'] },
  { ...base, lit: 1, labels: ['fw', 'av', 'hero'] },
];
let target = 0, cur = { core: GREEN.clone(), heroCol: GREEN.clone(), ring: 0, shell: 0, net: 0, netShow: 0, intro: 1, map: 0, lit: 0, dx: 0.2, dy: 0, zoom: 1 };
function setChapter(n) {
  n = Math.max(0, Math.min(7, n | 0)); if (n === target) return;
  const prev = target; target = n;
  if (n === 4) pulseWave(RED); else if (n === 5 && prev === 4) pulseWave(GREEN);
  if (reduce) snap();
  place(); // refresh label visibility
}
window.addEventListener('chapter', e => setChapter(e.detail));
function snap() {
  const s = S[target]; cur.core.copy(s.core); cur.heroCol.copy(s.heroCol); cur.ring = s.ring; cur.shell = s.shell; cur.net = s.net; cur.netShow = s.netShow; cur.intro = s.intro; cur.map = s.map; cur.lit = s.lit;
  cur.dx = s.view.dx; cur.zoom = s.view.zoom; apply(0); if (!raf) draw();
}

// ---------- layout ----------
const tmp = new THREE.Color(), v = new THREE.Vector3();
let t0 = performance.now(), spin = 0.35;
const ptr = { x: 0, y: 0 }, pc = { x: 0, y: 0 };
let raf = 0, active = true;
let W = 1, H = 1, narrow = false;
function resize() {
  W = Math.max(1, innerWidth); H = Math.max(1, innerHeight); narrow = W < 860;
  renderer.setSize(W, H, false); camera.aspect = W / H; camera.updateProjectionMatrix();
  if (!raf) draw();
}
addEventListener('resize', resize); resize();
function view() {
  const s = S[target].view;
  const dx = narrow ? 0 : s.dx, dy = narrow ? (target === 0 ? -0.12 : target === 2 ? -0.2 : -0.16) : s.dy; // fraction of the screen
  return { dx, dy, zoom: narrow ? s.zoom * (target === 0 ? 0.6 : 1.02) : s.zoom };
}

// ---------- per-frame ----------
if (!reduce) addEventListener('pointermove', e => { ptr.x = (e.clientX / W - 0.5) * 0.5; ptr.y = (e.clientY / H - 0.5) * 0.2; }, { passive: true });

function apply(t) {
  const s = S[target], k = reduce ? 1 : 0.07;
  cur.core.lerp(s.core, k); cur.heroCol.lerp(s.heroCol, k * 1.6);
  cur.ring += (s.ring - cur.ring) * k; cur.shell += (s.shell - cur.shell) * k; cur.net += (s.net - cur.net) * k;
  cur.netShow += (s.netShow - cur.netShow) * k; cur.intro += (s.intro - cur.intro) * k; cur.map += (s.map - cur.map) * k; cur.lit += (s.lit - cur.lit) * k;
  const vw = view(); cur.dx += (vw.dx - cur.dx) * k; cur.dy += ((vw.dy || 0) - cur.dy) * k; cur.zoom += (vw.zoom - cur.zoom) * k;

  coreMat.color.copy(cur.core).lerp(C(0xffffff), 0.35); coreGlow.material.color.copy(cur.core);
  ringMats.forEach(r => { tmp.copy(r.base).lerp(VIOLET, cur.ring * 0.75); r.m.color.copy(tmp); r.dm.color.copy(tmp); });
  shell.material.opacity = cur.shell * 0.12;
  hero.col.copy(cur.heroCol); hero.glow.material.color.copy(cur.heroCol); hero.stemMat.color.copy(cur.heroCol);
  const hot = hero.col.r > 0.7 ? 1 : 0;
  hero.glow.scale.setScalar(0.52 + hot * (0.3 + Math.sin(t * 7) * 0.1) + cur.lit * 0.45);
  // intro scene and map reveal
  const showIntro = cur.intro > 0.01; globe.visible = showIntro; flash.visible = showIntro; cloudCore.visible = showIntro;
  links.forEach(o => { o.a.l.visible = o.b.l.visible = o.pk.visible = showIntro; });
  cloudParts.forEach(o => { o.c.visible = showIntro; });
  if (showIntro) { animateIntro(t); fade.forEach(f => { f.m.opacity = f.base * f.k * cur.intro; }); }
  world.visible = cur.map > 0.02; world.scale.setScalar(Math.max(0.001, cur.map));
  // lit protections: firewall, antivirus and Defender glow together
  dots.forEach(d => {
    if (!d.lit) return;
    d.halo.material.opacity = cur.lit * (0.6 + Math.sin(t * 3 + d.phase) * 0.25); d.halo.scale.setScalar(2.0 + cur.lit * 0.5 + Math.sin(t * 3 + d.phase) * 0.25 * cur.lit);
    if (d !== hero) d.glow.scale.setScalar(0.52 + cur.lit * 0.5);
    d.core.scale.setScalar(0.17 + cur.lit * 0.12); d.stemMat.opacity = 0.3 + cur.lit * 0.6;
  });
  net.material.color.copy(BLUE).lerp(GREY2, 1 - cur.net); netLine.material.opacity = (0.08 + 0.47 * cur.net) * cur.netShow; net.material.opacity = (0.5 + 0.4 * cur.net) * cur.netShow; netCore.material.opacity = cur.netShow; net.visible = netCore.visible = netLine.visible = cur.netShow > 0.03;
  netLine.material.color.copy(BLUE).lerp(GREY2, 1 - cur.net);
  // wave
  if (waveT >= 0) { waveT += 0.02; const e = Math.min(1, waveT); wave.scale.setScalar(0.2 + e * 2.6); wave.material.opacity = (1 - e) * 0.9; if (e >= 1) { waveT = -1; wave.material.opacity = 0; } }
  // camera
  camera.position.set(0, narrow ? 7.6 : 6.9, (narrow ? 12.8 : 11.8) / cur.zoom); camera.lookAt(0, -0.2, 0);
  const offX = -cur.dx * W, offY = -cur.dy * H;
  camera.setViewOffset(W, H, offX, offY, W, H); camera.updateProjectionMatrix();
}
function place() {
  const vis = new Set(S[target].labels);
  const set = (el, key, pos) => {
    if (!vis.has(key) || narrow && key === 'net') { el.style.opacity = 0; return; }
    v.copy(pos).applyMatrix4(world.matrixWorld).project(camera);
    const w = el.offsetWidth + 14, x = Math.max(4, Math.min((v.x * 0.5 + 0.5) * W + 10, W - w));
    el.style.transform = `translate(${x}px, ${(-v.y * 0.5 + 0.5) * H}px) translateY(-50%)`; el.style.opacity = v.z < 1 ? 1 : 0;
  };
  const hot = target === 4;
  L.hero.className = 'lb ' + (hot ? 'red' : ''); L.hero.querySelector('b').textContent = hot ? 'Defender real-time: switched off' : target === 5 ? 'Defender real-time: back on' : 'Defender real-time';
  set(L.hero, 'hero', hero.pos); set(L.fw, 'fw', anchors.fw.pos); set(L.av, 'av', anchors.av.pos); set(L.net, 'net', anchors.net.pos);
  // outside the world: projected without the world matrix
  const outside = (el, key, pos) => { if (!vis.has(key) || (narrow && key === 'web')) { el.style.opacity = 0; return; } v.copy(pos).project(camera);
    const w = el.offsetWidth + 14, x = Math.max(4, Math.min((v.x * 0.5 + 0.5) * W + 10, W - w));
    el.style.transform = `translate(${x}px, ${(-v.y * 0.5 + 0.5) * H}px) translateY(-50%)`; el.style.opacity = v.z < 1 ? 1 : 0; };
  const off = target === 1 || target === 6;
  L.web.className = 'lb ' + (off ? 'grey' : 'blue'); setPill(L.web, !off, off ? 'OFF' : 'ON');
  setPill(L.core, true, 'ON'); set(L.core, 'core', core.position);
  outside(L.pc, 'pc', new THREE.Vector3(0, -2.2, 0));
  outside(L.web, 'web', net.position);
  outside(L.shell, 'shell', new THREE.Vector3(0, -0.1, 6.5));
  const cutOn = (reduce ? 1 : cutAt((performance.now() - t0) / 1000)) > 0.5;
  L.cloud.className = 'lb ' + (cutOn ? 'red' : 'blue'); setPill(L.cloud, !cutOn, cutOn ? 'OFF' : 'ON');
  outside(L.cloud, 'cloud', CLOUD);
}
function draw(now) {
  const t = ((now || performance.now()) - t0) / 1000;
  if (!reduce) {
    spin += 0.0014; pc.x += (ptr.x - pc.x) * 0.05; pc.y += (ptr.y - pc.y) * 0.05;
    world.rotation.y = spin + pc.x; world.rotation.x = pc.y;
    sweep.rotation.z = -t * 0.9; core.rotation.y = t * 0.5; core.rotation.x = t * 0.3;
    const p = 1 + Math.sin(t * 2) * 0.08; coreGlow.scale.set(3.1 * p, 3.1 * p, 1);
    shell.rotation.y = t * 0.05;
    dots.forEach(d => { if (d !== hero) d.glow.material.opacity = (0.75 + Math.sin(t * 1.6 + d.phase) * 0.25) * (d.lit ? 1 : 1 - 0.55 * cur.lit); });
    net.scale.setScalar(0.9 * (1 + Math.sin(t * 2.4) * 0.08 * cur.net));
  }
  apply(t); world.updateMatrixWorld(true); renderer.render(scene, camera); place();
  raf = (active && !reduce) ? requestAnimationFrame(draw) : 0;
}
// Render only while the story is on screen (the canvas is hidden after it).
const zone = document.getElementById('scene-zone');
new IntersectionObserver(es => { active = es[0].isIntersecting; root.classList.toggle('scene-off', !active); if (active && !raf) raf = requestAnimationFrame(draw); }, { threshold: 0 }).observe(zone);
document.addEventListener('visibilitychange', () => { if (!document.hidden && active && !raf && !reduce) raf = requestAnimationFrame(draw); });
if (reduce) { snap(); } else raf = requestAnimationFrame(draw);
root.classList.add('gl');
