// Animated DNS scene behind the dashboard. Decoration only: it receives the real state, the verdict and the
// three detector levels, and reads nothing else.
// Left to right: PCs > the network's ordinary FIREWALL (one long vertical wall that lets DNS through and never
// blocks or detects) > the GARDIEN DEXAI frame with its three detectors, ordered by the window they watch
// (Rapide each minute, Déguisement every 10 minutes, Patient over hours) > the Internet, or an attacker when an
// attack is detected. Traffic crosses all three detectors; only a detector that really fired lights up red;
// Déguisement is grey when the traffic has no query type. Nothing is ever drawn as blocked: DEXAI is dry-run only.
// One layer per page (window[KEY]); Streamlit calls the default export again when the state changes.
// Two strengths: "full" (Accueil, Simulation: the scene is the page, the headline sits in a clear band above it,
// measured from the element .st-key-dx-top) and "dim" (every other page: dimmed, the page text is on a solid panel).
const KEY = "__dexaiNetworkBackground"
const FRAME_MS = 1000 / 30
const FADE_S = 0.9                       // time constant of the change between two states
const STILL_T = 3.1                      // the moment shown when the user prefers reduced motion
const INTENSITY = 0.55                   // strength of the still parts; packets and labels are a little stronger
const NAMES = ["mzxw6ytboi4dcmrt.k7.t1.test", "nbswy3dpeb3w64tm.k8.t1.test", "ov2gk5dfon2c4ylu.k9.t1.test", "onxw2zjamnuxa5dp.l1.t1.test"]   // made up; .test is a reserved ending
const CONTENT = 1360, PADDING = 80        // width and side padding of the page column (ui.CSS): the margins beside it are always visible
const HOSTS = 72                          // workstations; the reference has up to 90

const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16))
const mix = (a, b, k) => a.map((v, i) => v + (b[i] - v) * k)
const css = (c, a = 1) => `rgba(${c.map(Math.round).join(",")},${a})`
const DARK = [4, 8, 14], BODY = [24, 36, 52], EDGE = [10, 16, 26], TOP = [38, 56, 78]

function seeded(seed) {                  // the same places at every visit
  return () => {
    seed = (seed + 0x6D2B79F5) | 0
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

// ---- Shapes. Units are those of the reference; (0, 0) is the middle of the object.

function at(g, x, y, s, f) { g.save(); g.translate(x, y); g.scale(s, s); f(); g.restore() }

function shape(g, d, fill, stroke, width = 1) {
  const p = new Path2D(d)
  if (fill) { g.fillStyle = fill; g.fill(p) }
  if (stroke) { g.strokeStyle = stroke; g.lineWidth = width; g.lineJoin = "round"; g.lineCap = "round"; g.stroke(p) }
}

function shade(g, y0, y1, c0, c1) {
  const v = g.createLinearGradient(0, y0, 0, y1)
  v.addColorStop(0, css(c0))
  v.addColorStop(1, css(c1))
  return v
}

function workstation(g, x, y, s, c) {
  at(g, x, y, s, () => {
    shape(g, "M-28 52l8-6h40l8 6z", css(TOP), css(c, 0.6), 1.5)
    shape(g, "M-7 14h14l3 34h-20z", css(mix(EDGE, c, 0.35)))
    shape(g, "M48-48l12-8v62l-12 8z", css(EDGE), css(c, 0.6), 2)
    shape(g, "M-48-48l12-8h96l-12 8z", css(TOP))
    shape(g, "M-48-48h96v66h-96z", shade(g, -48, 18, BODY, EDGE), css(c, 0.9), 2.6)
    shape(g, "M-41-41h82v52h-82z", css(mix(DARK, c, 0.25)))
    shape(g, "M-32-30h30M-32-20h50M-32-10h24", null, css(c, 0.75), 4)
  })
}

function rack(g, x, y, s, c) {
  at(g, x, y, s, () => {
    shape(g, "M-60 92l30 14h100l24-14z", css(DARK, 0.6))
    shape(g, "M38-88l30-16v174l-30 16z", shade(g, -100, 86, EDGE, DARK), css(c, 0.55), 1.5)
    shape(g, "M-48-88l30-16h86l-30 16z", css(TOP), css(c, 0.6), 1.5)
    shape(g, "M-48-88h86v176h-86z", shade(g, -88, 88, BODY, EDGE), css(c, 0.85), 2)
    for (let i = 0; i < 5; i++) {
      shape(g, `M-40 ${-78 + 32 * i}h72v27h-72z`, css(mix(DARK, c, 0.08)), css(c, 0.35), 1)
      shape(g, `M-33 ${-69 + 32 * i}h30m-30 5h30m-30 5h30`, null, css(c, 0.4), 1.6)
    }
    shape(g, "M-47-88v176", null, css(c), 3)
  })
}

function switchbox(g, x, y, s, c) {
  at(g, x, y, s, () => {
    shape(g, "M50-12l20-14v26l-20 14z", css(EDGE), css(c, 0.6), 1.5)
    shape(g, "M-50-12l20-14h100l-20 14z", css(TOP), css(c, 0.6), 1.5)
    shape(g, "M-50-12h100v26h-100z", shade(g, -12, 14, BODY, EDGE), css(c, 0.95), 2.2)
    for (let i = 0; i < 6; i++) shape(g, `M${-42 + 11 * i}-4h7v9h-7z`, css(mix(DARK, c, 0.45)))
  })
}

function shield(g, x, y, s, c) {
  at(g, x, y, s, () => {
    shape(g, "M0-34C10-26 20-24 28-24C28 4 20 24 0 36C-20 24-28 4-28-24C-20-24-10-26 0-34z", css(DARK, 0.92), css(c), 3)
    shape(g, "M0-9a6 6 0 0 1 3 11l3 12h-12l3-12a6 6 0 0 1 3-11z", css(c))   // a keyhole: a tick would say that it stopped something
  })
}

function wall(g, x, y, w, c) {                                // brick wall with battlements and a shield
  const h = w * 1.25, d = w * 0.16, n = 6, rows = 10, row = h / rows, brick = w / 4, line = css(c, 0.8)
  g.save()
  g.translate(x, y)
  const box = (x0, y0, bw, bh) => `M${x0} ${y0}h${bw}v${bh}h${-bw}z`
  shape(g, `M${w / 2} ${-h / 2}l${d}${-d * 0.6}v${h}l${-d} ${d * 0.6}z`, css(mix(DARK, c, 0.12)), css(c, 0.6), 1)
  shape(g, `M${-w / 2} ${-h / 2}l${d}${-d * 0.6}h${w}l${-d} ${d * 0.6}z`, css(mix(DARK, c, 0.35)), css(c, 0.7), 1)
  for (let i = 0; i < n; i++) shape(g, box(-w / 2 + i * w / n + w / n * 0.15, -h / 2 - row * 0.8, w / n * 0.7, row * 0.8), css(mix(DARK, c, 0.28)), line, 1)
  g.save()
  g.clip(new Path2D(box(-w / 2, -h / 2, w, h)))
  shape(g, box(-w / 2, -h / 2, w, h), shade(g, -h / 2, h / 2, mix(DARK, c, 0.10), mix(DARK, c, 0.34)))
  for (let r = 0; r < rows; r++) {
    shape(g, `M${-w / 2} ${-h / 2 + r * row}h${w}`, null, css(c, 0.6), 1)
    for (let i = 0; i < 6; i++) shape(g, `M${-w / 2 + (i + (r % 2) / 2) * brick} ${-h / 2 + r * row}v${row}`, null, css(c, 0.6), 1)
  }
  g.restore()
  shape(g, box(-w / 2, -h / 2, w, h), null, css(c, 0.95), 1.6)
  g.restore()
  shield(g, x, y, w / 105, c)
}

function firewall(g, x, yTop, yBot, c, gapY, gapH) {         // the network's ordinary firewall: one long vertical brick wall with a gap where DNS passes
  const w = Math.max(26, (yBot - yTop) * 0.05), row = 26, brick = w / 2
  const seg = (y0, y1) => {
    g.save()
    g.translate(x, 0)
    const box = `M${-w / 2} ${y0}h${w}v${y1 - y0}h${-w}z`
    g.save()
    g.clip(new Path2D(box))
    shape(g, box, shade(g, y0, y1, mix(DARK, c, 0.10), mix(DARK, c, 0.30)))
    for (let y = y0; y < y1; y += row) {
      shape(g, `M${-w / 2} ${y}h${w}`, null, css(c, 0.45), 1)
      for (let i = 0; i < 2; i++) shape(g, `M${-w / 2 + (i + (Math.round((y - y0) / row) % 2) / 2) * brick} ${y}v${row}`, null, css(c, 0.45), 1)
    }
    g.restore()
    shape(g, box, null, css(c, 0.9), 1.8)
    g.restore()
  }
  seg(yTop, gapY - gapH / 2)
  seg(gapY + gapH / 2, yBot)
}

function internet(g, x, y, s, c) {                            // a neutral globe: shown when there is no attack
  at(g, x, y, s, () => {
    shape(g, "M0-32a32 32 0 1 0 0.01 0z", css(DARK, 0.92), css(c, 0.9), 2)
    shape(g, "M-32 0h64M0-32v64", null, css(c, 0.45), 1.2)
    shape(g, "M-26-15q26 16 52 0M-26 15q26-16 52 0", null, css(c, 0.45), 1.2)
    shape(g, "M-13-29a38 38 0 0 0 0 58M13-29a38 38 0 0 1 0 58", null, css(c, 0.45), 1.2)
  })
}

function attacker(g, x, y, s, c, awake) {                     // hooded figure behind a monitor
  at(g, x, y, s, () => {
    at(g, 0, -70, 1, () => {
      shape(g, "M-64 58C-62 22-36 8 0 8s62 14 64 50z", css([11, 16, 26]), css(c, 0.6), 1.4)
      shape(g, "M-36 22C-46-10-32-46 0-50s46 40 36 72C22 12-22 12-36 22z", css([16, 22, 34]), css(c, 0.9), 2)
      shape(g, "M-23 19C-29-6-19-32 0-34s29 28 23 53C13 13-13 13-23 19z", css([2, 4, 8]))
      shape(g, "M-18-9L-5-4L-6 2L-18-4zM18-9L5-4L6 2L18-4z", css(c, awake ? 1 : 0.35))
      shape(g, "M-12 10q12 6 24 0", null, css(c, 0.35), 1.2)
    })
    shape(g, "M-32 52l9-6h46l9 6z", css(TOP), css(c, 0.5), 1)
    shape(g, "M-7 14h14l3 34h-20z", css(mix(EDGE, c, 0.35)), css(c, 0.6), 1.2)
    shape(g, "M48-48l12-8v62l-12 8z", css(EDGE), css(c, 0.6), 1)
    shape(g, "M-48-48l12-8h96l-12 8z", css(TOP), css(c, 0.5), 1)
    shape(g, "M-48-48h96v66h-96z", shade(g, -48, 18, BODY, EDGE), css(c, 0.8), 1.6)
    shape(g, "M-42-42h84v54h-84z", css(mix(DARK, c, awake ? 0.2 : 0.1)))
    shape(g, "M-34-33h30M-34-25h48M-34-17h22M-34-9h38", null, css(c, 0.65), 2.4)
  })
}

function hexagon(g, x, y, r, stroke, fill, width = 2) {
  g.beginPath()
  for (let i = 0; i < 6; i++) g.lineTo(x + r * Math.cos(i * Math.PI / 3), y + r * Math.sin(i * Math.PI / 3))
  g.closePath()
  if (fill) { g.fillStyle = fill; g.fill() }
  g.strokeStyle = stroke
  g.lineWidth = width
  g.stroke()
}

// ---- Wires: lists of points with their length.

function curve(a, b, bend = 0) {
  const dx = b[0] - a[0], dy = b[1] - a[1], cx = (a[0] + b[0]) / 2 - dy * bend, cy = (a[1] + b[1]) / 2 + dx * bend
  return Array.from({ length: 13 }, (_, i) => { const k = i / 12, m = 1 - k; return [m * m * a[0] + 2 * m * k * cx + k * k * b[0], m * m * a[1] + 2 * m * k * cy + k * k * b[1]] })
}

function route(...parts) {
  const points = parts.flat(), sum = [0]
  for (let i = 1; i < points.length; i++) sum.push(sum[i - 1] + Math.hypot(points[i][0] - points[i - 1][0], points[i][1] - points[i - 1][1]))
  return { points, sum, length: sum[sum.length - 1] }
}

function along({ points, sum, length }, k) {
  const d = Math.min(1, Math.max(0, k)) * length
  let i = 1
  while (i < sum.length - 1 && sum[i] < d) i++
  const f = sum[i] > sum[i - 1] ? (d - sum[i - 1]) / (sum[i] - sum[i - 1]) : 0
  return [points[i - 1][0] + (points[i][0] - points[i - 1][0]) * f, points[i - 1][1] + (points[i][1] - points[i - 1][1]) * f]
}

function trace(g, points, colour, width, dash = []) {
  g.beginPath()
  points.forEach((p, i) => (i ? g.lineTo(...p) : g.moveTo(...p)))
  g.strokeStyle = colour
  g.lineWidth = width
  g.lineJoin = "round"
  g.setLineDash(dash)
  g.stroke()
  g.setLineDash([])
}

// ---- Places: one composition over the whole window, as shares of the area beside the menu, so that it always fills it and nothing is cut.
// The nodes with a name stand where the pages leave room (beside the title and in the side margins); the rest of the network fills the screen.

function plan(W, Hall, left, top = 0) {
  // `top`: a clear band kept for the page headline; the whole composition is drawn below it
  const H = Hall - top, Y = (v) => top + v * H
  const w = W - left, K = Math.min(w / 1280, H / 700), pad = Math.max(0, w - CONTENT) / 2 + PADDING      // K: size of the objects, 1 in the reference
  const rnd = seeded(20260), xy = (u, v) => [left + u * w, Y(v)], gap = (p, q) => Math.hypot(p[0] - q[0], p[1] - q[1])
  // LEFT: the PCs and their network, converging on the DNS resolver
  const roots = { A: xy(0.09, 0.28), B: xy(0.25, 0.33), C: xy(0.08, 0.74), D: xy(0.27, 0.88), E: xy(0.38, 0.42), F: xy(0.40, 0.84), hub: xy(0.26, 0.58), hub2: xy(0.40, 0.63) }
  const dns = xy(0.47, 0.5)
  // MIDDLE: the network's ordinary firewall, one long vertical wall with a gap where DNS passes
  const fwX = left + 0.585 * w, fwTop = Y(0.13), fwBot = Y(0.87), gate = [fwX, Y(0.5)]
  // RIGHT: the Gardien DEXAI frame with its three detectors, ordered top->bottom by the window they watch
  const fx0 = left + 0.64 * w, fx1 = left + 0.88 * w, fy0 = Y(0.14), fy1 = Y(0.86), cx = (fx0 + fx1) / 2
  const dets = [{ p: [cx, Y(0.30)] }, { p: [cx, Y(0.50)] }, { p: [cx, Y(0.70)] }]
  const frame = { x0: fx0, y0: fy0, x1: fx1, y1: fy1, cx }
  const exitNode = [W - pad * 0.5, Y(0.5)], exitS = Math.min(0.95 * K, pad * 0.95 / 128)
  const pairs = [["A", "B", 0.06], ["C", "hub", -0.08], ["D", "hub", 0.1], ["hub", "B", -0.1], ["F", "hub2", 0.08], ["hub2", "E", -0.08], ["hub", "hub2", 0.08]]
  const wire = Object.fromEntries(pairs.map(([a, b, bend]) => [a + b, curve(roots[a], roots[b], bend)]))
  wire.BDNS = curve(roots.B, dns, 0.06)
  wire.EDNS = curve(roots.E, dns, 0.05)
  const way = { A: ["AB", "BDNS"], B: ["BDNS"], C: ["Chub", "hubB", "BDNS"], D: ["Dhub", "hubB", "BDNS"], E: ["EDNS"], F: ["Fhub2", "hub2E", "EDNS"], hub: ["hubB", "BDNS"], hub2: ["hub2E", "EDNS"] }

  // Workstations: spread over the LEFT of the window only (u < 0.45), so the firewall and the frame stay clear. The first one is the infected host.
  const keep = [[dns, 110], [roots.hub, 120], [roots.hub2, 90], ...["A", "B", "C", "D", "E", "F"].map((k) => [roots[k], 60])]
  const hosts = [{ p: xy(0.05, 0.47) }]
  while (hosts.length < HOSTS) {
    let best = null, far = -1
    for (let i = 0; i < 60; i++) {
      const u = 0.02 + 0.43 * rnd(), v = 0.06 + 0.88 * rnd(), p = xy(u, v)
      if (keep.some(([q, r]) => gap(p, q) < r * K)) continue
      const d = Math.min(...hosts.map((h) => gap(h.p, p)))
      if (d > far) { far = d; best = p }
    }
    if (best) hosts.push({ p: best })
  }
  hosts.forEach((h, i) => { h.s = K * (0.38 + 0.08 * ((h.p[1] - top) / H)); h.shade = (i * 7 % 3) / 2; h.root = Object.keys(roots).reduce((a, b) => (gap(h.p, roots[a]) <= gap(h.p, roots[b]) ? a : b)); h.d = gap(h.p, roots[h.root]) })
  hosts[0].root = "A"
  hosts[0].d = 0
  // As in the reference, a workstation hangs off a larger node, or off its nearest neighbour that is already connected.
  const order = [...hosts].sort((a, b) => a.d - b.d), links = [], mesh = []
  order.forEach((h, i) => {
    const up = h.d > 170 * K ? order.slice(1, i).filter((o) => o.root === h.root).sort((a, b) => gap(a.p, h.p) - gap(b.p, h.p))[0] : null
    h.link = curve(h.p, up ? up.p : roots[h.root], (rnd() - 0.5) * 0.24)
    h.path = up ? [h.link, ...up.path] : [h.link, ...way[h.root].map((k) => wire[k])]
    links.push(h.link)
  })
  hosts.forEach((h, i) => hosts.slice(i + 1).filter((o) => gap(o.p, h.p) < 110 * K).slice(0, 3).forEach((o) => mesh.push(curve(h.p, o.p, (rnd() - 0.5) * 0.2))))
  // flow: DNS -> firewall gate -> each detector -> Internet. One flow per detector, so traffic visibly crosses all three.
  const flow = dets.map((d) => route(curve(dns, gate, 0.03), curve(gate, d.p), curve(d.p, exitNode)))
  const victimPath = hosts[0].path                              // the infected host's wires up to the resolver; the leak continues from there
  return { K, pad, left, top, w, dns, gate, fwX, fwTop, fwBot, frame, dets, exitNode, exitS, roots, hosts, links, mesh, wires: Object.values(wire),
    usual: hosts.map((h) => route(...h.path)), flow, victimPath }
}

function create() {
  const layer = document.createElement("div")
  layer.id = "dexai-net-bg"
  layer.setAttribute("aria-hidden", "true")
  layer.style.cssText = "position:fixed;inset:0;z-index:-1;pointer-events:none;overflow:hidden"
  const canvas = document.createElement("canvas")
  canvas.style.cssText = "width:100%;height:100%;display:block;pointer-events:none"
  layer.append(canvas)
  document.body.prepend(layer)
  document.documentElement.classList.add("dx-net")

  const ctx = canvas.getContext("2d")
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)")
  let col = null, data = null, frame = 0, last = 0, clock = 0, leaving = 0
  let W = 0, H = 0, dpr = 1, N = null, made = "", base = null, halos = {}

  function layout() {
    W = window.innerWidth
    H = window.innerHeight
    const bar = document.querySelector('[data-testid="stSidebar"]')
    const edge = bar ? bar.getBoundingClientRect().right : 0
    const left = edge > 0 && edge < W * 0.5 ? edge : 0           // the scene starts beside the menu, not under it
    dpr = Math.min(window.devicePixelRatio || 1, 1.5)
    const top = clearTop()
    const now = [W, H, left, top, dpr, JSON.stringify(col)].join()
    if (now === made) return
    made = now
    canvas.width = Math.round(W * dpr)
    canvas.height = Math.round(H * dpr)
    N = plan(W, H, left, top)
    base = null
    halos = {}
  }

  // The clear band of a "full" page: down to the bottom of the headline block (.st-key-dx-top), measured in page
  // coordinates (the scroll of every parent is added back), so scrolling never moves the scene. At most half the window.
  function clearTop() {
    const el = data && data.mode === "full" ? document.querySelector(".st-key-dx-top") : null
    if (!el) return 0
    let y = el.getBoundingClientRect().bottom
    for (let p = el.parentElement; p; p = p.parentElement) y += p.scrollTop || 0
    return Math.round(Math.min(H * 0.5, Math.max(0, y + 14)) / 4) * 4
  }

  function halo(g, [x, y], r, colour, a) {                      // a soft light, drawn once for each colour
    if (a < 0.01) return
    const key = css(colour)
    if (!halos[key]) {
      const c = (halos[key] = document.createElement("canvas")), h = (c.width = c.height = 64, c.getContext("2d")), v = h.createRadialGradient(32, 32, 0, 32, 32, 32)
      v.addColorStop(0, css(colour, 1))
      v.addColorStop(0.4, css(colour, 0.35))
      v.addColorStop(1, css(colour, 0))
      h.fillStyle = v
      h.fillRect(0, 0, 64, 64)
    }
    const was = g.globalAlpha
    g.globalAlpha = was * Math.min(1, a)
    g.drawImage(halos[key], x - r, y - r, 2 * r, 2 * r)
    g.globalAlpha = was
  }

  // Everything that does not move or change colour: the PCs and their network, the DNS resolver, the
  // ordinary firewall and the empty Gardien DEXAI frame. Drawn once, reused every frame (low CPU).
  function picture() {
    if (base) return base
    const c = (base = document.createElement("canvas"))
    c.width = canvas.width
    c.height = canvas.height
    const g = c.getContext("2d"), K = N.K
    g.setTransform(dpr, 0, 0, dpr, 0, 0)
    const node = mix(col.blue, col.aqua, 0.25)

    halo(g, N.roots.hub, 560 * K, col.blue, 0.4)
    halo(g, N.gate, 220 * K, col.orange, 0.16)
    for (let x = N.left; x < W; x += 48) trace(g, [[x, 0], [x, H]], css(node, 0.06), 1)
    for (let y = 0; y < H; y += 48) trace(g, [[N.left, y], [W, y]], css(node, 0.06), 1)
    for (const p of N.mesh) trace(g, p, css(node, 0.26), 1)
    for (const p of N.links) trace(g, p, css(node, 0.5), 1.3)
    for (const p of N.wires) trace(g, p, css(node, 0.75), 2)
    for (const r of N.flow) trace(g, r.points, css(node, 0.45), 1.5)   // the DNS flow crosses each detector

    ;[...N.hosts].sort((a, b) => a.p[1] - b.p[1]).forEach((h) => workstation(g, ...h.p, h.s, mix(col.blue, col.aqua, h.shade)))
    for (const k of "ABCDEF") switchbox(g, ...N.roots[k], 0.6 * K, node)
    for (const [p, s, glow] of clusters()) {
      halo(g, p, 230 * s, node, glow)
      rack(g, p[0] - 88 * s, p[1] - 22 * s, s * 0.82, node)
      rack(g, p[0] + 82 * s, p[1] - 22 * s, s * 0.82, node)
      rack(g, p[0] - 3 * s, p[1] + 8 * s, s, node)
    }
    const [qx, qy] = N.dns                                       // the DNS resolver
    halo(g, N.dns, 90 * K, col.aqua, 0.5)
    hexagon(g, qx, qy, 30 * K, css(col.aqua), css(DARK, 0.96), 2.4)
    firewall(g, N.fwX, N.fwTop, N.fwBot, col.orange, N.gate[1], 64 * K)   // the ordinary firewall: one long vertical wall, never red
    const f = N.frame                                            // the Gardien DEXAI frame, drawn empty here; the detectors are coloured live
    g.strokeStyle = css(col.aqua, 0.5)
    g.lineWidth = 1.6
    g.setLineDash([6, 7])
    g.beginPath()
    g.roundRect(f.x0, f.y0, f.x1 - f.x0, f.y1 - f.y0, 16)
    g.stroke()
    g.setLineDash([])
    return c
  }

  const clusters = () => [[N.dns, 0.5 * N.K, 0.5], [N.roots.hub, 0.8 * N.K, 0.5], [N.roots.hub2, 0.5 * N.K, 0.35]]

  function words(text, x, y, colour, a, px = 11, bold = 500) {
    if (a < 0.02) return
    ctx.font = `${bold} ${px}px system-ui, "Segoe UI", sans-serif`
    ctx.textAlign = "center"
    ctx.textBaseline = "middle"
    const w = ctx.measureText(text).width
    ctx.globalAlpha = Math.min(1, a)
    ctx.strokeStyle = css(DARK, 0.85)
    ctx.lineWidth = 3
    ctx.lineJoin = "round"
    ctx.strokeText(text, x, y)
    ctx.fillStyle = css(colour)
    ctx.fillText(text, x, y)
    ctx.globalAlpha = 1
    api.labels.push({ text, x: x - w / 2, y: y - px / 2, w, h: px })
  }

  function packet(p, colour, a, r = 2.6) {
    halo(ctx, p, r * 4.2, colour, 0.75 * a)
    ctx.globalAlpha = a
    ctx.fillStyle = css(mix(colour, [255, 255, 255], 0.35))
    ctx.beginPath()
    ctx.arc(p[0], p[1], r, 0, 7)
    ctx.fill()
    ctx.globalAlpha = 1
  }

  const LEVEL = { red: "red", amber: "amber", grey: "grey", idle: "blue" }   // a detector's colour by its level

  function draw() {
    const t = reduced.matches ? STILL_T : clock, K = N.K, small = K < 1
    const st8 = (data && data.state) || "NONE", attack = st8 === "ATTACK", review = st8 === "REVIEW"
    const dets = (data && data.detectors) || [], pulse = reduced.matches ? 0.7 : 0.5 + 0.5 * Math.sin(t * 2.6)
    ctx.setTransform(1, 0, 0, 1, 0, 0)
    ctx.clearRect(0, 0, canvas.width, canvas.height)
    ctx.globalAlpha = INTENSITY
    ctx.drawImage(picture(), 0, 0)
    ctx.globalAlpha = 1
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    api.labels.length = 0
    const px = small ? 11 : 13, bright = (c) => mix(c, [255, 255, 255], 0.3), r0 = 2.1 + 0.6 * K
    const tint = (c) => (review ? mix(c, col.amber, 0.3) : c), victim = N.hosts[0]
    // every detector that really fired: ONE red path from the infected PC crosses each of them, in order, to the attacker
    // every detector that really fired: the red path leaves the red PC, crosses the firewall, then forks into one
    // branch through each detector that fired, and every branch reaches the attacker. The others keep a calm line.
    const fired = dets.map((d, i) => (d.level === "red" && N.dets[i] ? i : -1)).filter((i) => i >= 0)
    const trunk = attack && fired.length ? [...N.victimPath, curve(N.dns, N.gate, 0.03)] : null
    const legs = trunk ? fired.map((i) => route(...trunk, curve(N.gate, N.dets[i].p), curve(N.dets[i].p, N.exitNode))) : []
    const lk = legs[0] || null
    api.fired = fired.map((i) => dets[i].name)                   // for the browser check

    // Ordinary DNS flow: it crosses the firewall and every detector on its way out. Coloured, never stopped.
    N.flow.forEach((r, i) => { for (let j = 0; j < 2; j++) { const k = (t * 70 * K / r.length + i * 0.3 + j * 0.5) % 1; packet(along(r, k), tint(k < 0.5 ? col.blue : col.aqua), 0.72, r0 * 0.85) } })

    if (lk) {                                                    // the tunnel leaving through the detectors that fired; nothing stops it
      for (const leg of legs) { trace(ctx, leg.points, css(col.red, 0.16), 5); trace(ctx, leg.points, css(col.red), 2.2) }
      halo(ctx, victim.p, 44 * K, col.red, 0.3 * pulse)
      workstation(ctx, ...victim.p, victim.s * 1.15, col.red)
      words("PC infecté", victim.p[0], victim.p[1] + 62 * victim.s + 11, bright(col.red), 1, 11, 600)
      legs.forEach((leg, j) => { for (let i = 0; i < 16; i++) { const k = (t / 14 + i / 16 + j / 32) % 1; packet(along(leg, k), col.red, 0.95 * Math.min(1, k * 20, (1 - k) * 20), r0 * 1.1) } })
    }

    // The three detectors inside the Gardien DEXAI frame. Only a detector that really fired is red; Déguisement greys out when inactive.
    dets.forEach((d, i) => {
      if (!N.dets[i]) return
      const [x, y] = N.dets[i].p, lvl = d.level, c = col[LEVEL[lvl]] || col.blue, grey = lvl === "grey", on = lvl === "red" || lvl === "amber"
      if (on) halo(ctx, N.dets[i].p, 70 * K, c, (lvl === "red" ? 0.5 : 0.34) * (0.7 + 0.3 * pulse))
      hexagon(ctx, x, y, 30 * K, css(c, grey ? 0.5 : 1), css(DARK, 0.96), grey ? 1.6 : 2.6)
      hexagon(ctx, x, y, 24 * K, css(c, grey ? 0.2 : 0.4), null, 1)
      words(d.name, x, y, bright(c), grey ? 0.7 : 1, small ? 11 : 12.5, 700)
      words(d.sub, x, y + 30 * K + px, bright(col.muted), 0.82, px - 1, 500)
      if (grey) words(d.note || "inactif", x, y + 30 * K + 2 * px + 1, bright(col.grey), 0.85, px - 2, 600)
      else if (lvl === "red") words("▲ alerte", x, y - 30 * K - 11, bright(col.red), 1, px, 700)
      else if (lvl === "amber") words("◆ à vérifier", x, y - 30 * K - 11, col.amber, 1, px, 700)
    })

    // The ordinary firewall: it lets DNS through and never blocks.
    words("Firewall", N.fwX, N.gate[1] + 40 * K + px, bright(col.muted), 0.85, px, 600)
    words("laisse tout passer · ne bloque pas", N.fwX, N.gate[1] + 40 * K + 2 * px + 2, bright(col.muted), 0.8, px - 1, 500)

    // The frame: its name above, the overall decision below.
    const f = N.frame, vcol = attack ? col.red : review ? col.amber : st8 === "NONE" ? col.muted : col.blue
    words("Gardien DEXAI", f.cx, f.y0 - px, bright(col.aqua), 0.95, small ? 12 : 14, 700)
    words((data && data.verdict) || "", f.cx, f.y1 + px + 2, bright(vcol), 0.95, small ? 12 : 14, 700)

    // The far right: the attacker only during a detected attack, otherwise a neutral Internet.
    const [ex, ey] = N.exitNode
    if (attack) {
      halo(ctx, N.exitNode, 120 * K, col.red, 0.22 * pulse)
      attacker(ctx, ex, ey, N.exitS, col.red, true)
      words("attaquant", ex, ey + 58 * N.exitS + 12, bright(col.red), 1, px, 700)
    } else {
      internet(ctx, ex, ey, N.exitS * 0.9, review ? col.amber : col.muted)
      words("Internet", ex, ey + 40 * N.exitS + 12, bright(col.muted), 0.85, px, 600)
    }

    // Coded names leaving during an attack, along the leak path.
    if (lk) {
      const out = lk
      NAMES.forEach((name, i) => {
        const k = (t / 18 + i / NAMES.length) % 1, [x, y] = along(out, k), fs = small ? 9 : 10.5
        ctx.font = `600 ${fs}px Consolas, ui-monospace, monospace`
        const text = name.slice(0, 10) + "…", w = ctx.measureText(text).width + 12
        // moving text never sits on fixed text: every fixed label of this frame is already drawn (api.labels), so a tag
        // fades out over the last 12 px before one and is not drawn at all where it would touch it
        const box = { x: x - w / 2, y: y - fs * 0.85, w, h: fs * 1.7 }
        const gap = Math.min(Infinity, ...api.labels.filter((l) => !l.moving).map((l) => Math.max(l.x - (box.x + box.w), box.x - (l.x + l.w), l.y - (box.y + box.h), box.y - (l.y + l.h))))
        const a = Math.min(1, k * 12, (1 - k) * 12, Math.max(0, (gap - 2) / 12))
        if (a < 0.05) return
        ctx.globalAlpha = 0.95 * a
        ctx.beginPath()
        ctx.roundRect(x - w / 2, y - fs * 0.85, w, fs * 1.7, fs * 0.85)
        ctx.fillStyle = css(mix(DARK, col.red, 0.28))
        ctx.fill()
        ctx.strokeStyle = css(col.red)
        ctx.lineWidth = 1.2
        ctx.stroke()
        ctx.textAlign = "center"
        ctx.textBaseline = "middle"
        ctx.fillStyle = css(col.ink)
        ctx.fillText(text, x, y + 0.5)
        ctx.globalAlpha = 1
        api.labels.push({ text, x: x - w / 2, y: y - fs * 0.85, w, h: fs * 1.7, moving: true })   // for the browser check
      })
    }
    if (data && data.demo) words("DEMO", N.left + 56, 22, bright(col.amber), 0.9, 13, 700)

    if (!data || data.mode !== "dim") return                    // "full": the text is in the clear band, the scene stays bright
    ctx.fillStyle = css(DARK, 0.5)                               // "dim": the whole scene is veiled, the page text is on a solid panel
    ctx.fillRect(N.left, 0, W - N.left, H)
    // A soft dark lens over the content column: the scene stays bright in the side margins and dims behind the text.
    const cx = N.left + (W - N.left) / 2, cy = H / 2, span = W - N.left
    const lens = ctx.createRadialGradient(cx, cy, Math.min(span, H) * 0.1, cx, cy, Math.max(span, H) * 0.62)
    lens.addColorStop(0, css(DARK, 0.42))
    lens.addColorStop(0.55, css(DARK, 0.26))
    lens.addColorStop(1, css(DARK, 0))
    ctx.fillStyle = lens
    ctx.fillRect(N.left, 0, span, H)
  }

  function tick(now) {
    if (reduced.matches) return run()                          // the change event can be missed
    frame = requestAnimationFrame(tick)
    if (now - last < FRAME_MS - 2) return
    const dt = Math.min(0.1, (now - last) / 1000)
    last = now
    clock += dt
    api.frames++
    if (api.frames % 15 === 0) layout()                          // cheap: re-plans only when the band or the window changed
    draw()
  }

  function run() {                                             // one place decides: moving or a single still frame
    cancelAnimationFrame(frame)
    frame = 0
    if (!col || document.hidden) return
    layout()
    if (reduced.matches) draw()
    else { last = performance.now(); frame = requestAnimationFrame(tick) }
  }

  const watch = new ResizeObserver(run)
  watch.observe(document.documentElement)
  let bar = null
  function follow() {                                          // the menu can be closed, opened and resized
    const now = document.querySelector('[data-testid="stSidebar"]')
    if (now === bar) return
    if (bar) { watch.unobserve(bar); bar.removeEventListener("transitionend", run) }
    bar = now
    if (bar) { watch.observe(bar); bar.addEventListener("transitionend", run) }
  }
  document.addEventListener("visibilitychange", run)
  reduced.addEventListener("change", run)

  const api = {
    frames: 0,
    labels: [],                                                // where the last frame wrote text, for the browser check
    count: () => N.hosts.length,
    get state() { return data && data.state },
    get top() { return N ? N.top : 0 },                        // the clear band, for the browser check
    get objects() {                                             // where the drawn objects stand, for the browser check (no text may cover them)
      if (!N) return []
      const K = N.K, box = (p, rx, ry, what) => ({ what, x: p[0] - rx, y: p[1] - ry, w: 2 * rx, h: 2 * ry })
      return [...N.hosts.map((h) => box(h.p, 60 * h.s, 56 * h.s, "PC")), box([N.fwX, (N.fwTop + N.fwBot) / 2], 20, (N.fwBot - N.fwTop) / 2, "Firewall"),
        ...N.dets.map((d) => box(d.p, 32 * K, 32 * K, "detector")), box(N.exitNode, 70 * N.exitS, 80 * N.exitS, "attacker")]
    },
    get mode() { return data && data.mode },                 // the current scene state, for the browser check
    update(next) {
      clearTimeout(leaving)
      col = Object.fromEntries(Object.entries(next.colours).map(([k, v]) => [k, rgb(v)]))
      data = next                                                // state, verdict, demo, attacker, the three detectors
      document.documentElement.dataset.dxState = next.state     // the accent colour of the page (ui.CSS)
      document.documentElement.dataset.dxMode = next.mode || "dim"   // "dim" puts the page text on a solid panel (ui.CSS)
      follow()
      run()
    },
    leave() { leaving = setTimeout(api.destroy, 2000) },       // a rerun can remount the component: keep the scene meanwhile
    destroy() {
      cancelAnimationFrame(frame)
      clearTimeout(leaving)
      watch.disconnect()
      document.removeEventListener("visibilitychange", run)
      reduced.removeEventListener("change", run)
      if (bar) bar.removeEventListener("transitionend", run)
      layer.remove()
      delete document.documentElement.dataset.dxState
      delete document.documentElement.dataset.dxMode
      document.documentElement.classList.remove("dx-net")
      if (window[KEY] === api) delete window[KEY]
    },
  }
  return api
}

export default function ({ data }) {
  const scene = (window[KEY] ??= create())
  scene.update(data)
  return () => scene.leave()
}
