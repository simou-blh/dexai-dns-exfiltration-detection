// Animated DNS scene behind the dashboard. Decoration only: it receives a state and colours, and reads nothing else.
// Drawn after the owner's reference page (isometric racks, small workstations, brick wall, hooded attacker), with the story of DEXAI:
// hosts > switches > DNS resolver > DEXAI > firewall > attacker. The dense parts stand in the side margins and along the bottom edge.
// Nothing here is ever drawn as blocked: DEXAI is dry-run only, so an attack shows "alert raised" and the packets still leave.
// One layer per page (window[KEY]); Streamlit calls the default export again when the state changes.
const KEY = "__dexaiNetworkBackground"
const FRAME_MS = 1000 / 30
const FADE_S = 0.9                       // time constant of the change between two states
const STILL_T = 3.1                      // the moment shown when the user prefers reduced motion
const INTENSITY = 0.5                    // strength of the still parts; packets and labels are a little stronger
const NAMES = ["mzxw6ytboi4dcmrt.k7.t1.test", "nbswy3dpeb3w64tm.k8.t1.test", "ov2gk5dfon2c4ylu.k9.t1.test", "onxw2zjamnuxa5dp.l1.t1.test"]   // made up; .test is a reserved ending
const CONTENT = 1360, PADDING = 80        // width and side padding of the page column (ui.CSS): the margins beside it stay free
const HOSTS = { left: 20, bottom: 14, right: 6 }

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
  const h = w * 0.62, d = w * 0.14, n = 6, row = h / 6, brick = w / 5, line = css(c, 0.8)
  g.save()
  g.translate(x, y)
  const box = (x0, y0, bw, bh) => `M${x0} ${y0}h${bw}v${bh}h${-bw}z`
  shape(g, `M${w / 2} ${-h / 2}l${d}${-d * 0.6}v${h}l${-d} ${d * 0.6}z`, css(mix(DARK, c, 0.12)), css(c, 0.6), 1)
  shape(g, `M${-w / 2} ${-h / 2}l${d}${-d * 0.6}h${w}l${-d} ${d * 0.6}z`, css(mix(DARK, c, 0.35)), css(c, 0.7), 1)
  for (let i = 0; i < n; i++) shape(g, box(-w / 2 + i * w / n + w / n * 0.15, -h / 2 - row * 0.8, w / n * 0.7, row * 0.8), css(mix(DARK, c, 0.28)), line, 1)
  g.save()
  g.clip(new Path2D(box(-w / 2, -h / 2, w, h)))
  shape(g, box(-w / 2, -h / 2, w, h), shade(g, -h / 2, h / 2, mix(DARK, c, 0.10), mix(DARK, c, 0.34)))
  for (let r = 0; r < 6; r++) {
    shape(g, `M${-w / 2} ${-h / 2 + r * row}h${w}`, null, css(c, 0.6), 1)
    for (let i = 0; i < 6; i++) shape(g, `M${-w / 2 + (i + (r % 2) / 2) * brick} ${-h / 2 + r * row}v${row}`, null, css(c, 0.6), 1)
  }
  g.restore()
  shape(g, box(-w / 2, -h / 2, w, h), null, css(c, 0.95), 1.6)
  g.restore()
  shield(g, x, y, h / 92, c)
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

// ---- Places. a and b are the two sides of the page column: labels and dense parts stay outside of them.

function plan(W, H, left) {
  const pad = Math.max(0, W - left - CONTENT) / 2 + PADDING, a = left + pad, b = W - pad
  const rnd = seeded(20260), lx = left + pad / 2, rx = W - pad / 2, low = H - 60
  const columns = pad < 130 ? 2 : pad < 280 ? 3 : 4, cell = (pad - 8) / columns, s = Math.min(0.42, cell * 0.74 / 112, H / 1900)
  const switches = [[lx, 0.23 * H], [lx, 0.51 * H], [a + (b - a) * 0.3, low], [a + (b - a) * 0.7, low]]
  const dns = [lx, 0.82 * H], detector = [rx, 0.86 * H], wallAt = [rx, 0.585 * H], foe = [rx, 0.36 * H], foe2 = [rx, 0.165 * H]
  const size = Math.min(1, Math.max(0.62, pad / 190))

  const rowH = s * 112 + 16, cells = []
  for (let y = 0.075 * H; y < 0.7 * H; y += rowH) for (let c = 0; c < columns; c++) {
    const p = [left + 4 + (c + 0.5) * cell + (rnd() - 0.5) * cell * 0.16, y + (c % 2) * rowH * 0.3 + (rnd() - 0.5) * 8]
    if (Math.abs(p[1] - switches[0][1]) > rowH * 0.95 && Math.abs(p[1] - switches[1][1]) > rowH * 0.95) cells.push(p)
  }
  while (cells.length > HOSTS.left) cells.splice(Math.floor(rnd() * cells.length), 1)
  const hosts = cells.map((p) => ({ p, to: Math.abs(p[1] - switches[0][1]) < Math.abs(p[1] - switches[1][1]) ? 0 : 1 }))
  for (let i = 0; i < HOSTS.bottom; i++) {
    const x = a + (b - a) * (i + 0.5) / HOSTS.bottom + (rnd() - 0.5) * 14
    hosts.push({ p: [x, i % 2 ? H - 26 : H - 98], to: x < (a + b) / 2 ? 2 : 3 })
  }
  for (let i = 0; i < HOSTS.right; i++) hosts.push({ p: [rx + (i % 2 ? 1 : -1) * pad * 0.31, H * [0.7, 0.77, 0.955][i >> 1]], to: -1 })
  hosts.forEach((h) => { h.s = s * (0.94 + 0.12 * rnd()); h.shade = rnd() })

  // Wires. The trunk runs along the bottom edge; three faint wires are all that crosses the middle.
  const trunk = [curve(switches[0], switches[1], 0.10), curve(switches[1], dns, -0.10), curve(dns, [a, low], 0.22), curve([a, low], switches[2]), curve(switches[2], switches[3]),
    curve(switches[3], [b, low]), curve([b, low], detector, 0.22), curve(detector, wallAt), curve(wallAt, foe)]
  const links = hosts.map((h) => (h.to < 0 ? curve(h.p, detector, 0.1) : curve(h.p, switches[h.to], (rnd() - 0.5) * 0.3)))
  const faint = [curve(switches[0], switches[3], -0.16), curve(switches[1], switches[2], -0.2), curve(switches[0], detector, -0.1)]
  const infected = hosts.findIndex((h) => h.to === 1 && h.p[1] > switches[1][1])
  const leak = route(links[infected], trunk[1], ...trunk.slice(2))
  const usual = hosts.map((h, i) => (h.to === 0 ? route(links[i], trunk[0], trunk[1]) : h.to === 1 ? route(links[i], trunk[1])
    : h.to === 2 ? route(links[i], [...trunk[3]].reverse(), [...trunk[2]].reverse()) : h.to === 3 ? route(links[i], trunk[5], trunk[6]) : route(links[i])))
  const near = []                                                // a few links between neighbours, as in the reference
  hosts.forEach((h, i) => hosts.slice(i + 1).forEach((o) => { const d = Math.hypot(h.p[0] - o.p[0], h.p[1] - o.p[1]); if (h.to === o.to && h.to < 2 && d < cell * 1.25) near.push(curve(h.p, o.p, 0.08)) }))
  return { pad, a, b, left, size, cell, switches, dns, detector, wall: wallAt, foe, foe2, hosts, links, trunk, faint: faint.map((p) => route(p)), near, infected, leak, usual,
    check: route(trunk[2], trunk[3], trunk[4], trunk[5], trunk[6], trunk[7]) }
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
  const weight = { SAFE: 1, ATTACK: 0, REVIEW: 0 }
  let target = "SAFE", col = null, frame = 0, last = 0, clock = 0, leaving = 0
  let W = 0, H = 0, dpr = 1, N = null, made = "", still = {}, halos = {}

  function layout() {
    W = window.innerWidth
    H = window.innerHeight
    const bar = document.querySelector('[data-testid="stSidebar"]')
    const edge = bar ? bar.getBoundingClientRect().right : 0
    const left = edge > 0 && edge < W * 0.5 ? edge : 0           // the scene starts beside the menu, not under it
    dpr = Math.min(window.devicePixelRatio || 1, 1.5)
    const now = [W, H, left, dpr, JSON.stringify(col)].join()
    if (now === made) return
    made = now
    canvas.width = Math.round(W * dpr)
    canvas.height = Math.round(H * dpr)
    N = plan(W, H, left)
    still = {}
    halos = {}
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

  // Everything that does not move, drawn once for each state.
  function picture(state) {
    if (still[state]) return still[state]
    const c = (still[state] = document.createElement("canvas"))
    c.width = canvas.width
    c.height = canvas.height
    const g = c.getContext("2d"), attack = state === "ATTACK", review = state === "REVIEW"
    g.setTransform(dpr, 0, 0, dpr, 0, 0)
    const tone = (k) => mix(mix(col.blue, col.aqua, k), col.amber, review ? 0.5 : 0), node = tone(0.25)
    const light = attack ? col.red : review ? col.amber : null

    halo(g, [N.left + N.pad * 0.5, H * 0.55], H * 0.55, col.blue, 0.22)
    halo(g, [W * 0.55, H * 1.15], W * 0.4, col.blue, 0.14)
    if (light) halo(g, N.foe, H * 0.55, light, attack ? 0.5 : 0.36)
    halo(g, N.wall, N.pad * 0.9, col.orange, 0.16)
    g.save()                                                     // floor lines of the reference, in the margins only
    g.beginPath()
    g.rect(N.left, 0, N.a - N.left, H)
    g.rect(N.b, 0, W - N.b, H)
    g.clip()
    for (let x = N.left; x < W; x += 48) trace(g, [[x, 0], [x, H]], css(node, 0.07), 1)
    for (let y = 0; y < H; y += 48) trace(g, [[N.left, y], [W, y]], css(node, 0.07), 1)
    g.restore()

    for (const p of N.near) trace(g, p, css(node, 0.28), 1)
    for (const p of N.links) trace(g, p, css(node, 0.5), 1.2)
    for (const p of N.trunk.slice(0, 8)) trace(g, p, css(node, 0.75), 2)
    for (const p of N.faint) trace(g, p.points, css(node, 0.26), 1)
    if (attack) {
      trace(g, N.leak.points, css(col.red, 0.28), 9)
      trace(g, N.leak.points, css(col.red), 2.4)
    }
    if (review) trace(g, N.trunk[8], css(col.amber), 2.4, [9, 8])   // a possible link that nobody has confirmed: no packet is ever drawn on it

    const foeColour = attack ? col.red : review ? col.amber : mix(col.muted, col.red, 0.25), foeSize = Math.min(0.85, N.pad * 0.72 / 128)
    g.globalAlpha = attack ? 0.75 : 0.45
    attacker(g, ...N.foe2, foeSize * 0.62, foeColour, attack)
    g.globalAlpha = attack || review ? 1 : 0.55
    attacker(g, ...N.foe, foeSize, foeColour, attack || review)
    g.globalAlpha = 1
    wall(g, N.wall[0] - N.pad * 0.04, N.wall[1], N.pad * 0.74, col.orange)                  // keeps its colour in every state: it stops nothing here

    g.globalAlpha = attack ? 0.75 : 1
    N.hosts.forEach((h, i) => { if (!(attack && i === N.infected)) workstation(g, ...h.p, h.s, tone(h.shade)) })
    g.globalAlpha = 1
    if (attack) {
      const h = N.hosts[N.infected]
      halo(g, h.p, 46 * N.size, col.red, 0.8)
      workstation(g, ...h.p, h.s * 1.12, col.red)
    }
    for (const p of N.switches) switchbox(g, ...p, 0.52 * N.size, node)
    const [x, y] = N.dns, s = 0.52 * N.size
    halo(g, N.dns, 90 * N.size, node, 0.4)
    rack(g, x - 46 * N.size, y - 14 * N.size, s * 0.82, node)
    rack(g, x + 42 * N.size, y - 14 * N.size, s * 0.82, node)
    rack(g, x - 3 * N.size, y + 4 * N.size, s, node)

    const [dx, dy] = N.detector, dc = light ?? col.aqua, u = N.size
    halo(g, N.detector, 80 * u, dc, 0.55)
    shape(g, `M${dx - 34 * u} ${dy + 34 * u}l${14 * u}${-9 * u}h${42 * u}l${14 * u} ${9 * u}l${-14 * u} ${9 * u}h${-42 * u}z`, css(EDGE), css(dc, 0.7), 1.4)
    hexagon(g, dx, dy, 34 * u, css(dc), css(DARK, 0.96), 2.6)
    hexagon(g, dx, dy, 28 * u, css(dc, 0.4), null, 1)
    return c
  }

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
    if (p[0] > N.a && p[0] < N.b) a *= 0.55                      // quiet behind the page
    ctx.globalAlpha = 1
    halo(ctx, p, r * 4.2, colour, 0.75 * a)
    ctx.globalAlpha = a
    ctx.fillStyle = css(mix(colour, [255, 255, 255], 0.35))
    ctx.beginPath()
    ctx.arc(p[0], p[1], r, 0, 7)
    ctx.fill()
    ctx.globalAlpha = 1
  }

  function draw() {
    const t = reduced.matches ? STILL_T : clock
    const { ATTACK: wa, REVIEW: wr } = weight, u = N.size
    const pulse = reduced.matches ? 0.7 : 0.5 + 0.5 * Math.sin(t * 2.6)
    ctx.setTransform(1, 0, 0, 1, 0, 0)
    ctx.clearRect(0, 0, canvas.width, canvas.height)
    for (const k in weight) if (weight[k] > 0.01) {
      ctx.globalAlpha = weight[k] * INTENSITY * (k === "ATTACK" ? 1.2 : 1)
      ctx.drawImage(picture(k), 0, 0)
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.globalAlpha = 1
    api.labels.length = 0

    // Ordinary DNS: a query goes to the resolver and its answer comes back. Some are checked by DEXAI and leave.
    const calm = 0.72 - 0.3 * wa, tint = (c) => mix(c, col.amber, wr * 0.35)
    N.usual.forEach((r, i) => {
      if (i % 2 || (wa > 0.5 && i === N.infected)) return
      const k = (t / (5 + (i % 5)) + i * 0.37) % 1.25
      if (k < 1) packet(along(r, k < 0.5 ? 2 * k : 2 - 2 * k), tint(k < 0.5 ? col.blue : col.aqua), calm, 2.2)
    })
    for (let i = 0; i < 4; i++) { const k = (t / 14 + i / 4) % 1; packet(along(N.check, k), tint(col.aqua), calm * Math.min(1, (1 - k) * 10), 2.2) }
    N.faint.forEach((r, i) => packet(along(r, (t / (16 + 3 * i) + i * 0.4) % 1), tint(col.blue), calm * 0.8, 1.8))

    // Small lights on the racks and the switches.
    const led = (x, y, i) => {
      ctx.globalAlpha = 0.7 * (reduced.matches ? 0.8 : 0.35 + 0.65 * (Math.sin(t * 2.8 + i * 1.7) > -0.2))
      ctx.fillStyle = css(i % 3 ? tint(col.aqua) : [74, 222, 128])
      ctx.fillRect(x - 1.2, y - 1.2, 2.4, 2.4)
    }
    const s = 0.52 * u
    for (const [x, y, z, n] of [[-46, -14, 0.82, 0], [42, -14, 0.82, 5], [-3, 4, 1, 10]])
      for (let i = 0; i < 5; i++) for (const q of [14, 23]) led(N.dns[0] + x * u + q * s * z, N.dns[1] + y * u + (-64.5 + 32 * i) * s * z, n + i + q)
    N.switches.forEach((p, n) => { led(p[0] + 32 * s, p[1] + s, n * 4); led(p[0] + 41 * s, p[1] + s, n * 4 + 2) })
    ctx.globalAlpha = 1

    const [dx, dy] = N.detector, signal = mix(mix(col.aqua, col.red, wa), col.amber, wr)
    if (wa > 0.01) {                                             // the tunnel: packets leave through DNS, and nothing stops them
      halo(ctx, N.hosts[N.infected].p, 40 * u, col.red, 0.5 * pulse * wa)
      halo(ctx, N.detector, 70 * u, col.red, 0.45 * pulse * wa)
      halo(ctx, N.foe, 70 * u, col.red, 0.3 * pulse * wa)
      if (!reduced.matches) { const k = (t * 0.55) % 1; hexagon(ctx, dx, dy, (34 + 26 * k) * u, css(col.red, 0.6 * wa * (1 - k))) }
      for (let i = 0; i < 22; i++) { const k = (t / 16 + i / 22) % 1; packet(along(N.leak, k), col.red, 0.9 * wa * Math.min(1, k * 20, (1 - k) * 20), 2.8) }
    }

    // Labels: in the margins only.
    const quiet = 0.8, [lx] = N.dns
    words("hosts", lx, Math.max(16, 0.075 * H - 40 * u), col.muted, quiet)
    words("switch", lx, N.switches[0][1] + 20 * u, col.muted, quiet, 10)
    words("DNS resolver", lx, N.dns[1] + 64 * u, col.muted, quiet)
    words("DEXAI", dx, dy, signal, 0.95, 14 * u, 700)
    words("detector", dx, dy + 54 * u, col.muted, quiet)
    words("firewall", N.wall[0], N.wall[1] + N.pad * 0.25 + 14, col.muted, quiet)
    words("blocks nothing", N.wall[0], N.wall[1] + N.pad * 0.25 + 28, mix(col.red, [255, 255, 255], 0.25), wa, 10)
    words("attacker", N.foe[0], N.foe[1] + 58 * Math.min(0.85, N.pad * 0.72 / 128) + 9, mix(mix(col.muted, col.red, wa), col.amber, wr), 0.6 + 0.35 * Math.max(wa, wr))
    words("▲ alert raised", dx, dy - 46 * u, mix(col.red, [255, 255, 255], 0.25), wa, N.pad < 130 ? 11 : 13, 700)
    words("infected host", N.hosts[N.infected].p[0] < lx - N.cell * 0.4 && N.pad < 130 ? lx : N.hosts[N.infected].p[0], N.hosts[N.infected].p[1] + 64 * N.hosts[N.infected].s, mix(col.red, [255, 255, 255], 0.25), wa, 11, 600)
    words("◆ unsure", dx, dy - 46 * u, col.amber, wr, N.pad < 130 ? 11 : 13, 700)

    if (wr > 0.01) {
      const q = [N.wall[0], N.wall[1] + (N.foe[1] - N.wall[1]) * 0.47], r = 14 * u
      halo(ctx, q, 40 * u, col.amber, (0.3 + 0.3 * pulse) * wr)
      ctx.globalAlpha = wr
      ctx.beginPath()
      ctx.arc(...q, r, 0, 7)
      ctx.fillStyle = css(DARK)
      ctx.fill()
      ctx.strokeStyle = css(col.amber)
      ctx.lineWidth = 1.8
      ctx.stroke()
      ctx.globalAlpha = 1
      words("?", q[0], q[1] + 1, col.amber, wr, 18 * u, 700)
    }

    // Long coded names, always towards the attacker. Behind the page they travel as plain packets, without text.
    const fixed = [...api.labels]
    if (wa > 0.01) NAMES.forEach((name, i) => {
      const k = (t / 24 + i / NAMES.length) % 1, [x, y] = along(N.leak, k), outer = x < N.a ? [N.left, N.a] : x > N.b ? [N.b, W] : null
      if (!outer) return
      const px = N.pad < 130 ? 9 : 10.5, font = `600 ${px}px Consolas, ui-monospace, monospace`
      ctx.font = font
      const room = x < N.a ? Math.max(56, (outer[1] - outer[0]) * 0.45) : outer[1] - outer[0] - 22
      let text = name
      while (text.length > 6 && ctx.measureText(text).width > room) text = text.replace(/…?$/, "").slice(0, -1) + "…"
      let a = wa * Math.min(1, k * 14, (1 - k) * 14, Math.abs(x - (x < N.a ? N.a : N.b)) / 14)
      const w = ctx.measureText(text).width + 12, mid = Math.min(outer[1] - 4 - w / 2, Math.max(outer[0] + 4 + w / 2, x))
      for (const l of fixed) if (l.x < mid + w / 2 && l.x + l.w > mid - w / 2) a *= Math.min(1, Math.max(0, (Math.abs(l.y + l.h / 2 - y) - l.h / 2 - px) / 10))   // a name fades where it would cover a label
      if (a < 0.02) return
      ctx.globalAlpha = 0.92 * a
      ctx.beginPath()
      ctx.roundRect(mid - w / 2, y - px * 0.85, w, px * 1.7, px * 0.85)
      ctx.fillStyle = css(mix(DARK, col.red, 0.28))
      ctx.fill()
      ctx.strokeStyle = css(col.red)
      ctx.lineWidth = 1.2
      ctx.stroke()
      ctx.textAlign = "center"
      ctx.textBaseline = "middle"
      ctx.fillStyle = css(col.ink)
      ctx.fillText(text, mid, y + 0.5)
      ctx.globalAlpha = 1
      api.labels.push({ text, x: mid - w / 2, y: y - px, w, h: 2 * px })
    })
  }

  function settle(dt) {
    const f = reduced.matches ? 1 : 1 - Math.exp(-dt / FADE_S)
    for (const k in weight) weight[k] += ((k === target ? 1 : 0) - weight[k]) * f
  }

  function tick(now) {
    if (reduced.matches) return run()                          // the change event can be missed
    frame = requestAnimationFrame(tick)
    if (now - last < FRAME_MS - 2) return
    const dt = Math.min(0.1, (now - last) / 1000)
    last = now
    clock += dt
    settle(dt)
    api.frames++
    draw()
  }

  function run() {                                             // one place decides: moving, one still picture, or nothing
    cancelAnimationFrame(frame)
    frame = 0
    if (!col || document.hidden) return
    layout()
    if (reduced.matches) { settle(0); draw() } else { last = performance.now(); frame = requestAnimationFrame(tick) }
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
    column: () => [N.a, N.b],
    count: () => N.hosts.length,
    weight,
    update(data) {
      clearTimeout(leaving)
      col = Object.fromEntries(Object.entries(data.colours).map(([k, v]) => [k, rgb(v)]))
      target = data.state in weight ? data.state : "SAFE"
      document.documentElement.dataset.dxState = data.state     // the accent colour of the page (ui.CSS)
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
