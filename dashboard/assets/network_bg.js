// Animated DNS scene behind the dashboard. Decoration only: it receives a state and colours, and reads nothing else.
// Drawn after the owner's reference page (isometric racks, small workstations, brick wall, hooded attacker), with the story of DEXAI:
// hosts > switches > DNS resolver > DEXAI > firewall > attacker. One composition fills the window.
// Nothing here is ever drawn as blocked: DEXAI is dry-run only, so an attack shows "alert raised" and the packets still leave.
// One layer per page (window[KEY]); Streamlit calls the default export again when the state changes.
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

function plan(W, H, left) {
  const w = W - left, K = Math.min(w / 1280, H / 700), pad = Math.max(0, w - CONTENT) / 2 + PADDING      // K: size of the objects, 1 in the reference
  const rnd = seeded(20260), xy = (u, v) => [left + u * w, v * H], gap = (p, q) => Math.hypot(p[0] - q[0], p[1] - q[1])
  const dns = xy(0.565, 0.13), detector = xy(0.695, 0.13), foe = [W - pad / 2, 0.37 * H]
  const walls = [xy(0.815, 0.13), xy(0.83, 0.54), xy(0.815, 0.86)]
  const foes = [[foe, Math.min(0.95 * K, pad * 0.9 / 128)], [[W - pad * 0.55, 0.64 * H], Math.min(0.62 * K, pad * 0.8 / 128)], [[W - pad * 0.45, 0.9 * H], Math.min(0.78 * K, pad * 0.9 / 128)]]
  const roots = { A: xy(0.17, 0.31), B: xy(0.36, 0.33), C: xy(0.15, 0.76), D: xy(0.36, 0.9), E: xy(0.6, 0.4), F: xy(0.63, 0.88), hub: xy(0.39, 0.61), hub2: xy(0.66, 0.64) }
  const pairs = [["A", "B", 0.06], ["C", "hub", -0.08], ["D", "hub", 0.1], ["hub", "B", -0.1], ["F", "hub2", 0.08], ["hub2", "E", -0.08], ["hub", "hub2", 0.08]]
  const wire = Object.fromEntries(pairs.map(([a, b, bend]) => [a + b, curve(roots[a], roots[b], bend)]))
  wire.BDNS = curve(roots.B, dns, 0.08)
  wire.EDNS = curve(roots.E, dns, 0.06)
  const way = { A: ["AB", "BDNS"], B: ["BDNS"], C: ["Chub", "hubB", "BDNS"], D: ["Dhub", "hubB", "BDNS"], E: ["EDNS"], F: ["Fhub2", "hub2E", "EDNS"], hub: ["hubB", "BDNS"], hub2: ["hub2E", "EDNS"] }
  const exit = [curve(dns, detector), curve(detector, walls[0]), curve(walls[0], foe, -0.35)]
  const gates = [curve(roots.hub2, walls[1], 0.06), curve(roots.F, walls[2], -0.06)]

  // Workstations: spread evenly over the inside of the network, with air around the larger nodes. The first one is the infected host.
  const keep = [[dns, 120], [detector, 100], [roots.hub, 125], [roots.hub2, 95], ...["A", "B", "C", "D", "E", "F"].map((k) => [roots[k], 62])]
  const hosts = [{ p: [left + pad * 0.48, 0.47 * H] }]
  while (hosts.length < HOSTS) {
    let best = null, far = -1
    for (let i = 0; i < 60; i++) {
      const u = 0.025 + 0.715 * rnd(), v = 0.06 + 0.88 * rnd(), p = xy(u, v)
      if ((u > 0.47 && v < 0.27) || keep.some(([q, r]) => gap(p, q) < r * K)) continue
      const d = Math.min(...hosts.map((h) => gap(h.p, p)))
      if (d > far) { far = d; best = p }
    }
    if (best) hosts.push({ p: best })
  }
  hosts.forEach((h, i) => { h.s = K * (0.38 + 0.08 * (h.p[1] / H)); h.shade = (i * 7 % 3) / 2; h.root = Object.keys(roots).reduce((a, b) => (gap(h.p, roots[a]) <= gap(h.p, roots[b]) ? a : b)); h.d = gap(h.p, roots[h.root]) })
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
  hosts.forEach((h, i) => hosts.slice(i + 1).filter((o) => gap(o.p, h.p) < 118 * K).slice(0, 3).forEach((o) => mesh.push(curve(h.p, o.p, (rnd() - 0.5) * 0.2))))
  return { K, pad, left, w, dns, detector, walls, foe, foes, roots, hosts, links, mesh, wires: Object.values(wire), exit, gates: gates.map((p) => route(p)),
    leak: route(...hosts[0].path, ...exit), out: route(...exit), check: route(exit[0], exit[1]), usual: hosts.map((h) => route(...h.path)) }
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
  let target = "SAFE", col = null, walls = [], wallsKey = "", frame = 0, last = 0, clock = 0, leaving = 0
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
    const g = c.getContext("2d"), attack = state === "ATTACK", review = state === "REVIEW", K = N.K
    g.setTransform(dpr, 0, 0, dpr, 0, 0)
    const tone = (k) => mix(mix(col.blue, col.aqua, k), col.amber, review ? 0.5 : 0), node = tone(0.25)
    const light = attack ? col.red : review ? col.amber : null

    halo(g, N.roots.hub, 620 * K, col.blue, 0.42)                // the lights of the reference: network, wall, attacker
    halo(g, N.walls[0], 230 * K, col.orange, 0.2)
    halo(g, N.walls[1], 260 * K, col.orange, 0.2)
    if (light) halo(g, N.foe, (attack ? 240 : 360) * K, light, attack ? 0.28 : 0.4)   // under attack the red is a thin glow, not a broad wash
    for (let x = N.left; x < W; x += 48) trace(g, [[x, 0], [x, H]], css(node, 0.06), 1)
    for (let y = 0; y < H; y += 48) trace(g, [[N.left, y], [W, y]], css(node, 0.06), 1)
    trace(g, [N.walls[0], N.walls[1], N.walls[2], [N.walls[2][0], H]], css(col.orange, 0.4), 1.4, [3, 9])   // the perimeter

    for (const p of N.mesh) trace(g, p, css(node, 0.26), 1)
    for (const p of N.links) trace(g, p, css(node, 0.5), 1.3)
    for (const p of [...N.wires, ...N.exit.slice(0, 2), ...N.gates.map((r) => r.points)]) trace(g, p, css(node, 0.75), 2)
    if (attack) {
      trace(g, N.leak.points, css(col.red, 0.16), 5)
      trace(g, N.leak.points, css(col.red), 2.2)
    }
    if (review) trace(g, N.exit[2], css(col.amber), 2.6, [9, 8])   // a possible link that nobody has confirmed: no packet is ever drawn on it

    const foeColour = attack ? col.red : review ? col.amber : mix(col.muted, col.red, 0.25)
    N.foes.forEach(([p, s], i) => {
      g.globalAlpha = i ? (attack ? 0.7 : 0.45) : light ? 1 : 0.6
      attacker(g, ...p, s, foeColour, attack || (review && !i))
    })
    g.globalAlpha = 1
    N.walls.forEach((p, i) => {                                  // one detector per wall; red only where that detector decided MALICIOUS; v11 is the lab, not yet run
      const info = walls[i] || {}
      wall(g, ...p, (i ? 118 : 84) * K, info.red ? col.red : info.pending ? col.grey : col.orange)
    })

    g.globalAlpha = attack ? 0.8 : 1
    ;[...N.hosts].sort((a, b) => a.p[1] - b.p[1]).forEach((h) => { if (!attack || h !== N.hosts[0]) workstation(g, ...h.p, h.s, tone(h.shade)) })
    g.globalAlpha = 1
    if (attack) {
      halo(g, N.hosts[0].p, 62 * K, col.red, 0.45)
      workstation(g, ...N.hosts[0].p, N.hosts[0].s * 1.15, col.red)
    }
    for (const k of "ABCDEF") switchbox(g, ...N.roots[k], 0.6 * K, node)
    for (const [p, s, glow] of clusters()) {
      halo(g, p, 230 * s, node, glow)
      rack(g, p[0] - 88 * s, p[1] - 22 * s, s * 0.82, node)
      rack(g, p[0] + 82 * s, p[1] - 22 * s, s * 0.82, node)
      rack(g, p[0] - 3 * s, p[1] + 8 * s, s, node)
    }

    const [dx, dy] = N.detector, dc = light ?? col.aqua
    halo(g, N.detector, 100 * K, dc, 0.6)
    shape(g, `M${dx - 38 * K} ${dy + 38 * K}l${15 * K}${-9 * K}h${46 * K}l${15 * K} ${9 * K}l${-15 * K} ${9 * K}h${-46 * K}z`, css(EDGE), css(dc, 0.7), 1.4)
    hexagon(g, dx, dy, 38 * K, css(dc), css(DARK, 0.96), 2.6)
    hexagon(g, dx, dy, 32 * K, css(dc, 0.4), null, 1)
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

  function draw() {
    const t = reduced.matches ? STILL_T : clock
    const { ATTACK: wa, REVIEW: wr } = weight, K = N.K, small = K < 1
    const pulse = reduced.matches ? 0.7 : 0.5 + 0.5 * Math.sin(t * 2.6)
    ctx.setTransform(1, 0, 0, 1, 0, 0)
    ctx.clearRect(0, 0, canvas.width, canvas.height)
    for (const k in weight) if (weight[k] > 0.01) {
      ctx.globalAlpha = weight[k] * INTENSITY
      ctx.drawImage(picture(k), 0, 0)
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.globalAlpha = 1
    api.labels.length = 0

    // Ordinary DNS: a query goes to the resolver and its answer comes back. Some are checked by DEXAI.
    const calm = 0.75 - 0.3 * wa, tint = (c) => mix(c, col.amber, wr * 0.35), r0 = 2.1 + 0.6 * K
    N.usual.forEach((r, i) => {
      if (i % 2 === 0) return
      const k = (t * 85 * K / r.length + i * 0.37) % 1.1
      if (k < 1) packet(along(r, k < 0.5 ? 2 * k : 2 - 2 * k), tint(k < 0.5 ? col.blue : col.aqua), calm, r0 * 0.85)
    })
    for (let i = 0; i < 3; i++) { const k = (t / 7 + i / 3) % 1; packet(along(N.check, k), tint(col.aqua), calm * Math.min(1, (1 - k) * 10), r0 * 0.85) }
    N.gates.forEach((r, n) => { for (let i = 0; i < 2; i++) { const k = (t / 6 + i / 2 + n * 0.3) % 1; packet(along(r, k), tint(col.blue), calm * Math.min(1, (1 - k) * 10), r0 * 0.85) } })

    // Small lights on the racks and the switches.
    const led = (x, y, i, d) => {
      ctx.globalAlpha = 0.7 * (reduced.matches ? 0.8 : 0.35 + 0.65 * (Math.sin(t * 2.8 + i * 1.7) > -0.2))
      ctx.fillStyle = css(i % 3 ? tint(col.aqua) : [74, 222, 128])
      ctx.fillRect(x - d / 2, y - d / 2, d, d)
    }
    clusters().forEach(([p, s], m) => {
      for (const [x, y, z] of [[-88, -22, 0.82], [82, -22, 0.82], [-3, 8, 1]])
        for (let i = 0; i < 5; i++) for (const q of [14, 23]) led(p[0] + (x + q * z) * s, p[1] + (y + (-64.5 + 32 * i) * z) * s, m * 7 + x + i + q, 5 * s)
    })
    ;[..."ABCDEF"].forEach((k, n) => { for (const q of [32, 41]) led(N.roots[k][0] + q * 0.6 * K, N.roots[k][1] + 0.6 * K, n * 4 + q, 3 * K) })
    ctx.globalAlpha = 1

    const [dx, dy] = N.detector, signal = mix(mix(col.aqua, col.red, wa), col.amber, wr), victim = N.hosts[0]
    if (wa > 0.01) {                                             // the tunnel: packets leave through DNS, and nothing stops them
      halo(ctx, victim.p, 44 * K, col.red, 0.28 * pulse * wa)
      halo(ctx, N.detector, 72 * K, col.red, 0.26 * pulse * wa)
      halo(ctx, N.foe, 92 * K, col.red, 0.18 * pulse * wa)
      if (!reduced.matches) { const k = (t * 0.55) % 1; hexagon(ctx, dx, dy, (38 + 28 * k) * K, css(col.red, 0.6 * wa * (1 - k))) }
      for (let i = 0; i < 20; i++) { const k = (t / 14 + i / 20) % 1; packet(along(N.leak, k), col.red, 0.95 * wa * Math.min(1, k * 20, (1 - k) * 20), r0 * 1.15) }
    }

    // Labels on the key nodes only.
    const px = small ? 11 : 13, bright = (c) => mix(c, [255, 255, 255], 0.3)
    words("DNS resolver", N.dns[0], N.dns[1] - 54 * K - 12, bright(col.muted), 0.85, px)
    words("DEXAI", dx, dy, signal, 1, 16 * K, 700)
    N.walls.forEach((p, i) => {                                   // each wall carries its detector, written below the wall so it stays clear of the top-right toolbar
      const info = walls[i] || {}, below = p[1] + (i ? 118 : 84) * K * 0.625 + px + 6
      words(`firewall · ${info.label || ""}`, p[0], below, info.red ? bright(col.red) : bright(col.muted), 0.85, px)
      if (info.pending) words("lab, pending", p[0], below + px + 3, bright(col.muted), 0.85, px - 1, 600)
      else words("blocks nothing", p[0], below + px + 3, bright(col.red), Math.max(wa, info.red ? 1 : 0), px - 1, 600)
    })
    words("attacker", N.foe[0], N.foe[1] + 58 * N.foes[0][1] + 12, mix(mix(bright(col.muted), bright(col.red), wa), col.amber, wr), 0.7 + 0.3 * Math.max(wa, wr), px)
    words("infected host", victim.p[0], victim.p[1] + 62 * victim.s + 11, bright(col.red), wa, 11, 600)
    words("▲ alert raised", dx, dy - 38 * K - 13, bright(col.red), wa, px + 1, 700)
    words("◆ unsure", dx, dy - 38 * K - 13, col.amber, wr, px + 1, 700)

    if (wr > 0.01) {
      const q = along(route(N.exit[2]), 0.5), r = 17 * K
      halo(ctx, q, 50 * K, col.amber, (0.3 + 0.3 * pulse) * wr)
      ctx.globalAlpha = wr
      ctx.beginPath()
      ctx.arc(...q, r, 0, 7)
      ctx.fillStyle = css(DARK)
      ctx.fill()
      ctx.strokeStyle = css(col.amber)
      ctx.lineWidth = 2
      ctx.stroke()
      ctx.globalAlpha = 1
      words("?", q[0], q[1] + 1, col.amber, wr, 21 * K, 700)
    }

    // Coded names on the way out, readable between two nodes and faded where they would cover a node.
    const nodes = [[N.dns, 70], [N.detector, 46], [N.walls[0], 54], [N.foe, 60]]
    if (wa > 0.01) NAMES.forEach((name, i) => {
      const k = (t / 18 + i / NAMES.length) % 1, [x, y] = along(N.out, k), fs = small ? 9 : 10.5
      ctx.font = `600 ${fs}px Consolas, ui-monospace, monospace`
      const text = name.slice(0, 10) + "…", w = ctx.measureText(text).width + 12
      let a = wa
      for (const [p, r] of nodes) a *= Math.min(1, Math.max(0, (Math.hypot(x - p[0], y - p[1]) - r * K) / (14 * K)))
      if (a < 0.02) return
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
    })

    // A soft dark lens over the content column: the scene stays bright in the side margins and dims to about a third behind the text.
    const cx = N.left + (W - N.left) / 2, cy = H / 2, span = W - N.left
    const lens = ctx.createRadialGradient(cx, cy, Math.min(span, H) * 0.1, cx, cy, Math.max(span, H) * 0.62)
    lens.addColorStop(0, css(DARK, 0.42))
    lens.addColorStop(0.55, css(DARK, 0.26))
    lens.addColorStop(1, css(DARK, 0))
    ctx.fillStyle = lens
    ctx.fillRect(N.left, 0, span, H)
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
    count: () => N.hosts.length,
    weight,
    update(data) {
      clearTimeout(leaving)
      col = Object.fromEntries(Object.entries(data.colours).map(([k, v]) => [k, rgb(v)]))
      const key = JSON.stringify(data.walls || [])
      if (key !== wallsKey) { wallsKey = key; walls = data.walls || []; still = {} }   // a wall's colour follows its detector, so a new decision redraws the still picture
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
