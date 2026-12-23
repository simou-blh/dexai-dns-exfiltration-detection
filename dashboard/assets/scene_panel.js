// A large, in-flow version of the DNS scene, for the Simulation page: the audience sees it plainly,
// left to right -- the PCs, the network's ordinary FIREWALL (lets DNS through, never blocks), the
// GARDIEN DEXAI frame with its three detectors (Rapide, Déguisement, Patient), and the path to the
// attacker or the Internet. Unlike the full-page background, this draws into its OWN canvas inside the
// component element (no fixed layer), so it is always visible as a panel. Decoration only: it shows the
// state, verdict and detector levels it is given; it reads nothing and decides nothing.
const FRAME_MS = 1000 / 30
const NAMES = ["mzxw6ytboi4dcmrt…", "nbswy3dpeb3w64tm…", "ov2gk5dfon2c4ylu…"]
const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16))
const mix = (a, b, k) => a.map((v, i) => v + (b[i] - v) * k)
const css = (c, a = 1) => `rgba(${c.map(Math.round).join(",")},${a})`
const DARK = [6, 10, 16], BODY = [20, 30, 44]
const LEVEL = { red: "red", amber: "amber", grey: "grey", idle: "blue" }

function hexagon(g, x, y, r, stroke, fill, w = 2) {
  g.beginPath()
  for (let i = 0; i < 6; i++) g.lineTo(x + r * Math.cos(i * Math.PI / 3 - Math.PI / 6), y + r * Math.sin(i * Math.PI / 3 - Math.PI / 6))
  g.closePath()
  if (fill) { g.fillStyle = fill; g.fill() }
  if (stroke) { g.strokeStyle = stroke; g.lineWidth = w; g.stroke() }
}

function pc(g, x, y, s, c) {
  g.strokeStyle = css(c, 0.8); g.fillStyle = css(mix(DARK, c, 0.25)); g.lineWidth = 1.5
  g.beginPath(); g.rect(x - 11 * s, y - 9 * s, 22 * s, 15 * s); g.fill(); g.stroke()
  g.beginPath(); g.moveTo(x - 4 * s, y + 6 * s); g.lineTo(x + 4 * s, y + 6 * s); g.lineTo(x + 6 * s, y + 11 * s); g.lineTo(x - 6 * s, y + 11 * s); g.closePath(); g.stroke()
}

function text(g, s, x, y, c, px, bold = 600, align = "center") {
  g.font = `${bold} ${px}px system-ui, "Segoe UI", sans-serif`
  g.textAlign = align; g.textBaseline = "middle"
  g.strokeStyle = css(DARK, 0.85); g.lineWidth = 3; g.lineJoin = "round"; g.strokeText(s, x, y)
  g.fillStyle = css(c); g.fillText(s, x, y)
}

function dot(g, x, y, r, c, a) {
  g.globalAlpha = a; g.fillStyle = css(mix(c, [255, 255, 255], 0.35)); g.beginPath(); g.arc(x, y, r, 0, 7); g.fill(); g.globalAlpha = 1
}

function lerp(a, b, k) { return [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k] }

function create(parentElement) {
  const host = parentElement.host || parentElement
  const canvas = document.createElement("canvas")
  canvas.style.cssText = "width:100%;display:block;border-radius:14px"
  parentElement.appendChild(canvas)
  const ctx = canvas.getContext("2d")
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)")
  let col = null, data = null, W = 0, H = 0, dpr = 1, raf = 0, t = 0, last = 0

  function size() {
    const w = Math.max(320, Math.round(host.clientWidth || host.getBoundingClientRect().width || 960))
    const h = 360
    dpr = Math.min(window.devicePixelRatio || 1, 2)
    if (w === W && h === H) return
    W = w; H = h
    canvas.style.height = h + "px"
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr)
  }

  function node(u, v) { return [u * W, v * H] }

  function draw() {
    if (!col || !data) return
    const dets = data.detectors || [], attack = data.state === "ATTACK", review = data.state === "REVIEW"
    const pulse = reduced.matches ? 0.8 : 0.5 + 0.5 * Math.sin(t * 2.4)
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    ctx.clearRect(0, 0, W, H)
    const gBg = ctx.createLinearGradient(0, 0, 0, H); gBg.addColorStop(0, css([10, 14, 21])); gBg.addColorStop(1, css([6, 9, 14]))
    ctx.fillStyle = gBg; ctx.beginPath(); ctx.roundRect(0, 0, W, H, 14); ctx.fill()

    const pcs = node(0.08, 0.5), gate = node(0.30, 0.5), exit = node(0.93, 0.5)
    const fwX = 0.30 * W, box = { x0: 0.40 * W, x1: 0.80 * W, y0: 0.10 * H, y1: 0.90 * H }
    const cx = (box.x0 + box.x1) / 2
    const dpos = [node(0, 0.28), node(0, 0.5), node(0, 0.72)].map((p) => [cx, p[1]])

    // flow lines PCs -> gate -> each detector -> exit
    const line = (a, b, c, w, dash = []) => { ctx.strokeStyle = c; ctx.lineWidth = w; ctx.setLineDash(dash); ctx.beginPath(); ctx.moveTo(...a); ctx.lineTo(...b); ctx.stroke(); ctx.setLineDash([]) }
    line(pcs, gate, css(col.aqua, 0.45), 1.6)
    dpos.forEach((p) => { line(gate, p, css(col.aqua, 0.4), 1.4); line(p, exit, css(col.aqua, 0.4), 1.4) })

    // PCs
    for (let i = 0; i < 6; i++) { const [x, y] = [pcs[0] + (i % 2 ? 24 : -24), pcs[1] + (Math.floor(i / 2) - 1) * 46]; pc(ctx, x, y, 1.1, attack && i === 2 ? col.red : mix(col.blue, col.aqua, 0.3)) }
    text(ctx, "PC", pcs[0], pcs[1] + 92, mix(col.muted, [255, 255, 255], 0.3), 14, 700)

    // the ordinary firewall: one vertical wall with a gap for DNS, never red
    const fwT = 0.12 * H, fwB = 0.88 * H, gapH = 46
    ctx.fillStyle = css(mix(DARK, col.orange, 0.2)); ctx.strokeStyle = css(col.orange, 0.85); ctx.lineWidth = 2
    for (const [a, b] of [[fwT, gate[1] - gapH / 2], [gate[1] + gapH / 2, fwB]]) { ctx.beginPath(); ctx.rect(fwX - 11, a, 22, b - a); ctx.fill(); ctx.stroke() }
    for (let y = fwT; y < fwB; y += 14) { if (y > gate[1] - gapH / 2 && y < gate[1] + gapH / 2) continue; ctx.strokeStyle = css(col.orange, 0.4); ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(fwX - 11, y); ctx.lineTo(fwX + 11, y); ctx.stroke() }
    text(ctx, "pare-feu du réseau", fwX, fwB + 20, mix(col.muted, [255, 255, 255], 0.3), 13, 700)
    text(ctx, "laisse tout passer · ne bloque pas", fwX, fwB + 38, col.muted, 11, 500)

    // the Gardien DEXAI frame
    ctx.strokeStyle = css(col.aqua, 0.55); ctx.lineWidth = 1.6; ctx.setLineDash([6, 7]); ctx.beginPath(); ctx.roundRect(box.x0, box.y0, box.x1 - box.x0, box.y1 - box.y0, 14); ctx.stroke(); ctx.setLineDash([])
    text(ctx, "Gardien DEXAI", cx, box.y0 - 14, mix(col.aqua, [255, 255, 255], 0.3), 15, 700)
    const vcol = attack ? col.red : review ? col.amber : data.state === "NONE" ? col.muted : col.blue
    text(ctx, (data.verdict || "").toUpperCase(), cx, box.y1 + 18, mix(vcol, [255, 255, 255], 0.3), 14, 700)

    // leak path: ONE red path that crosses every detector that really fired, in order, to the attacker
    const fired = dets.map((d, i) => (d.level === "red" && dpos[i] ? i : -1)).filter((i) => i >= 0)
    const lastIdx = fired[fired.length - 1]
    if (attack && fired.length) {
      const pts = [[pcs[0] + 24, pcs[1] - 46], gate, ...fired.map((i) => dpos[i]), exit]
      ctx.strokeStyle = css(col.red); ctx.lineWidth = 2.4; ctx.beginPath(); pts.forEach((p, i) => i ? ctx.lineTo(...p) : ctx.moveTo(...p)); ctx.stroke()
      const seg = (t * 0.25) % 1, n = pts.length - 1, si = Math.min(n - 1, Math.floor(seg * n)), p = lerp(pts[si], pts[si + 1], seg * n - si)
      dot(ctx, p[0], p[1], 3.4, col.red, 0.95)
      // two short coded names leave towards the attacker, half a path apart; they fade before the attacker and its label
      if (!reduced.matches) NAMES.slice(0, 2).forEach((nm, i) => {
        const k = (t / 6 + i / 2) % 1, q = lerp([box.x1 + 8, dpos[lastIdx][1]], exit, k)
        ctx.globalAlpha = Math.max(0, Math.min(1, k * 6, (0.72 - k) * 6))
        if (ctx.globalAlpha > 0.02) text(ctx, nm.slice(0, 10) + "…", q[0], q[1] - 14, col.ink, 10, 600)
        ctx.globalAlpha = 1
      })
    }

    // the three detectors: name to the LEFT of the hex, status + watch window to the RIGHT (no overlap)
    dets.forEach((d, i) => {
      const [x, y] = dpos[i], c = col[LEVEL[d.level]] || col.blue, grey = d.level === "grey", on = d.level === "red" || d.level === "amber"
      if (on) { ctx.globalAlpha = (d.level === "red" ? 0.5 : 0.34) * (0.6 + 0.4 * pulse); hexagon(ctx, x, y, 42, null, css(c)); ctx.globalAlpha = 1 }
      hexagon(ctx, x, y, 22, css(c, grey ? 0.5 : 1), css(DARK, 0.96), grey ? 1.6 : 2.6)
      // every line leaves a hexagon towards the exit (Rapide: down, Déguisement: flat, Patient: up) and arrives from the
      // firewall the other way, so each label sits on the side where no line passes
      const up = i < 2, ny = y + (up ? -13 : 13), a = up ? y - 21 : y + 9, b = up ? y - 7 : y + 23
      text(ctx, d.name, x - 34, ny, mix(c, [255, 255, 255], 0.3), 13, 700, "right")
      const rx = x + 34
      if (d.level === "red") { text(ctx, "▲ alerte", rx, a, mix(col.red, [255, 255, 255], 0.3), 12, 700, "left"); text(ctx, d.sub, rx, b, col.muted, 11, 500, "left") }
      else if (d.level === "amber") { text(ctx, "◆ à vérifier", rx, a, mix(col.amber, [255, 255, 255], 0.3), 12, 700, "left"); text(ctx, d.sub, rx, b, col.muted, 11, 500, "left") }
      else if (grey) { text(ctx, "en attente", rx, a, col.grey, 12, 700, "left"); if (d.note) text(ctx, d.note, rx, b, col.muted, 10, 500, "left") }
      else text(ctx, d.sub, rx, up ? y - 14 : y + 14, col.muted, 11, 500, "left")
    })

    // moving packets on the normal flow (coloured, never stopped)
    if (!reduced.matches) dpos.forEach((p, i) => { for (let j = 0; j < 2; j++) { const k = (t * 0.3 + i * 0.3 + j * 0.5) % 1; const q = k < 0.5 ? lerp(gate, p, k * 2) : lerp(p, exit, (k - 0.5) * 2); dot(ctx, q[0], q[1], 2.6, review ? col.amber : k < 0.5 ? col.blue : col.aqua, 0.7) } })

    // the far right: attacker during an attack, otherwise the Internet
    if (attack) {
      ctx.globalAlpha = 0.22 * pulse; hexagon(ctx, exit[0], exit[1], 40, null, css(col.red)); ctx.globalAlpha = 1
      ctx.strokeStyle = css(col.red, 0.9); ctx.fillStyle = css(mix(DARK, col.red, 0.25)); ctx.lineWidth = 2
      ctx.beginPath(); ctx.arc(exit[0], exit[1] - 8, 14, Math.PI, 0); ctx.lineTo(exit[0] + 16, exit[1] + 12); ctx.lineTo(exit[0] - 16, exit[1] + 12); ctx.closePath(); ctx.fill(); ctx.stroke()
      text(ctx, "attaquant", exit[0], exit[1] + 34, mix(col.red, [255, 255, 255], 0.3), 13, 700)
    } else {
      const c = review ? col.amber : col.muted
      ctx.strokeStyle = css(c, 0.8); ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(exit[0], exit[1], 20, 0, 7); ctx.stroke()
      ctx.beginPath(); ctx.moveTo(exit[0] - 20, exit[1]); ctx.lineTo(exit[0] + 20, exit[1]); ctx.moveTo(exit[0], exit[1] - 20); ctx.lineTo(exit[0], exit[1] + 20); ctx.stroke()
      text(ctx, "Internet", exit[0], exit[1] + 34, mix(col.muted, [255, 255, 255], 0.3), 13, 700)
    }
  }

  function tick(now) {
    if (reduced.matches) { draw(); return }
    raf = requestAnimationFrame(tick)
    if (now - last < FRAME_MS - 2) return
    t += Math.min(0.1, (now - last) / 1000); last = now; draw()
  }

  function run() { cancelAnimationFrame(raf); raf = 0; size(); if (reduced.matches || document.hidden) { draw(); return } last = performance.now(); raf = requestAnimationFrame(tick) }
  const ro = new ResizeObserver(run); ro.observe(host)
  document.addEventListener("visibilitychange", run)
  reduced.addEventListener("change", run)
  return {
    update(next) { col = Object.fromEntries(Object.entries(next.colours).map(([k, v]) => [k, rgb(v)])); data = next; run() },
    destroy() { cancelAnimationFrame(raf); ro.disconnect(); document.removeEventListener("visibilitychange", run); reduced.removeEventListener("change", run); canvas.remove() },
  }
}

export default function ({ data, parentElement }) {
  const key = "__dexaiScenePanel"
  let inst = parentElement[key]
  if (!inst) inst = parentElement[key] = create(parentElement)
  inst.update(data)
  return () => { if (parentElement[key]) { parentElement[key].destroy(); delete parentElement[key] } }
}
