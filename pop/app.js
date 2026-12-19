import {
  encodeBytes,
  frameToCells,
  createReader,
  luminancesToCells,
} from "./codec.js";

const $ = (id) => document.getElementById(id);
const msg = $("msg");
const pass = $("pass");
const hold = $("hold");
const holdVal = $("holdVal");
const night = $("night");
const beacon = $("beacon");
const lensText = $("lensText");
const frameMeta = $("frameMeta");
const showBtn = $("showBtn");
const readBtn = $("readBtn");
const showPane = $("show");
const readPane = $("read");
const camBtn = $("cam");
const camText = $("camText");
const camPass = $("camPass");
const camMeta = $("camMeta");
const video = $("vid");

const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
const lens = createReader();
const eye = createReader();

let words = [];
let frameIndex = 0;
let clockOn = false;
let timer = 0;
let red = false;
let sealing = 0;
let camOn = false;
let camStream = null;
let camRaf = 0;
const sampleCanvas = document.createElement("canvas");
sampleCanvas.width = 90;
sampleCanvas.height = 90;
const sampleCtx = sampleCanvas.getContext("2d", { willReadFrequently: true });

function holdMs() {
  const slider = Number(hold.value);
  return reduceMotion ? Math.max(400, slider) : slider;
}

function layoutOf(size) {
  const pad = size * 0.11;
  const gap = size * 0.055;
  const cell = (size - pad * 2 - gap * 4) / 5;
  return { pad, gap, cell };
}

function round(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

function draw(cells) {
  const css = beacon.clientWidth || 320;
  const dpr = Math.min(2, devicePixelRatio || 1);
  beacon.width = Math.round(css * dpr);
  beacon.height = Math.round(css * dpr);
  const ctx = beacon.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, css, css);
  ctx.fillStyle = "#07090d";
  round(ctx, 0, 0, css, css, 22);
  ctx.fill();
  const { pad, gap, cell } = layoutOf(css);
  const on = red ? "#ff4d3a" : "#ffb000";
  const off = "#1a2230";
  for (let i = 0; i < 25; i++) {
    const r = Math.floor(i / 5);
    const c = i % 5;
    const x = pad + c * (cell + gap);
    const y = pad + r * (cell + gap);
    ctx.fillStyle = cells[i] ? on : off;
    round(ctx, x, y, cell, cell, Math.max(5, cell * 0.22));
    ctx.fill();
    if (!cells[i]) {
      ctx.strokeStyle = "#2a3548";
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }
  }
  beacon.dataset.dpr = String(dpr);
}

function readCanvas() {
  const css = beacon.clientWidth || 320;
  const dpr = Number(beacon.dataset.dpr || 1);
  const ctx = beacon.getContext("2d");
  const img = ctx.getImageData(0, 0, beacon.width, beacon.height);
  const { pad, gap, cell } = layoutOf(css);
  const lumas = [];
  for (let i = 0; i < 25; i++) {
    const r = Math.floor(i / 5);
    const c = i % 5;
    const x = (pad + c * (cell + gap) + cell * 0.32) * dpr;
    const y = (pad + r * (cell + gap) + cell * 0.32) * dpr;
    const s = cell * 0.36 * dpr;
    let sum = 0;
    let n = 0;
    const x0 = Math.max(0, Math.floor(x));
    const y0 = Math.max(0, Math.floor(y));
    const x1 = Math.min(img.width, Math.ceil(x + s));
    const y1 = Math.min(img.height, Math.ceil(y + s));
    for (let py = y0; py < y1; py += 2) {
      for (let px = x0; px < x1; px += 2) {
        const o = (py * img.width + px) * 4;
        sum += 0.299 * img.data[o] + 0.587 * img.data[o + 1] + 0.114 * img.data[o + 2];
        n++;
      }
    }
    lumas.push(n ? sum / n : 0);
  }
  return luminancesToCells(lumas);
}

async function deriveKey(passphrase, iv) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: iv, iterations: 20000, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function seal(text, passphrase) {
  const enc = new TextEncoder();
  const plain = enc.encode(text);
  if (!passphrase) return { payload: plain, flags: 0 };
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, iv);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
  const payload = new Uint8Array(iv.length + ct.length);
  payload.set(iv, 0);
  payload.set(ct, iv.length);
  return { payload, flags: 1 };
}

async function openSeal(packed, passphrase) {
  if (!(packed.flags & 1)) return new TextDecoder().decode(packed.payload);
  if (!passphrase) throw new Error("sealed");
  if (packed.payload.length < 12 + 16) throw new Error("short");
  const iv = packed.payload.slice(0, 12);
  const ct = packed.payload.slice(12);
  const key = await deriveKey(passphrase, iv);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new TextDecoder().decode(plain);
}

function stopLoop() {
  clearTimeout(timer);
}

function tick() {
  if (!words.length) return;
  clockOn = !clockOn;
  const cells = frameToCells(words[frameIndex], clockOn);
  draw(cells);
  const seen = readCanvas();
  if (seen) {
    const packed = lens.perfect(seen);
    showLens(packed);
  } else if (lensText.dataset.locked !== "1") {
    lensText.textContent = "LENS LOST THE CARD";
  }
  frameIndex = (frameIndex + 1) % words.length;
  timer = setTimeout(tick, holdMs());
}

function showLens(packed) {
  if (!packed) {
    if (lensText.dataset.locked !== "1") lensText.textContent = "LOCKING ONTO THE CARD";
    return;
  }
  const phrase = pass.value;
  openSeal(packed, phrase)
    .then((text) => {
      lensText.dataset.locked = "1";
      lensText.textContent = text || "—";
      lensText.classList.remove("bad");
    })
    .catch(() => {
      lensText.dataset.locked = "0";
      lensText.textContent = phrase ? "SEALED — PASSPHRASE REJECTED" : "SEALED CARD";
      lensText.classList.add("bad");
    });
}

async function rebuild() {
  const mine = ++sealing;
  stopLoop();
  lens.reset();
  lensText.dataset.locked = "0";
  lensText.classList.remove("bad");
  const text = msg.value.trim();
  if (!text) {
    words = [];
    draw(frameToCells(0, false));
    lensText.textContent = "TYPE A MESSAGE";
    frameMeta.textContent = "The card stays dark until there is something to send.";
    return;
  }
  lensText.textContent = pass.value ? "SEALING" : "LOCKING ONTO THE CARD";
  try {
    const sealed = await seal(text, pass.value);
    if (mine !== sealing) return;
    const bits = encodeBytes(sealed.payload, sealed.flags);
    words = bits;
    frameIndex = 0;
    clockOn = false;
    const seconds = (words.length * holdMs()) / 1000;
    frameMeta.textContent = `${words.length} pictures · ${seconds.toFixed(1)}s loop · ${sealed.flags ? "AES-GCM" : "open"} · ${sealed.payload.length} bytes`;
    requestAnimationFrame(() => tick());
  } catch (err) {
    lensText.textContent = err.message || "Could not build the card";
    lensText.classList.add("bad");
  }
}

function setMode(mode) {
  const reading = mode === "read";
  showPane.hidden = reading;
  readPane.hidden = !reading;
  showBtn.classList.toggle("on", !reading);
  readBtn.classList.toggle("on", reading);
  if (!reading) rebuild();
}

showBtn.addEventListener("click", () => setMode("show"));
readBtn.addEventListener("click", () => setMode("read"));
night.addEventListener("click", () => {
  red = !red;
  night.classList.toggle("on", red);
  beacon.classList.toggle("red", red);
});
hold.addEventListener("input", () => {
  holdVal.textContent = `${holdMs()}ms`;
  if (words.length) {
    const seconds = (words.length * holdMs()) / 1000;
    frameMeta.textContent = frameMeta.textContent.replace(/· [\d.]+s loop/, `· ${seconds.toFixed(1)}s loop`);
  }
});

let inputTimer = 0;
function schedule() {
  clearTimeout(inputTimer);
  inputTimer = setTimeout(rebuild, 220);
}
msg.addEventListener("input", schedule);
pass.addEventListener("input", schedule);
hold.addEventListener("change", rebuild);

async function showCam(packed) {
  if (!packed) {
    if (camText.dataset.locked !== "1") camText.textContent = "AIM THE CARD";
    return;
  }
  try {
    const text = await openSeal(packed, camPass.value);
    camText.dataset.locked = "1";
    camText.textContent = text || "—";
    camText.classList.remove("bad");
  } catch {
    camText.dataset.locked = "0";
    camText.textContent = camPass.value ? "SEALED — PASSPHRASE REJECTED" : "SEALED — ENTER THE PASSPHRASE";
    camText.classList.add("bad");
  }
}

function camLoop() {
  if (!camOn) return;
  if (video.readyState >= 2) {
    const vw = video.videoWidth;
    const vh = video.videoHeight;
    const box = Math.min(vw, vh) * 0.62;
    const sx = (vw - box) / 2;
    const sy = (vh - box) / 2;
    sampleCtx.drawImage(video, sx, sy, box, box, 0, 0, 90, 90);
    const img = sampleCtx.getImageData(0, 0, 90, 90);
    const lumas = [];
    const cell = 18;
    for (let i = 0; i < 25; i++) {
      const r = Math.floor(i / 5);
      const c = i % 5;
      let sum = 0;
      let n = 0;
      const x0 = Math.floor(c * cell + cell * 0.3);
      const y0 = Math.floor(r * cell + cell * 0.3);
      for (let py = y0; py < y0 + cell * 0.4; py++) {
        for (let px = x0; px < x0 + cell * 0.4; px++) {
          const o = (py * 90 + px) * 4;
          sum += 0.299 * img.data[o] + 0.587 * img.data[o + 1] + 0.114 * img.data[o + 2];
          n++;
        }
      }
      lumas.push(sum / n);
    }
    const cells = luminancesToCells(lumas);
    const hi = Math.max(...lumas);
    const lo = Math.min(...lumas);
    camMeta.textContent = cells ? `CARD IN FRAME · contrast ${Math.round(hi - lo)}` : `SEARCHING · contrast ${Math.round(hi - lo)}`;
    if (cells) {
      const packed = eye.noisy(cells, performance.now());
      if (packed) showCam(packed);
    }
  }
  camRaf = requestAnimationFrame(camLoop);
}

async function toggleCam() {
  if (camOn) {
    camOn = false;
    cancelAnimationFrame(camRaf);
    camStream?.getTracks().forEach((t) => t.stop());
    video.srcObject = null;
    camBtn.textContent = "START CAMERA";
    return;
  }
  try {
    camStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" } },
      audio: false,
    });
    video.srcObject = camStream;
    camOn = true;
    eye.reset();
    camText.dataset.locked = "0";
    camText.textContent = "AIM THE CARD";
    camBtn.textContent = "STOP CAMERA";
    camLoop();
  } catch {
    camText.textContent = "Camera blocked in this window. Open the page itself in Chrome or Safari.";
    camText.classList.add("bad");
  }
}

camBtn.addEventListener("click", toggleCam);
camPass.addEventListener("input", () => {
  eye.reset();
  camText.dataset.locked = "0";
});

holdVal.textContent = `${holdMs()}ms`;
rebuild();
