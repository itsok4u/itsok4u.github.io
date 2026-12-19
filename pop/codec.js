// POP frame codec. A 5×5 picture: 4 corner finders, 1 clock cell, 20 data bits.
// Each data frame is 6-bit sequence + 10-bit payload + 4-bit CRC.

export const FINDERS = [0, 4, 20, 24];
export const CLOCK = 12;
export const DATA_IX = [1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23];
export const SYNC_SEQ = 63;
export const MAX_PAYLOAD = 48;

const FINDER_SET = new Set(FINDERS);

export function crc4(data16) {
  let crc = 0;
  for (let i = 0; i < 16; i++) {
    const bit = (data16 >> (15 - i)) & 1;
    const top = (crc >> 3) & 1;
    crc = ((crc << 1) & 0xf) | bit;
    if (top) crc ^= 0x3;
  }
  return crc & 0xf;
}

export function crc16(bytes) {
  let crc = 0xffff;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

export function packFrame(seq, data10) {
  const core = ((seq & 63) << 10) | (data10 & 1023);
  return (core << 4) | crc4(core);
}

export function unpackFrame(bits20) {
  const check = bits20 & 0xf;
  const core = (bits20 >> 4) & 0xffff;
  if (crc4(core) !== check) return null;
  return { seq: (core >> 10) & 63, data: core & 1023 };
}

export function frameToCells(bits20, clockOn) {
  const cells = new Array(25).fill(false);
  for (const f of FINDERS) cells[f] = true;
  cells[CLOCK] = !!clockOn;
  for (let b = 0; b < 20; b++) {
    cells[DATA_IX[b]] = ((bits20 >> (19 - b)) & 1) === 1;
  }
  return cells;
}

export function cellsToBits(cells) {
  let bits = 0;
  for (let b = 0; b < 20; b++) bits = (bits << 1) | (cells[DATA_IX[b]] ? 1 : 0);
  return bits;
}

export function encodeBytes(payload, flags = 0) {
  if (payload.length > MAX_PAYLOAD) throw new Error("Message is too long for one loop");
  const body = new Uint8Array(2 + payload.length + 2);
  body[0] = payload.length;
  body[1] = flags & 0xff;
  body.set(payload, 2);
  const sum = crc16(body.subarray(0, 2 + payload.length));
  body[2 + payload.length] = sum >> 8;
  body[2 + payload.length + 1] = sum & 0xff;

  const frames = [];
  let acc = 0;
  let accBits = 0;
  let seq = 0;
  const take = (value, n) => {
    for (let i = n - 1; i >= 0; i--) {
      acc = (acc << 1) | ((value >> i) & 1);
      accBits++;
      if (accBits === 10) {
        frames.push(packFrame(seq++, acc));
        acc = 0;
        accBits = 0;
      }
    }
  };
  for (const b of body) take(b, 8);
  if (accBits) {
    acc <<= 10 - accBits;
    frames.push(packFrame(seq++, acc));
  }
  const sync = packFrame(SYNC_SEQ, 0x2aa);
  return [sync, sync, ...frames];
}

export function createAssembler() {
  const chunks = new Map();
  let last = null;
  return {
    reset() {
      chunks.clear();
      last = null;
    },
    push(seq, data10) {
      if (seq === SYNC_SEQ) return last;
      if (chunks.get(seq) !== data10) {
        chunks.set(seq, data10);
        const done = finish(chunks);
        last = done;
      }
      return last;
    },
    get last() {
      return last;
    },
  };
}

function finish(chunks) {
  if (!chunks.has(0)) return null;
  const bits = [];
  for (let s = 0; ; s++) {
    if (!chunks.has(s)) break;
    const d = chunks.get(s);
    for (let i = 9; i >= 0; i--) bits.push((d >> i) & 1);
  }
  if (bits.length < 32) return null;
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    let b = 0;
    for (let k = 0; k < 8; k++) b = (b << 1) | bits[i + k];
    bytes.push(b);
  }
  const len = bytes[0];
  if (len > MAX_PAYLOAD) return null;
  const need = 2 + len + 2;
  if (bytes.length < need) return null;
  const got = (bytes[need - 2] << 8) | bytes[need - 1];
  if (got !== crc16(bytes.slice(0, need - 2))) return null;
  return {
    flags: bytes[1],
    payload: Uint8Array.from(bytes.slice(2, 2 + len)),
  };
}

export function createReader() {
  const asm = createAssembler();
  let lastClock = null;
  let lastCells = null;
  let result = null;
  let stable = null;
  let since = 0;
  let pending = null;
  let pendingSince = 0;
  let votes = null;

  function takePerfect(cells) {
    const clock = !!cells[CLOCK];
    if (lastClock !== null && clock !== lastClock && lastCells) {
      const frame = unpackFrame(cellsToBits(lastCells));
      if (frame) {
        const done = asm.push(frame.seq, frame.data);
        if (done) result = done;
        else if (asm.last == null) result = null;
      }
    }
    lastClock = clock;
    lastCells = cells;
    return result;
  }

  function takeNoisy(cells, now) {
    const clock = !!cells[CLOCK];
    if (stable === null) {
      stable = clock;
      since = now;
      votes = startVotes(cells);
      return result;
    }
    if (clock === stable) {
      pending = null;
      if (now - since > 36) addVote(votes, cells);
      return result;
    }
    if (pending !== clock) {
      pending = clock;
      pendingSince = now;
      return result;
    }
    if (now - pendingSince < 36) return result;
    if (votes && votes.n > 0) {
      const majority = voteCells(votes);
      majority[CLOCK] = stable;
      for (const f of FINDERS) majority[f] = true;
      const frame = unpackFrame(cellsToBits(majority));
      if (frame) {
        const done = asm.push(frame.seq, frame.data);
        if (done) result = done;
      }
    }
    stable = clock;
    since = now;
    pending = null;
    votes = startVotes(cells);
    return result;
  }

  return {
    perfect: takePerfect,
    noisy: takeNoisy,
    reset() {
      asm.reset();
      lastClock = null;
      lastCells = null;
      result = null;
      stable = null;
      votes = null;
      pending = null;
    },
    get result() {
      return result;
    },
  };
}

function startVotes(cells) {
  const v = { on: new Array(25).fill(0), n: 0 };
  addVote(v, cells);
  return v;
}

function addVote(v, cells) {
  if (!v) return;
  v.n++;
  for (let i = 0; i < 25; i++) if (cells[i]) v.on[i]++;
}

function voteCells(v) {
  return v.on.map((n) => n * 2 >= v.n);
}

export function luminancesToCells(lumas) {
  const sorted = lumas.slice().sort((a, b) => a - b);
  const lo = sorted[1];
  const hi = sorted[sorted.length - 2];
  if (hi - lo < 16) return null;
  const mid = (lo + hi) / 2;
  const cells = lumas.map((v) => v > mid);
  const findersOn = FINDERS.filter((i) => cells[i]).length;
  if (findersOn < 3) return null;
  for (const f of FINDERS) cells[f] = true;
  return cells;
}

export function isFinderIndex(i) {
  return FINDER_SET.has(i);
}
