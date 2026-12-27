// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L,
// Versions 1..6 = up to 134 UTF-8 bytes). Keeps TOTP secrets 100% private
// (never sent to external QR APIs) and works under img-src 'none' CSP.

const enc = new TextEncoder();

interface VersionSpec {
	version: number;
	size: number;
	/** Total data codewords across all blocks. */
	dataCodewords: number;
	/** Error correction codewords per block. */
	ecPerBlock: number;
	/** Number of interleaved RS blocks (all equal size for V1..V6-L). */
	blocks: number;
	/** Alignment pattern centers (empty for V1). */
	align: number[];
}

const VERSIONS: VersionSpec[] = [
	{ version: 1, size: 21, dataCodewords: 19, ecPerBlock: 7, blocks: 1, align: [] },
	{ version: 2, size: 25, dataCodewords: 34, ecPerBlock: 10, blocks: 1, align: [6, 18] },
	{ version: 3, size: 29, dataCodewords: 55, ecPerBlock: 15, blocks: 1, align: [6, 22] },
	{ version: 4, size: 33, dataCodewords: 80, ecPerBlock: 20, blocks: 1, align: [6, 26] },
	{ version: 5, size: 37, dataCodewords: 108, ecPerBlock: 26, blocks: 1, align: [6, 30] },
	{ version: 6, size: 41, dataCodewords: 136, ecPerBlock: 18, blocks: 2, align: [6, 34] },
];

// GF(256) with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1).
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
	let x = 1;
	for (let i = 0; i < 255; i++) {
		GF_EXP[i] = x;
		GF_LOG[x] = i;
		x <<= 1;
		if (x & 0x100) x ^= 0x11d;
	}
	for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255]!;
})();

function gfMul(a: number, b: number): number {
	return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

function rsGenerator(degree: number): Uint8Array {
	let g = new Uint8Array([1]);
	for (let i = 0; i < degree; i++) {
		const next = new Uint8Array(g.length + 1);
		const root = GF_EXP[i]!;
		for (let j = 0; j < g.length; j++) {
			next[j] = next[j]! ^ g[j]!;
			next[j + 1] = next[j + 1]! ^ gfMul(g[j]!, root);
		}
		g = next;
	}
	return g;
}

/** Compute Reed-Solomon EC codewords for one data block. */
export function rsComputeEc(data: Uint8Array, ecLen: number): Uint8Array {
	const gen = rsGenerator(ecLen);
	const rem = new Uint8Array(ecLen);
	for (let i = 0; i < data.length; i++) {
		const factor = data[i]! ^ rem[0]!;
		rem.copyWithin(0, 1);
		rem[ecLen - 1] = 0;
		for (let j = 0; j < ecLen; j++) {
			rem[j] = rem[j]! ^ gfMul(gen[j + 1]!, factor);
		}
	}
	return rem;
}

function buildCodewords(bytes: Uint8Array, spec: VersionSpec): Uint8Array {
	const data = new Uint8Array(spec.dataCodewords);
	let bitPos = 0;
	const pushBits = (val: number, len: number) => {
		for (let i = len - 1; i >= 0; i--) {
			const byteIdx = bitPos >>> 3;
			const shift = 7 - (bitPos & 7);
			if (((val >>> i) & 1) !== 0) data[byteIdx] = data[byteIdx]! | (1 << shift);
			bitPos++;
		}
	};

	// Byte mode (0100) + 8-bit length + UTF-8 payload.
	pushBits(0b0100, 4);
	pushBits(bytes.length, 8);
	for (let i = 0; i < bytes.length; i++) pushBits(bytes[i]!, 8);

	// Terminator (up to 4 zero bits) and byte alignment.
	const maxBits = spec.dataCodewords * 8;
	const term = Math.min(4, maxBits - bitPos);
	if (term > 0) pushBits(0, term);
	while ((bitPos & 7) !== 0) bitPos++;

	// Pad codewords 0xEC, 0x11 alternating.
	const pads = [0xec, 0x11];
	let p = 0;
	while (bitPos < maxBits) {
		data[bitPos >>> 3] = pads[p & 1]!;
		bitPos += 8;
		p++;
	}

	// Split into RS blocks (all equal length for V1..V6-L) and interleave.
	const blockDataLen = spec.dataCodewords / spec.blocks;
	const dataBlocks: Uint8Array[] = [];
	const ecBlocks: Uint8Array[] = [];
	for (let b = 0; b < spec.blocks; b++) {
		const slice = data.subarray(b * blockDataLen, (b + 1) * blockDataLen);
		dataBlocks.push(slice);
		ecBlocks.push(rsComputeEc(slice, spec.ecPerBlock));
	}

	const total = spec.dataCodewords + spec.blocks * spec.ecPerBlock;
	const out = new Uint8Array(total);
	let k = 0;
	for (let i = 0; i < blockDataLen; i++) {
		for (let b = 0; b < spec.blocks; b++) out[k++] = dataBlocks[b]![i]!;
	}
	for (let i = 0; i < spec.ecPerBlock; i++) {
		for (let b = 0; b < spec.blocks; b++) out[k++] = ecBlocks[b]![i]!;
	}
	return out;
}

/** 15-bit BCH format info for ECC Level L (01) and mask 0..7. */
export function formatInfoBits(mask: number): number {
	const data = (0b01 << 3) | (mask & 7); // ECC Level L = 01
	let rem = data << 10;
	for (let i = 14; i >= 10; i--) {
		if ((rem & (1 << i)) !== 0) rem ^= 0x537 << (i - 10);
	}
	return ((data << 10) | rem) ^ 0x5412;
}

function maskBit(mask: number, r: number, c: number): boolean {
	switch (mask) {
		case 0: return (r + c) % 2 === 0;
		case 1: return r % 2 === 0;
		case 2: return c % 3 === 0;
		case 3: return (r + c) % 3 === 0;
		case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
		case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
		case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
		default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
	}
}

function makeBaseMatrix(spec: VersionSpec): { grid: Int8Array; isFunc: Uint8Array } {
	const n = spec.size;
	const grid = new Int8Array(n * n);
	const isFunc = new Uint8Array(n * n);
	const set = (r: number, c: number, dark: boolean) => {
		if (r < 0 || r >= n || c < 0 || c >= n) return;
		grid[r * n + c] = dark ? 1 : 0;
		isFunc[r * n + c] = 1;
	};

	const drawFinder = (tr: number, tc: number) => {
		for (let dr = -1; dr <= 7; dr++) {
			for (let dc = -1; dc <= 7; dc++) {
				const r = tr + dr;
				const c = tc + dc;
				if (r < 0 || r >= n || c < 0 || c >= n) continue;
				const inBox = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
				const dark = inBox && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
				set(r, c, dark);
			}
		}
	};
	drawFinder(0, 0);
	drawFinder(0, n - 7);
	drawFinder(n - 7, 0);

	// Timing patterns.
	for (let i = 8; i < n - 8; i++) {
		const dark = (i & 1) === 0;
		set(6, i, dark);
		set(i, 6, dark);
	}

	// Alignment patterns (skip corners overlapping finder patterns).
	const a = spec.align;
	for (let i = 0; i < a.length; i++) {
		for (let j = 0; j < a.length; j++) {
			const cr = a[i]!;
			const cc = a[j]!;
			if (isFunc[cr * n + cc]) continue;
			for (let dr = -2; dr <= 2; dr++) {
				for (let dc = -2; dc <= 2; dc++) {
					const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
					set(cr + dr, cc + dc, dark);
				}
			}
		}
	}

	// Reserve format info cells (written after mask selection) and dark module.
	for (let i = 0; i <= 8; i++) {
		if (!isFunc[8 * n + i]) set(8, i, false);
		if (!isFunc[i * n + 8]) set(i, 8, false);
	}
	for (let i = 0; i < 8; i++) {
		set(8, n - 1 - i, false);
		if (i < 7) set(n - 1 - i, 8, false);
	}
	set(n - 8, 8, true);

	return { grid, isFunc };
}

function drawFormat(grid: Int8Array, n: number, mask: number): void {
	const bits = formatInfoBits(mask);
	const bit = (i: number) => ((bits >>> i) & 1) === 1;
	// Copy 1: top-left around finder.
	for (let i = 0; i <= 5; i++) grid[8 * n + i] = bit(14 - i) ? 1 : 0;
	grid[8 * n + 7] = bit(8) ? 1 : 0;
	grid[8 * n + 8] = bit(7) ? 1 : 0;
	grid[7 * n + 8] = bit(6) ? 1 : 0;
	for (let i = 0; i <= 5; i++) grid[(5 - i) * n + 8] = bit(5 - i) ? 1 : 0;
	// Copy 2: bottom-left + top-right.
	for (let i = 0; i <= 6; i++) grid[(n - 1 - i) * n + 8] = bit(14 - i) ? 1 : 0;
	for (let i = 0; i <= 7; i++) grid[8 * n + (n - 8 + i)] = bit(7 - i) ? 1 : 0;
}

function penaltyScore(grid: Int8Array, n: number): number {
	let score = 0;
	// N1: runs of >= 5 same-color modules in rows/cols.
	for (let r = 0; r < n; r++) {
		let run = 1;
		for (let c = 1; c < n; c++) {
			if (grid[r * n + c] === grid[r * n + c - 1]) run++;
			else { if (run >= 5) score += 3 + (run - 5); run = 1; }
		}
		if (run >= 5) score += 3 + (run - 5);
	}
	for (let c = 0; c < n; c++) {
		let run = 1;
		for (let r = 1; r < n; r++) {
			if (grid[r * n + c] === grid[(r - 1) * n + c]) run++;
			else { if (run >= 5) score += 3 + (run - 5); run = 1; }
		}
		if (run >= 5) score += 3 + (run - 5);
	}
	// N2: 2x2 blocks of identical color.
	for (let r = 0; r < n - 1; r++) {
		for (let c = 0; c < n - 1; c++) {
			const v = grid[r * n + c];
			if (v === grid[r * n + c + 1] && v === grid[(r + 1) * n + c] && v === grid[(r + 1) * n + c + 1]) score += 3;
		}
	}
	// N4: dark/light balance.
	let dark = 0;
	for (let i = 0; i < grid.length; i++) if (grid[i] === 1) dark++;
	const k = Math.floor(Math.abs((dark * 100) / grid.length - 50) / 5);
	score += k * 10;
	return score;
}

export interface QrMatrix {
	version: number;
	size: number;
	/** Row-major 0/1 modules (size * size, no quiet zone). */
	modules: Uint8Array;
	/** SVG path `d` string with a 4-module quiet zone baked into viewBox size. */
	viewSize: number;
	path: string;
}

/** Encode a UTF-8 string (up to 134 bytes) into a QR Code matrix + SVG path. */
export function encodeQr(text: string): QrMatrix {
	const bytes = enc.encode(text);
	const spec = VERSIONS.find((v) => bytes.length <= v.dataCodewords - 2);
	if (!spec) throw new Error(`QR payload too long (${bytes.length} bytes, max 134)`);

	const cw = buildCodewords(bytes, spec);
	const n = spec.size;
	const { grid: base, isFunc } = makeBaseMatrix(spec);

	// Place data bits in upward/downward 2-column zig-zag starting bottom-right.
	const dataGrid = new Int8Array(base);
	let bitIdx = 0;
	const totalBits = cw.length * 8;
	let upward = true;
	for (let right = n - 1; right >= 1; right -= 2) {
		if (right === 6) right = 5; // skip vertical timing column
		for (let step = 0; step < n; step++) {
			const r = upward ? n - 1 - step : step;
			for (let j = 0; j < 2; j++) {
				const c = right - j;
				if (isFunc[r * n + c]) continue;
				const bit = bitIdx < totalBits ? ((cw[bitIdx >>> 3]! >>> (7 - (bitIdx & 7))) & 1) : 0;
				dataGrid[r * n + c] = bit;
				bitIdx++;
			}
		}
		upward = !upward;
	}

	// Pick best mask pattern (lowest penalty).
	let bestMask = 0;
	let bestScore = Infinity;
	let bestGrid = new Int8Array(n * n);
	const trial = new Int8Array(n * n);
	for (let mask = 0; mask < 8; mask++) {
		trial.set(dataGrid);
		for (let r = 0; r < n; r++) {
			for (let c = 0; c < n; c++) {
				if (!isFunc[r * n + c] && maskBit(mask, r, c)) {
					trial[r * n + c] = trial[r * n + c]! ^ 1;
				}
			}
		}
		drawFormat(trial, n, mask);
		const sc = penaltyScore(trial, n);
		if (sc < bestScore) {
			bestScore = sc;
			bestMask = mask;
			bestGrid.set(trial);
		}
	}
	void bestMask;

	const quiet = 4;
	const parts: string[] = [];
	const modules = new Uint8Array(n * n);
	for (let r = 0; r < n; r++) {
		let c = 0;
		while (c < n) {
			if (bestGrid[r * n + c] === 1) {
				let end = c + 1;
				while (end < n && bestGrid[r * n + end] === 1) {
					modules[r * n + end] = 1;
					end++;
				}
				modules[r * n + c] = 1;
				parts.push(`M${c + quiet},${r + quiet}h${end - c}v1h-${end - c}z`);
				c = end;
			} else {
				c++;
			}
		}
	}

	return {
		version: spec.version,
		size: n,
		modules,
		viewSize: n + quiet * 2,
		path: parts.join(""),
	};
}
