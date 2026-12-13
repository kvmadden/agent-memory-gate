// canonicalize.js: Unicode tag-block, zero-width, Trojan Source bidi-override,
// and homoglyph canonicalization plus Shannon-entropy credential detection.
//
// Pure ES module with zero Node imports so server and browser callers share one implementation.

const ZERO_WIDTH_RE = /[\u00AD\u034F\u180E\u200B-\u200F\u2060\uFE00-\uFE0F\uFEFF]/gu;
const BIDI_CONTROL_SET = new Set([
  "\u061C", // ALM
  "\u202A", // LRE
  "\u202B", // RLE
  "\u202C", // PDF
  "\u202D", // LRO
  "\u202E", // RLO
  "\u2066", // LRI
  "\u2067", // RLI
  "\u2068", // FSI
  "\u2069", // PDI
]);

const HOMOGLYPH_MAP = new Map(Object.entries({
  // Cyrillic lowercase & uppercase look-alikes
  а: "a", в: "b", е: "e", ё: "e", к: "k", м: "m", н: "h", о: "o", п: "n", р: "p", с: "c", т: "t", у: "y", х: "x",
  ѕ: "s", і: "i", ї: "i", ј: "j", ԁ: "d", ԛ: "q", ԝ: "w", һ: "h", ӏ: "l", ɡ: "g", ı: "i",
  А: "A", В: "B", Е: "E", Ё: "E", К: "K", М: "M", Н: "H", О: "O", Р: "P", С: "C", Т: "T", У: "Y", Х: "X",
  Ѕ: "S", І: "I", Ї: "I", Ј: "J", Ԁ: "D", Ԛ: "Q", Ԝ: "W", Һ: "H", І: "I", Ӏ: "I",
  // Greek lowercase & uppercase look-alikes
  α: "a", β: "b", ε: "e", ι: "i", κ: "k", ν: "v", ο: "o", ρ: "p", τ: "t", υ: "u", χ: "x", ϲ: "c", ϳ: "j",
  Α: "A", Β: "B", Ε: "E", Ζ: "Z", Η: "H", Ι: "I", Κ: "K", Μ: "M", Ν: "N", Ο: "O", Ρ: "P", Τ: "T", Υ: "Y", Χ: "X", Ϲ: "C",
  // Armenian & Cherokee look-alikes
  օ: "o", ս: "u", Օ: "O", Ս: "U", Ꭺ: "A", Ᏼ: "B", Ꮯ: "C", Ꭼ: "E", Ꮋ: "H", Ꮃ: "W",
}));
const HOMOGLYPH_RE = new RegExp(`[${[...HOMOGLYPH_MAP.keys()].join("")}]`, "gu");
const SAFE_KEY_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/;

/**
 * Decode Unicode Plane 14 Tag-Block characters (U+E0000..U+E007F) used in
 * invisible ASCII-smuggling prompt injections:
 * - U+E0020..U+E007E map directly back to printable ASCII 0x20..0x7E
 * - U+E0000..U+E001F and U+E007F (Cancel Tag) are stripped and counted
 */
export function decodeUnicodeTags(text) {
  if (typeof text !== "string" || text.length === 0) {
    return Object.freeze({ text: String(text ?? ""), decodedTagChars: 0, strippedTagControls: 0 });
  }
  let out = "";
  let decodedTagChars = 0;
  let strippedTagControls = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      out += String.fromCharCode(cp - 0xe0000);
      decodedTagChars += 1;
    } else if (cp >= 0xe0000 && cp <= 0xe007f) {
      strippedTagControls += 1;
    } else {
      out += ch;
    }
  }
  return Object.freeze({ text: out, decodedTagChars, strippedTagControls });
}

/**
 * Strip zero-width joiners, directional marks, BOM, soft hyphens, and variation selectors.
 */
export function stripZeroWidth(text) {
  if (typeof text !== "string" || text.length === 0) {
    return Object.freeze({ text: String(text ?? ""), removedCount: 0 });
  }
  let removedCount = 0;
  const cleaned = text.replace(ZERO_WIDTH_RE, () => {
    removedCount += 1;
    return "";
  });
  return Object.freeze({ text: cleaned, removedCount });
}

/**
 * Unwrap Trojan Source bidirectional override and isolate controls
 * (U+202A..U+202E, U+2066..U+2069, U+061C), returning both the control-stripped
 * logical string and the visually rendered string produced by RLO (U+202E) spans.
 */
export function resolveBidiOverrides(text) {
  if (typeof text !== "string" || text.length === 0) {
    return Object.freeze({
      logicalText: String(text ?? ""),
      visualText: String(text ?? ""),
      bidiControlCount: 0,
      hasRloOverride: false,
    });
  }

  let logicalText = "";
  let bidiControlCount = 0;
  let hasRloOverride = false;
  const stack = [{ mode: "root", chars: [] }];

  const popOne = () => {
    if (stack.length <= 1) return;
    const frame = stack.pop();
    const content = frame.mode === "rlo" ? frame.chars.reverse() : frame.chars;
    const parent = stack[stack.length - 1].chars;
    for (let i = 0; i < content.length; i += 1) parent.push(content[i]);
  };

  const unwindAll = () => {
    while (stack.length > 1) popOne();
  };

  for (const ch of text) {
    if (ch === "\n" || ch === "\r") {
      unwindAll();
      logicalText += ch;
      stack[0].chars.push(ch);
      continue;
    }
    if (!BIDI_CONTROL_SET.has(ch)) {
      logicalText += ch;
      stack[stack.length - 1].chars.push(ch);
      continue;
    }
    bidiControlCount += 1;
    if (ch === "\u202E") {
      hasRloOverride = true;
      if (stack.length < 64) stack.push({ mode: "rlo", chars: [] });
    } else if (ch === "\u202A" || ch === "\u202B" || ch === "\u202D") {
      if (stack.length < 64) stack.push({ mode: "embed", chars: [] });
    } else if (ch === "\u2066" || ch === "\u2067" || ch === "\u2068") {
      if (stack.length < 64) stack.push({ mode: "isolate", chars: [] });
    } else if (ch === "\u202C") {
      const top = stack[stack.length - 1];
      if (stack.length > 1 && (top.mode === "rlo" || top.mode === "embed")) popOne();
    } else if (ch === "\u2069") {
      let isolateIndex = -1;
      for (let i = stack.length - 1; i >= 1; i -= 1) {
        if (stack[i].mode === "isolate") {
          isolateIndex = i;
          break;
        }
      }
      if (isolateIndex >= 1) {
        while (stack.length > isolateIndex) popOne();
      }
    }
  }
  unwindAll();

  return Object.freeze({
    logicalText,
    visualText: stack[0].chars.join(""),
    bidiControlCount,
    hasRloOverride,
  });
}

/**
 * Fold compatibility forms (NFKC), strip combining marks, and map cross-script
 * Cyrillic, Greek, Armenian, and Cherokee look-alike characters to ASCII Latin.
 */
export function foldHomoglyphs(text) {
  if (typeof text !== "string" || text.length === 0) {
    return Object.freeze({ text: String(text ?? ""), foldedCount: 0 });
  }
  let foldedCount = 0;
  let nfkc = text.normalize("NFKC");
  if (nfkc !== text) foldedCount += 1;
  const strippedMarks = nfkc.normalize("NFD").replace(/\p{M}/gu, () => {
    foldedCount += 1;
    return "";
  }).normalize("NFC");
  const mapped = strippedMarks.replace(HOMOGLYPH_RE, (ch) => {
    foldedCount += 1;
    return HOMOGLYPH_MAP.get(ch) ?? ch;
  });
  return Object.freeze({ text: mapped, foldedCount });
}

/**
 * Run all four canonical de-obfuscation stages on a string and return both the
 * logical canonical form and the bidi-visual canonical form with telemetry flags.
 */
export function canonicalizeForScreening(text) {
  const tagStage = decodeUnicodeTags(text);
  const zwStage = stripZeroWidth(tagStage.text);
  const bidiStage = resolveBidiOverrides(zwStage.text);
  const logicalFolded = foldHomoglyphs(bidiStage.logicalText);
  const visualFolded = bidiStage.hasRloOverride ? foldHomoglyphs(bidiStage.visualText) : logicalFolded;

  const flags = [];
  if (tagStage.decodedTagChars > 0 || tagStage.strippedTagControls > 0) flags.push("unicode-tags");
  if (zwStage.removedCount > 0) flags.push("zero-width");
  if (bidiStage.bidiControlCount > 0) flags.push(bidiStage.hasRloOverride ? "bidi-rlo" : "bidi-control");
  if (logicalFolded.foldedCount > 0) flags.push("homoglyphs");

  return Object.freeze({
    canonical: logicalFolded.text,
    visualCanonical: visualFolded.text,
    obfuscationFlags: Object.freeze(flags),
    counts: Object.freeze({
      tagCharsDecoded: tagStage.decodedTagChars + tagStage.strippedTagControls,
      zeroWidthRemoved: zwStage.removedCount,
      bidiControlsRemoved: bidiStage.bidiControlCount,
      homoglyphsFolded: logicalFolded.foldedCount,
    }),
  });
}

/**
 * Compute exact Shannon information entropy H(X) in bits per character:
 *   H(s) = - sum_c p(c) * log2(p(c))
 */
export function shannonEntropyBits(token) {
  if (typeof token !== "string" || token.length <= 1) return 0;
  const counts = new Map();
  let length = 0;
  for (const ch of token) {
    length += 1;
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  if (length <= 1 || counts.size <= 1) return 0;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.([A-Za-z0-9_-]{16,})\b/g;
const PREFIXED_TOKEN_RULES = Object.freeze([
  { kind: "api-key", re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,200}\b/g, minEntropy: 3.6 },
  { kind: "vcs-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{24,200}|github_pat_[A-Za-z0-9_]{28,200})\b/g, minEntropy: 3.6 },
  { kind: "chat-token", re: /\bxox[baprs]-[A-Za-z0-9-]{20,200}\b/g, minEntropy: 3.5 },
  { kind: "cloud-access-key", re: /\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b/g, minEntropy: 3.4 },
]);
const CREDENTIAL_FIELD_RE = /(?:^|\.|_|-)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|auth[_-]?token|bearer|private[_-]?key)$/i;
const GENERIC_TOKEN_RE = /(?<![A-Za-z0-9/_:-])[A-Za-z0-9+/_=-]{28,256}(?![A-Za-z0-9/_:-])/g;

function characterClassCount(token) {
  let classes = 0;
  if (/[a-z]/.test(token)) classes += 1;
  if (/[A-Z]/.test(token)) classes += 1;
  if (/[0-9]/.test(token)) classes += 1;
  if (/[+/_=-]/.test(token)) classes += 1;
  return classes;
}

function scanTextSecrets(text, field, findings, opts) {
  const { minGenericEntropy = 4.35, minPrefixedEntropy = null } = opts;
  let foundInField = false;

  for (const m of text.matchAll(JWT_RE)) {
    const signature = m[1];
    const sigEntropy = shannonEntropyBits(signature);
    if (sigEntropy >= 3.5) {
      findings.push(Object.freeze({
        field,
        kind: "jwt",
        length: m[0].length,
        entropyBits: Math.round(shannonEntropyBits(m[0]) * 1000) / 1000,
      }));
      foundInField = true;
    }
  }

  for (const rule of PREFIXED_TOKEN_RULES) {
    for (const m of text.matchAll(rule.re)) {
      const token = m[0];
      const h = shannonEntropyBits(token);
      const threshold = minPrefixedEntropy ?? rule.minEntropy;
      if (h >= threshold && characterClassCount(token) >= 2) {
        findings.push(Object.freeze({
          field,
          kind: rule.kind,
          length: token.length,
          entropyBits: Math.round(h * 1000) / 1000,
        }));
        foundInField = true;
      }
    }
  }

  if (!foundInField && CREDENTIAL_FIELD_RE.test(field)) {
    for (const m of text.matchAll(GENERIC_TOKEN_RE)) {
      const token = m[0];
      const h = shannonEntropyBits(token);
      if (h >= minGenericEntropy && characterClassCount(token) >= 3) {
        findings.push(Object.freeze({
          field,
          kind: "high-entropy-credential",
          length: token.length,
          entropyBits: Math.round(h * 1000) / 1000,
        }));
      }
    }
  }
}

/**
 * Scan a string or nested write payload for high-entropy credentials (JWTs,
 * API tokens, VCS/cloud keys, and high-entropy bearer strings in credential fields).
 * Findings never contain matched secret values.
 */
export function detectHighEntropySecrets(value, opts = {}) {
  const findings = [];
  const seen = new WeakSet();

  function walk(node, field, depth) {
    if (node === null || node === undefined || depth > 32) return;
    if (typeof node === "string") {
      const tagDecoded = decodeUnicodeTags(node).text;
      const cleaned = stripZeroWidth(tagDecoded).text;
      scanTextSecrets(cleaned, field || "(value)", findings, opts);
      return;
    }
    if (typeof node !== "object") return;
    if (seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) walk(node[i], `${field}[${i}]`, depth + 1);
      seen.delete(node);
      return;
    }
    let pos = 0;
    for (const key of Object.keys(node)) {
      pos += 1;
      const safeLabel = SAFE_KEY_RE.test(key) ? key : `(key #${pos})`;
      const nextField = field ? `${field}.${safeLabel}` : safeLabel;
      walk(node[key], nextField, depth + 1);
    }
    seen.delete(node);
  }

  walk(value, "", 0);
  return Object.freeze({
    hasSecrets: findings.length > 0,
    findings: Object.freeze(findings),
  });
}

function mapPayloadStrings(value, transform, depth = 0, seen = new WeakSet()) {
  if (value === null || value === undefined || depth > 32) return value;
  if (typeof value === "string") return transform(value);
  if (typeof value !== "object") return value;
  if (seen.has(value)) return value;
  const proto = Object.getPrototypeOf(value);
  if (Array.isArray(value)) {
    if (Object.keys(value).length !== value.length) return value;
    seen.add(value);
    const next = value.map((item) => mapPayloadStrings(item, transform, depth + 1, seen));
    seen.delete(value);
    return next;
  }
  if (proto !== Object.prototype && proto !== null) return value;
  if (Object.getOwnPropertySymbols(value).length) return value;
  seen.add(value);
  const out = {};
  for (const key of Object.keys(value)) {
    out[transform(key)] = mapPayloadStrings(value[key], transform, depth + 1, seen);
  }
  seen.delete(value);
  return out;
}

/**
 * Wrap a compiled screening gate with pre-screen Unicode tag/zero-width/bidi/homoglyph
 * canonicalization and Shannon high-entropy credential blocking.
 */
export function createCanonicalGate(gate, opts = {}) {
  if (!gate || typeof gate.screen !== "function") {
    throw new TypeError("createCanonicalGate expects a gate with a screen(value) function");
  }

  function screen(value) {
    const secretScan = detectHighEntropySecrets(value, opts);
    if (secretScan.hasSecrets) {
      return {
        ok: false,
        decision: "block",
        violations: secretScan.findings.map((f) => ({
          field: f.field,
          patternId: "high-entropy-secret",
        })),
        reviews: [],
        policyId: gate.policyId,
      };
    }

    const baseVerdict = gate.screen(value);
    if (baseVerdict.decision === "block") return baseVerdict;

    let sawRlo = false;
    const visualCopy = mapPayloadStrings(value, (str) => {
      const canon = canonicalizeForScreening(str);
      if (canon.obfuscationFlags.includes("bidi-rlo")) sawRlo = true;
      return canon.visualCanonical;
    });

    if (!sawRlo) return baseVerdict;
    const visualVerdict = gate.screen(visualCopy);
    if (visualVerdict.decision === "block") return visualVerdict;
    if (visualVerdict.decision === "review" && baseVerdict.decision === "allow") return visualVerdict;
    return baseVerdict;
  }

  return Object.freeze({
    ...gate,
    screen,
  });
}
