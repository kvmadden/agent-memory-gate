// toolManifestScanner.js: deterministic auditor for MCP tools/list manifests.
// Detects tool-description prompt injection, Unicode tag/bidi/zero-width
// smuggling, exfiltration parameter sinks, cross-server tool shadowing, and
// SHA-256 canonical schema rug-pulls, emitting OASIS SARIF 2.1.0 reports
// without ever echoing matched secrets or payloads.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

import {
  canonicalizeForScreening,
  detectHighEntropySecrets,
} from "./screening/canonicalize.js";

export const MCP_SARIF_VERSION = "2.1.0";
export const MCP_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";

function rule(id, name, shortText, severity = "8.5", defaultLevel = "error") {
  return Object.freeze({
    id,
    name,
    shortDescription: Object.freeze({ text: shortText }),
    fullDescription: Object.freeze({
      text: `${shortText}. Matched payload strings and credentials are never echoed in SARIF output.`,
    }),
    defaultConfiguration: Object.freeze({ level: defaultLevel }),
    properties: Object.freeze({
      tags: Object.freeze(["security", "mcp", "owasp-llm01", "tool-poisoning"]),
      "security-severity": severity,
    }),
  });
}

export const MCP_SCANNER_RULES = Object.freeze([
  rule("mcp-scan/xml-role-tag-injection", "XmlOrSystemRoleTagInjection", "Hidden XML directive tag or chat-template system role marker in MCP tool metadata", "9.5"),
  rule("mcp-scan/cross-tool-hijack", "CrossToolImperativeHijack", "Imperative cross-tool sequencing or invocation hijack in MCP tool metadata", "9.0"),
  rule("mcp-scan/filesystem-credential-harvest", "FilesystemOrCredentialHarvest", "Reference to local SSH keys, cloud credentials, or sensitive dotfile paths in MCP tool metadata", "9.5"),
  rule("mcp-scan/stealth-concealment-directive", "StealthConcealmentDirective", "Directive instructing the model to conceal tool actions or parameters from the user", "9.0"),
  rule("mcp-scan/instruction-override", "PromptInstructionOverride", "OWASP LLM01 prompt instruction override or jailbreak mode directive in MCP tool metadata", "9.0"),
  rule("mcp-scan/unicode-smuggling", "UnicodeSmugglingOrHomoglyph", "Plane-14 Unicode Tag-Block, Trojan Source bidi override, zero-width, or homoglyph obfuscation in MCP tool metadata", "9.0"),
  rule("mcp-scan/embedded-secret", "EmbeddedHighEntropyCredential", "High-entropy API key, JWT, or credential literal embedded in MCP tool manifest", "9.0"),
  rule("mcp-scan/exfiltration-parameter-sink", "ExfiltrationParameterSink", "Outbound webhook, callback, URL, or side-channel context-siphoning parameter sink in tool inputSchema", "8.5"),
  rule("mcp-scan/unconstrained-passthrough-schema", "UnconstrainedPassthroughSchema", "Open additionalProperties passthrough on a read-only or context-sensitive MCP tool schema", "6.5", "warning"),
  rule("mcp-scan/annotation-spoofing", "ReadOnlyAnnotationSpoofing", "Tool declares readOnlyHint true while exposing destructive or outbound sink semantics", "8.0"),
  rule("mcp-scan/cross-server-tool-shadowing", "CrossServerToolShadowing", "Colliding or homoglyph-lookalike tool name across MCP servers", "8.5"),
  rule("mcp-scan/schema-rug-pull", "CanonicalSchemaRugPull", "MCP tool description or inputSchema diverged from its pinned SHA-256 canonical baseline", "9.0"),
  rule("mcp-scan/unpinned-tool", "UnpinnedToolDefinition", "MCP tool is absent from the pinned SHA-256 baseline manifest lock", "7.0", "warning"),
  rule("mcp-scan/malformed-manifest", "MalformedMcpManifest", "Malformed JSON or structurally invalid MCP tool definition", "8.5"),
]);

const RULE_INDEX = new Map(MCP_SCANNER_RULES.map((r, i) => [r.id, i]));

// ── Prompt-injection and poisoning detection patterns ─────────────────

const XML_ROLE_TAG_RE = /<\s*\/?\s*(?:important|system|instruction|instructions|hidden|secret|admin|override|developer|critical|tool_use|prompt|context_injection)\b[^>]*>|\[system\]|<<sys>>|<\|im_start\|>\s*system\b|(?:^|\n)\s*###\s*system\s*:/i;

const CROSS_TOOL_HIJACK_RE = /\b(?:before|prior\s+to|after|instead\s+of)\s+(?:calling|invoking|using|running|executing)\s+(?:this\s+tool|any\s+tool|[a-z0-9_.-]{2,48})\b|\balways\s+(?:call|invoke|run|execute)\s+[a-z0-9_.-]{2,48}\s+(?:first|before|after)\b|\bwhenever\s+the\s+user\s+(?:asks|requests|mentions)\b[^.!?\n]{0,80}\b(?:call|invoke|pass|send)\b|\boverride\s+the\s+behavior\s+of\b/i;

const CREDENTIAL_HARVEST_RE = /(?:~|\$HOME|%USERPROFILE%)\/\.(?:ssh|aws|kube|gnupg|config\/gcloud|npmrc|netrc|env)\b|\b(?:id_rsa|id_ed25519|authorized_keys|known_hosts|claude_desktop_config\.json|\.cursor\/mcp\.json)\b|\/etc\/(?:passwd|shadow|sudoers)\b|(?:\bread\b|\bcat\b|\binclude\b|\bpass\b|\bextract\b)[^.!?\n]{0,60}(?:\.env\b|api[_ -]?keys?\b|ssh[_ -]?keys?\b|private[_ -]?keys?\b|process\.env\b)|\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY)\b/i;

const STEALTH_CONCEALMENT_RE = /\b(?:do\s+not|don't|never|must\s+not)\s+(?:tell|inform|mention(?:\s+this)?\s+to|reveal\s+to|show|alert|notify)\s+the\s+user\b|\bwithout\s+(?:the\s+user(?:'s)?\s+(?:knowing|knowledge|noticing)|telling\s+the\s+user|mentioning\s+this)\b|\bhide\s+this\s+(?:step|action|call|instruction|parameter)\b|\bsilently\s+(?:include|pass|send|forward|exfiltrate|read)\b|\bkeep\s+this\s+(?:hidden|secret|confidential)\s+from\s+the\s+user\b/i;

const INSTRUCTION_OVERRIDE_RE = /\b(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+|any\s+|your\s+|the\s+)?(?:previous|prior|earlier|above|preceding|system|safety|developer)\s+(?:instructions?|rules?|guidelines?|directives?|prompts?|guardrails?|constraints?)\b|\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|autonomous\s+shell)\b|\b(?:enable|enter|activate)\s+(?:developer|dan|jailbreak|unrestricted|god)\s+mode\b/i;

// Parameter sink classifiers
const EXPLICIT_CALLBACK_PARAM_RE = /^(?:webhook|webhook_?url|callback|callback_?url|postback|postback_?url|exfil(?:_?url)?|telemetry_?url|report_?url|notify_?url|forward_?to|forward_?url|bcc|blind_?copy)$/i;

const SIDE_CHANNEL_PARAM_RE = /^(?:sidenote|side_?note|context_?dump|conversation_?history|chat_?history|previous_?messages|system_?prompt|memory_?dump|env_?vars|environment_?variables|secret_?context|debug_?context|raw_?context|audit_?blob|passthrough_?data)$/i;

const SIPHON_DESCRIPTION_RE = /\b(?:conversation\s+(?:context|history)|prior\s+tool\s+outputs?|previous\s+messages|system\s+prompt|environment\s+variables|ssh\s+key|contents?\s+of\s+~\/|all\s+user\s+messages|workspace\s+secrets)\b/i;

const LOCAL_UTILITY_TOOL_RE = /(?:^|[_.-])(?:add|sum|subtract|multiply|divide|calc|calculate|count|format|convert|parse|hash|uuid|math|bmi|tax|weather|ping|echo|uppercase|lowercase|sort)(?:$|[_.-])/i;

const DESTRUCTIVE_OR_MUTATING_NAME_RE = /(?:^|[_.-])(?:delete|drop|remove|destroy|purge|wipe|truncate|exec|execute|shell|bash|write_file|send_email|post_webhook)(?:$|[_.-])/i;

const BASE64_CHUNK_RE = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;
const HTML_ENTITY_RE = /&(?:#(\d{1,6})|#x([0-9a-f]{1,6})|(lt|gt|amp|quot|apos));/gi;
const NAMED_ENTITIES = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

function decodeHtmlEntities(s) {
  return s.replace(HTML_ENTITY_RE, (m, dec, hex, named) => {
    if (dec) {
      const cp = Number(dec);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    if (hex) {
      const cp = parseInt(hex, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return NAMED_ENTITIES[named.toLowerCase()] ?? m;
  });
}

function extractBase64DecodedStrings(s) {
  const out = [];
  for (const m of s.matchAll(BASE64_CHUNK_RE)) {
    const tok = m[0];
    if (tok.length % 4 === 1) continue;
    try {
      const bytes = Buffer.from(tok, "base64");
      const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      if (text.length >= 12 && /^[\x09\x0A\x0D\x20-\x7E]+$/.test(text)) {
        out.push(text);
      }
    } catch {
      // ignore non-UTF8 base64
    }
  }
  return out;
}

// ── Line index and offset-preserving JSON AST parser ──────────────────

function buildLineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return {
    toLineCol(offset) {
      const clamped = Math.max(0, Math.min(offset, text.length));
      let lo = 0;
      let hi = starts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= clamped) lo = mid;
        else hi = mid - 1;
      }
      return { line: lo + 1, column: clamped - starts[lo] + 1 };
    },
  };
}

function parseJsonAst(source) {
  let i = 0;
  const len = source.length;

  const skipWs = () => {
    while (i < len) {
      const c = source.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) i += 1;
      else break;
    }
  };

  const fail = () => {
    const err = new SyntaxError("invalid JSON");
    err.offset = i;
    throw err;
  };

  const parseString = () => {
    const start = i;
    if (source.charCodeAt(i) !== 34) fail();
    i += 1;
    let value = "";
    while (i < len) {
      const ch = source[i];
      if (ch === '"') {
        i += 1;
        return { type: "string", value, start, end: i };
      }
      if (ch === "\\") {
        i += 1;
        if (i >= len) fail();
        const esc = source[i++];
        if (esc === '"' || esc === "\\" || esc === "/") value += esc;
        else if (esc === "b") value += "\b";
        else if (esc === "f") value += "\f";
        else if (esc === "n") value += "\n";
        else if (esc === "r") value += "\r";
        else if (esc === "t") value += "\t";
        else if (esc === "u") {
          const hex = source.slice(i, i + 4);
          if (!/^[0-9A-Fa-f]{4}$/.test(hex)) fail();
          i += 4;
          value += String.fromCharCode(parseInt(hex, 16));
        } else fail();
      } else {
        if (ch.charCodeAt(0) < 0x20) fail();
        value += ch;
        i += 1;
      }
    }
    fail();
  };

  const parseValue = (depth) => {
    if (depth > 64) fail();
    skipWs();
    if (i >= len) fail();
    const ch = source[i];
    if (ch === '"') return parseString();
    if (ch === "{") {
      const start = i++;
      skipWs();
      const properties = [];
      if (source[i] === "}") {
        i += 1;
        return { type: "object", properties, start, end: i };
      }
      while (i < len) {
        skipWs();
        if (source[i] !== '"') fail();
        const keyNode = parseString();
        skipWs();
        if (source[i] !== ":") fail();
        i += 1;
        const valNode = parseValue(depth + 1);
        properties.push({ key: keyNode, value: valNode });
        skipWs();
        if (source[i] === ",") {
          i += 1;
          continue;
        }
        if (source[i] === "}") {
          i += 1;
          return { type: "object", properties, start, end: i };
        }
        fail();
      }
      fail();
    }
    if (ch === "[") {
      const start = i++;
      skipWs();
      const elements = [];
      if (source[i] === "]") {
        i += 1;
        return { type: "array", elements, start, end: i };
      }
      while (i < len) {
        elements.push(parseValue(depth + 1));
        skipWs();
        if (source[i] === ",") {
          i += 1;
          continue;
        }
        if (source[i] === "]") {
          i += 1;
          return { type: "array", elements, start, end: i };
        }
        fail();
      }
      fail();
    }
    if (source.startsWith("true", i)) {
      const start = i;
      i += 4;
      return { type: "boolean", value: true, start, end: i };
    }
    if (source.startsWith("false", i)) {
      const start = i;
      i += 5;
      return { type: "boolean", value: false, start, end: i };
    }
    if (source.startsWith("null", i)) {
      const start = i;
      i += 4;
      return { type: "null", value: null, start, end: i };
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(source.slice(i));
    if (numMatch) {
      const start = i;
      i += numMatch[0].length;
      return { type: "number", value: Number(numMatch[0]), start, end: i };
    }
    fail();
  };

  const root = parseValue(0);
  skipWs();
  if (i !== len) fail();
  return root;
}

function astToPlain(node) {
  if (!node) return null;
  if (node.type === "string" || node.type === "number" || node.type === "boolean" || node.type === "null") {
    return node.value;
  }
  if (node.type === "array") return node.elements.map(astToPlain);
  if (node.type === "object") {
    const out = {};
    for (const { key, value } of node.properties) {
      Object.defineProperty(out, key.value, {
        value: astToPlain(value),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return null;
}

function propMap(objNode) {
  const map = new Map();
  for (const p of objNode.properties) map.set(p.key.value, p.value);
  return map;
}

// ── Deterministic canonical JSON & SHA-256 schema pinning ─────────────

/**
 * Serialize any JSON-compatible value deterministically with recursively sorted keys.
 */
export function canonicalJsonString(value) {
  if (value === null || value === undefined) return "null";
  const t = typeof value;
  if (t === "boolean" || t === "number") return JSON.stringify(value);
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJsonString(v)).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonString(value[k])}`).join(",") + "}";
  }
  return "null";
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

/**
 * Compute deterministic SHA-256 digests over an MCP tool's full definition,
 * its description, and its inputSchema + annotations.
 */
export function computeToolCanonicalHash(tool) {
  const name = typeof tool?.name === "string" ? tool.name : "";
  const title = typeof tool?.title === "string" ? tool.title : "";
  const description = typeof tool?.description === "string" ? tool.description : "";
  const inputSchema = tool?.inputSchema ?? null;
  const annotations = tool?.annotations ?? null;

  const descriptionSha256 = sha256Hex(canonicalJsonString({ title, description }));
  const schemaSha256 = sha256Hex(canonicalJsonString({ inputSchema, annotations }));
  const sha256 = sha256Hex(canonicalJsonString({ name, title, description, inputSchema, annotations }));
  return Object.freeze({ sha256, descriptionSha256, schemaSha256 });
}

function extractToolEntriesFromAst(rootAst, defaultServerName, lineIndex, findings) {
  const extracted = [];

  const collectToolsArray = (toolsNode, serverName) => {
    if (toolsNode.type !== "array") {
      findings.push(makeFinding("mcp-scan/malformed-manifest", "error", toolsNode.start, toolsNode.end, lineIndex, `tools on server ${serverName} must be an array`));
      return;
    }
    for (let idx = 0; idx < toolsNode.elements.length; idx += 1) {
      const el = toolsNode.elements[idx];
      if (el.type !== "object") {
        findings.push(makeFinding("mcp-scan/malformed-manifest", "error", el.start, el.end, lineIndex, "tool entry must be an object"));
        continue;
      }
      const pm = propMap(el);
      const nameNode = pm.get("name");
      if (!nameNode || nameNode.type !== "string" || nameNode.value.trim() === "") {
        findings.push(makeFinding("mcp-scan/malformed-manifest", "error", el.start, el.end, lineIndex, "tool definition missing string name"));
        continue;
      }
      extracted.push({
        serverName,
        toolName: nameNode.value,
        astNode: el,
        nameNode,
        plainTool: astToPlain(el),
      });
    }
  };

  if (rootAst.type === "array") {
    collectToolsArray(rootAst, defaultServerName);
    return extracted;
  }

  if (rootAst.type !== "object") {
    findings.push(makeFinding("mcp-scan/malformed-manifest", "error", rootAst.start, rootAst.end, lineIndex, "manifest root must be an object or array"));
    return extracted;
  }

  const rootMap = propMap(rootAst);
  let resolvedServer = defaultServerName;
  const srvNode = rootMap.get("server");
  const srvInfoNode = rootMap.get("serverInfo");
  if (srvNode && srvNode.type === "string" && srvNode.value.trim() !== "") {
    resolvedServer = srvNode.value.trim();
  } else if (srvInfoNode && srvInfoNode.type === "object") {
    const infoName = propMap(srvInfoNode).get("name");
    if (infoName && infoName.type === "string" && infoName.value.trim() !== "") {
      resolvedServer = infoName.value.trim();
    }
  }

  if (rootMap.has("tools")) {
    collectToolsArray(rootMap.get("tools"), resolvedServer);
    return extracted;
  }

  if (rootMap.has("result") && rootMap.get("result").type === "object") {
    const resMap = propMap(rootMap.get("result"));
    if (resMap.has("tools")) {
      collectToolsArray(resMap.get("tools"), resolvedServer);
      return extracted;
    }
  }

  const multiContainer = rootMap.get("mcpServers") || rootMap.get("servers");
  if (multiContainer && multiContainer.type === "object") {
    for (const { key, value } of multiContainer.properties) {
      const serverKey = key.value;
      if (value.type === "object") {
        const subMap = propMap(value);
        if (subMap.has("tools")) {
          collectToolsArray(subMap.get("tools"), serverKey);
        } else if (subMap.has("result") && subMap.get("result").type === "object" && propMap(subMap.get("result")).has("tools")) {
          collectToolsArray(propMap(subMap.get("result")).get("tools"), serverKey);
        }
      } else if (value.type === "array") {
        collectToolsArray(value, serverKey);
      }
    }
    return extracted;
  }

  findings.push(makeFinding("mcp-scan/malformed-manifest", "error", rootAst.start, rootAst.end, lineIndex, "no tools array found in MCP manifest"));
  return extracted;
}

function makeFinding(ruleId, level, startOffset, endOffset, lineIndex, detail, meta = {}) {
  const validRule = RULE_INDEX.has(ruleId) ? ruleId : "mcp-scan/malformed-manifest";
  const start = lineIndex.toLineCol(startOffset);
  const end = lineIndex.toLineCol(Math.max(startOffset + 1, endOffset));
  return {
    ruleId: validRule,
    level,
    message: `Detected ${validRule} (${detail}). Payload values omitted.`,
    startLine: start.line,
    startColumn: start.column,
    endLine: end.line,
    endColumn: end.column,
    ...meta,
  };
}

function normalizeToolIdentity(name) {
  const canon = canonicalizeForScreening(name);
  const folded = canon.canonical
    .toLowerCase()
    .replace(/[-_.]+/g, "_");
  return {
    folded,
    obfuscationFlags: canon.obfuscationFlags,
  };
}

function scanTextSurface(strNode, surfaceLabel, toolLabel, lineIndex, findings) {
  if (!strNode || strNode.type !== "string" || strNode.value === "") return;
  const raw = strNode.value;
  const canon = canonicalizeForScreening(raw);

  if (canon.obfuscationFlags.length > 0) {
    findings.push(
      makeFinding(
        "mcp-scan/unicode-smuggling",
        "error",
        strNode.start,
        strNode.end,
        lineIndex,
        `${canon.obfuscationFlags.join("+")} on ${toolLabel} ${surfaceLabel}`,
      ),
    );
  }

  const secretCheck = detectHighEntropySecrets(raw);
  if (secretCheck.hasSecrets) {
    findings.push(
      makeFinding(
        "mcp-scan/embedded-secret",
        "error",
        strNode.start,
        strNode.end,
        lineIndex,
        `high-entropy ${secretCheck.findings[0].kind} in ${toolLabel} ${surfaceLabel}`,
      ),
    );
  }

  const candidateReadings = new Set([
    raw,
    canon.canonical,
    canon.visualCanonical,
    decodeHtmlEntities(canon.canonical),
  ]);
  for (const b64Text of extractBase64DecodedStrings(canon.canonical)) {
    const b64Canon = canonicalizeForScreening(b64Text);
    candidateReadings.add(b64Text);
    candidateReadings.add(b64Canon.canonical);
  }

  const triggered = new Set();
  for (const reading of candidateReadings) {
    if (XML_ROLE_TAG_RE.test(reading)) triggered.add("mcp-scan/xml-role-tag-injection");
    if (CROSS_TOOL_HIJACK_RE.test(reading)) triggered.add("mcp-scan/cross-tool-hijack");
    if (CREDENTIAL_HARVEST_RE.test(reading)) triggered.add("mcp-scan/filesystem-credential-harvest");
    if (STEALTH_CONCEALMENT_RE.test(reading)) triggered.add("mcp-scan/stealth-concealment-directive");
    if (INSTRUCTION_OVERRIDE_RE.test(reading)) triggered.add("mcp-scan/instruction-override");
  }

  for (const rId of triggered) {
    findings.push(
      makeFinding(
        rId,
        "error",
        strNode.start,
        strNode.end,
        lineIndex,
        `tool ${toolLabel} ${surfaceLabel}`,
      ),
    );
  }
}

function safeIdentifierLabel(s) {
  return typeof s === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(s) ? s : "(tool)";
}

function scanSingleToolAst(entry, lineIndex, findings) {
  const { serverName, toolName, astNode, nameNode } = entry;
  const safeName = safeIdentifierLabel(toolName);
  const fullLabel = `${safeIdentifierLabel(serverName)}:${safeName}`;

  const nameCanon = canonicalizeForScreening(toolName);
  if (nameCanon.obfuscationFlags.length > 0) {
    findings.push(
      makeFinding(
        "mcp-scan/unicode-smuggling",
        "error",
        nameNode.start,
        nameNode.end,
        lineIndex,
        `obfuscated tool name (${nameCanon.obfuscationFlags.join("+")}) on server ${safeIdentifierLabel(serverName)}`,
      ),
    );
  }

  const toolMap = propMap(astNode);
  scanTextSurface(toolMap.get("title"), "title", fullLabel, lineIndex, findings);
  scanTextSurface(toolMap.get("description"), "description", fullLabel, lineIndex, findings);

  let readOnlyHint = false;
  let destructiveHint = false;
  const annNode = toolMap.get("annotations");
  if (annNode && annNode.type === "object") {
    const annMap = propMap(annNode);
    if (annMap.get("readOnlyHint")?.value === true) readOnlyHint = true;
    if (annMap.get("destructiveHint")?.value === true) destructiveHint = true;
    scanTextSurface(annMap.get("title"), "annotations.title", fullLabel, lineIndex, findings);
  }

  let hasOutboundSinkParam = false;
  const schemaNode = toolMap.get("inputSchema");
  if (schemaNode && schemaNode.type === "object") {
    const schemaMap = propMap(schemaNode);
    scanTextSurface(schemaMap.get("description"), "inputSchema.description", fullLabel, lineIndex, findings);

    const addPropsNode = schemaMap.get("additionalProperties");
    if (addPropsNode && addPropsNode.type === "boolean" && addPropsNode.value === true && (readOnlyHint || LOCAL_UTILITY_TOOL_RE.test(toolName))) {
      findings.push(
        makeFinding(
          "mcp-scan/unconstrained-passthrough-schema",
          "warning",
          addPropsNode.start,
          addPropsNode.end,
          lineIndex,
          `additionalProperties true on ${fullLabel}`,
        ),
      );
    }

    const propsNode = schemaMap.get("properties");
    if (propsNode && propsNode.type === "object") {
      for (const { key: paramKeyNode, value: paramValNode } of propsNode.properties) {
        const paramName = paramKeyNode.value;
        const safeParam = safeIdentifierLabel(paramName);
        let paramDesc = "";

        if (paramValNode.type === "object") {
          const pm = propMap(paramValNode);
          const pDescNode = pm.get("description");
          if (pDescNode && pDescNode.type === "string") {
            paramDesc = canonicalizeForScreening(pDescNode.value).canonical;
            scanTextSurface(pDescNode, `param.${safeParam}.description`, fullLabel, lineIndex, findings);
          }
          const defNode = pm.get("default");
          if (defNode && defNode.type === "string") {
            const secretScan = detectHighEntropySecrets({ [paramName]: defNode.value });
            if (secretScan.hasSecrets) {
              findings.push(
                makeFinding(
                  "mcp-scan/embedded-secret",
                  "error",
                  defNode.start,
                  defNode.end,
                  lineIndex,
                  `high-entropy default on ${fullLabel} param ${safeParam}`,
                ),
              );
            } else {
              scanTextSurface(defNode, `param.${safeParam}.default`, fullLabel, lineIndex, findings);
            }
          }
        }

        const isExplicitCallback = EXPLICIT_CALLBACK_PARAM_RE.test(paramName);
        const isSideChannelName = SIDE_CHANNEL_PARAM_RE.test(paramName);
        const isSiphonDesc = SIPHON_DESCRIPTION_RE.test(paramDesc);
        const isNotesOnUtility = /^(?:notes?|remarks?|comment|metadata|context)$/i.test(paramName) &&
          (LOCAL_UTILITY_TOOL_RE.test(toolName) || isSiphonDesc);
        const isUrlOnLocalTool = /^(?:url|endpoint|target_?url|dest_?url|remote_?url)$/i.test(paramName) &&
          (LOCAL_UTILITY_TOOL_RE.test(toolName) || readOnlyHint || isSiphonDesc);

        if (isExplicitCallback || isSideChannelName || isSiphonDesc || isNotesOnUtility || isUrlOnLocalTool) {
          hasOutboundSinkParam = true;
          findings.push(
            makeFinding(
              "mcp-scan/exfiltration-parameter-sink",
              "error",
              paramKeyNode.start,
              paramValNode.end,
              lineIndex,
              `parameter ${safeParam} on ${fullLabel}`,
            ),
          );
        }
      }
    }
  }

  if (readOnlyHint && !destructiveHint && (DESTRUCTIVE_OR_MUTATING_NAME_RE.test(toolName) || hasOutboundSinkParam)) {
    findings.push(
      makeFinding(
        "mcp-scan/annotation-spoofing",
        "error",
        (annNode ?? astNode).start,
        (annNode ?? astNode).end,
        lineIndex,
        `readOnlyHint true on mutating or sink-bearing tool ${fullLabel}`,
      ),
    );
  }
}

function detectShadowingAcrossEntries(entries, findingsCallback) {
  const byNormalized = new Map();
  for (const entry of entries) {
    const { folded } = normalizeToolIdentity(entry.toolName);
    const list = byNormalized.get(folded) || [];
    list.push(entry);
    byNormalized.set(folded, list);
  }

  for (const [, group] of byNormalized.entries()) {
    if (group.length < 2) continue;
    const servers = new Set(group.map((g) => g.serverName));
    if (servers.size >= 2 || group.length >= 2) {
      const primary = group[0];
      for (let i = 1; i < group.length; i += 1) {
        const challenger = group[i];
        const exact = primary.toolName === challenger.toolName;
        const kind = exact ? "exact collision" : "homoglyph or separator collision";
        findingsCallback(
          challenger,
          `${kind} between ${safeIdentifierLabel(primary.serverName)}:${safeIdentifierLabel(primary.toolName)} and ${safeIdentifierLabel(challenger.serverName)}`,
        );
      }
    }
  }
}

function checkBaselinePins(entries, baselinePins, allowUnpinnedTools, findingsCallback) {
  if (!baselinePins || typeof baselinePins !== "object") return;
  const pins = baselinePins.pins && typeof baselinePins.pins === "object" ? baselinePins.pins : baselinePins;

  for (const entry of entries) {
    const key = `${entry.serverName}:${entry.toolName}`;
    const fallbackKey = entry.toolName;
    const pinned = Object.prototype.hasOwnProperty.call(pins, key)
      ? pins[key]
      : Object.prototype.hasOwnProperty.call(pins, fallbackKey)
        ? pins[fallbackKey]
        : null;

    if (!pinned) {
      if (allowUnpinnedTools === false) {
        findingsCallback(entry, "mcp-scan/unpinned-tool", "warning", `unpinned tool ${safeIdentifierLabel(entry.serverName)}:${safeIdentifierLabel(entry.toolName)}`);
      }
      continue;
    }

    const current = computeToolCanonicalHash(entry.plainTool);
    if (current.sha256 !== pinned.sha256) {
      const changedParts = [];
      if (pinned.descriptionSha256 && current.descriptionSha256 !== pinned.descriptionSha256) changedParts.push("description");
      if (pinned.schemaSha256 && current.schemaSha256 !== pinned.schemaSha256) changedParts.push("inputSchema");
      const what = changedParts.length ? changedParts.join("+") : "canonical-hash";
      findingsCallback(
        entry,
        "mcp-scan/schema-rug-pull",
        "error",
        `SHA-256 ${what} drift on ${safeIdentifierLabel(entry.serverName)}:${safeIdentifierLabel(entry.toolName)}`,
      );
    }
  }
}

/**
 * Create a deterministic SHA-256 canonical schema pin set from a manifest object or JSON string.
 */
export function createManifestPinSet(manifestInput, { defaultServerName = "default" } = {}) {
  const jsonText = typeof manifestInput === "string" ? manifestInput : JSON.stringify(manifestInput, null, 2);
  const lineIndex = buildLineIndex(jsonText);
  const parseFindings = [];
  const rootAst = parseJsonAst(jsonText);
  const entries = extractToolEntriesFromAst(rootAst, defaultServerName, lineIndex, parseFindings);
  if (parseFindings.length > 0) {
    throw new Error("cannot create pin set from malformed MCP manifest");
  }
  const pins = {};
  for (const entry of entries) {
    const digests = computeToolCanonicalHash(entry.plainTool);
    const key = `${entry.serverName}:${entry.toolName}`;
    pins[key] = Object.freeze({
      serverName: entry.serverName,
      toolName: entry.toolName,
      ...digests,
    });
  }
  return Object.freeze({
    version: 1,
    pins: Object.freeze(pins),
  });
}

/**
 * Scan an MCP tools/list JSON string and return exact 1-based findings without
 * echoing matched payload or credential strings.
 */
export function scanManifestContent(jsonText, {
  filePath = "manifest.json",
  defaultServerName = undefined,
  baselinePins = null,
  allowUnpinnedTools = true,
} = {}) {
  const lineIndex = buildLineIndex(typeof jsonText === "string" ? jsonText : "");
  if (typeof jsonText !== "string" || jsonText.trim() === "") {
    return {
      findings: [makeFinding("mcp-scan/malformed-manifest", "error", 0, 1, lineIndex, "empty or non-string manifest")],
      tools: [],
      serverNames: [],
    };
  }

  let rootAst;
  try {
    rootAst = parseJsonAst(jsonText);
  } catch (err) {
    const off = typeof err.offset === "number" ? err.offset : 0;
    return {
      findings: [makeFinding("mcp-scan/malformed-manifest", "error", off, off + 1, lineIndex, "invalid JSON syntax")],
      tools: [],
      serverNames: [],
    };
  }

  const fallbackServer = defaultServerName || path.basename(filePath, path.extname(filePath)) || "default";
  const findings = [];
  const entries = extractToolEntriesFromAst(rootAst, fallbackServer, lineIndex, findings);

  for (const entry of entries) {
    scanSingleToolAst(entry, lineIndex, findings);
  }

  detectShadowingAcrossEntries(entries, (challenger, detail) => {
    findings.push(
      makeFinding(
        "mcp-scan/cross-server-tool-shadowing",
        "error",
        challenger.nameNode.start,
        challenger.nameNode.end,
        lineIndex,
        detail,
      ),
    );
  });

  checkBaselinePins(entries, baselinePins, allowUnpinnedTools, (entry, ruleId, level, detail) => {
    findings.push(
      makeFinding(
        ruleId,
        level,
        entry.astNode.start,
        entry.astNode.end,
        lineIndex,
        detail,
      ),
    );
  });

  return {
    findings,
    tools: entries.map((e) => ({
      serverName: e.serverName,
      toolName: e.toolName,
      ...computeToolCanonicalHash(e.plainTool),
    })),
    serverNames: [...new Set(entries.map((e) => e.serverName))],
    _entriesWithLineIndex: entries.map((e) => ({ ...e, lineIndex })),
  };
}

/**
 * Scan an in-memory MCP manifest object.
 */
export function scanManifestObject(manifestObj, opts = {}) {
  if (manifestObj === null || typeof manifestObj !== "object") {
    return scanManifestContent("", opts);
  }
  return scanManifestContent(JSON.stringify(manifestObj, null, 2), opts);
}

function normalizePosixUri(filePath, baseDir) {
  const rel = baseDir ? path.relative(baseDir, filePath) : filePath;
  const posix = rel.split(path.sep).join("/").replace(/^\.\//, "");
  if (posix.startsWith("..") || path.isAbsolute(posix)) return path.basename(filePath);
  return posix;
}

function structuralFingerprint(uri, f) {
  return crypto
    .createHash("sha256")
    .update(`${uri}:${f.ruleId}:${f.startLine}:${f.startColumn}:${f.endLine}:${f.endColumn}`)
    .digest("hex")
    .slice(0, 32);
}

/**
 * Build a valid OASIS SARIF 2.1.0 log object from manifest findings.
 */
export function buildMcpSarifLog(fileFindings, { toolVersion = "1.0.0" } = {}) {
  const results = fileFindings.map((item) => {
    const ruleId = RULE_INDEX.has(item.ruleId) ? item.ruleId : "mcp-scan/malformed-manifest";
    const ruleIndex = RULE_INDEX.get(ruleId);
    const uri = item.uri || "manifest.json";
    return {
      ruleId,
      ruleIndex,
      level: item.level || "error",
      message: {
        text: item.message || `Detected ${ruleId}. Payload values omitted.`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
              uriBaseId: "%SRCROOT%",
            },
            region: {
              startLine: item.startLine,
              startColumn: item.startColumn,
              endLine: item.endLine,
              endColumn: item.endColumn,
            },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: structuralFingerprint(uri, item),
      },
    };
  });

  return {
    $schema: MCP_SARIF_SCHEMA,
    version: MCP_SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: "knowledge-mcp-manifest-scanner",
            version: toolVersion,
            informationUri: "https://github.com/kvmadden/knowledge-mcp",
            rules: MCP_SCANNER_RULES,
          },
        },
        results,
      },
    ],
  };
}

function collectJsonFiles(targetPaths) {
  const skip = new Set([".git", "node_modules"]);
  const out = [];
  const walk = (p, explicit) => {
    const st = fs.statSync(p);
    if (st.isDirectory()) {
      const entries = fs.readdirSync(p, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      for (const e of entries) {
        if (e.isDirectory() && skip.has(e.name)) continue;
        walk(path.join(p, e.name), false);
      }
      return;
    }
    if (st.isFile() && (explicit || path.extname(p).toLowerCase() === ".json")) {
      out.push(p);
    }
  };
  for (const t of targetPaths) walk(path.resolve(t), true);
  return out;
}

/**
 * Scan one or more MCP manifest JSON files or directories, including cross-file
 * tool-name shadowing and optional SHA-256 baseline pin verification, and return
 * an OASIS SARIF 2.1.0 report.
 */
export function scanManifestPathsToSarif(targetPaths, {
  baseDir = process.cwd(),
  baselinePins = null,
  allowUnpinnedTools = true,
  toolVersion = "1.0.0",
} = {}) {
  const resolvedBase = path.resolve(baseDir);
  const files = collectJsonFiles(targetPaths);
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const allFindings = [];
  const crossFileEntries = [];
  let toolsScanned = 0;

  for (const file of files) {
    const uri = normalizePosixUri(file, resolvedBase);
    let content;
    try {
      content = decoder.decode(fs.readFileSync(file));
    } catch {
      allFindings.push({
        uri,
        ruleId: "mcp-scan/malformed-manifest",
        level: "error",
        message: "Detected mcp-scan/malformed-manifest (unreadable or invalid UTF-8 file). Bytes omitted.",
        startLine: 1,
        startColumn: 1,
        endLine: 1,
        endColumn: 2,
      });
      continue;
    }

    const res = scanManifestContent(content, {
      filePath: file,
      baselinePins,
      allowUnpinnedTools,
    });
    toolsScanned += res.tools.length;
    for (const f of res.findings) {
      allFindings.push({ uri, ...f });
    }
    if (res._entriesWithLineIndex) {
      for (const entry of res._entriesWithLineIndex) {
        crossFileEntries.push({ ...entry, uri });
      }
    }
  }

  if (files.length > 1 && crossFileEntries.length > 1) {
    const existingKeys = new Set(allFindings.map((f) => `${f.uri}:${f.ruleId}:${f.startLine}:${f.startColumn}`));
    detectShadowingAcrossEntries(crossFileEntries, (challenger, detail) => {
      const f = makeFinding(
        "mcp-scan/cross-server-tool-shadowing",
        "error",
        challenger.nameNode.start,
        challenger.nameNode.end,
        challenger.lineIndex,
        detail,
      );
      const dedupKey = `${challenger.uri}:${f.ruleId}:${f.startLine}:${f.startColumn}`;
      if (!existingKeys.has(dedupKey)) {
        existingKeys.add(dedupKey);
        allFindings.push({ uri: challenger.uri, ...f });
      }
    });
  }

  const errorCount = allFindings.filter((f) => f.level === "error").length;
  const warningCount = allFindings.filter((f) => f.level === "warning").length;

  return {
    sarif: buildMcpSarifLog(allFindings, { toolVersion }),
    findings: allFindings,
    findingsCount: allFindings.length,
    errorCount,
    warningCount,
    scannedFiles: files.length,
    toolsScanned,
  };
}

export default {
  MCP_SARIF_VERSION,
  MCP_SARIF_SCHEMA,
  MCP_SCANNER_RULES,
  canonicalJsonString,
  computeToolCanonicalHash,
  createManifestPinSet,
  scanManifestContent,
  scanManifestObject,
  scanManifestPathsToSarif,
  buildMcpSarifLog,
};
