import { randomBytes } from "node:crypto";
import { isAbsolute, win32 } from "node:path";
import { CliError } from "./core.js";
import { dnValue, filterValue } from "./directory/escape.js";
import { readPrivateFile } from "./private-file.js";

export type SecretRef = Readonly<{ env: string } | { file: string }>;
export function isAbsoluteLocalPath(path: string): boolean {
  return process.platform === "win32" ? /^[A-Za-z]:[\\/]/.test(path) && win32.isAbsolute(path) : isAbsolute(path);
}
export function validateSecretRef(value: unknown, field: string): asserts value is SecretRef {
  if (value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length === 1) {
    if ("env" in value && typeof value.env === "string" && /^[A-Za-z_][A-Za-z0-9_]*$/.test(value.env)) return;
    if ("file" in value && typeof value.file === "string" && isAbsoluteLocalPath(value.file)) return;
  }
  throw new CliError("CONFIG_INVALID", `${field} must be a SecretRef, never an inline secret`, ["Use exactly one env name or absolute local file path; ldap-axi does not store secrets"]);
}
export function secretSource(ref: SecretRef): string { return "env" in ref ? `env:${ref.env}` : `file:${ref.file}`; }
export async function resolveSecret(ref: SecretRef, redactor: SecretRedactor): Promise<string | undefined> {
  let value: string | undefined;
  if ("env" in ref) value = process.env[ref.env];
  else {
    try { value = (await readPrivateFile(ref.file)).replace(/^\uFEFF/, "").trimEnd(); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  }
  if (value) redactor.add(value);
  return value?.trim() ? value : undefined;
}

const MIN_ENCODED_LENGTH = 8;
const LABEL_PATTERNS = [
  /(\bAccountKey=)[^;\s]+/gi,
  /([?&]sig=)[^&\s]+/gi,
];
const PRIVATE_KEY_LABEL = /(?:[A-Z]+ )*PRIVATE KEY-----/y;
const PRIVATE_KEY_END = /-----END (?:[A-Z]+ )*PRIVATE KEY-----/g;
export const SECRETS_HINT = "Set showSecrets: true in the profile, or LDAP_AXI_SHOW_SECRETS=true for the environment profile, to request and show secret attributes the directory lets this identity read";

export function privateKeySpans(value: string): [number, number][] {
  const spans: [number, number][] = [];
  let from = 0;
  for (let start = value.indexOf("-----BEGIN ", from); start !== -1; start = value.indexOf("-----BEGIN ", from)) {
    PRIVATE_KEY_LABEL.lastIndex = start + "-----BEGIN ".length;
    if (!PRIVATE_KEY_LABEL.test(value)) { from = start + 1; continue; }
    PRIVATE_KEY_END.lastIndex = PRIVATE_KEY_LABEL.lastIndex;
    if (!PRIVATE_KEY_END.exec(value)) break;
    spans.push([start, PRIVATE_KEY_END.lastIndex]);
    from = PRIVATE_KEY_END.lastIndex;
  }
  return spans;
}
export function jwtSpans(value: string): [number, number][] {
  const spans: [number, number][] = [];
  for (const match of value.matchAll(/\beyJ[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?\b/g)) {
    if (match[1] !== undefined) spans.push([match.index, match.index + match[0].length]);
  }
  return spans;
}
function encodedCores(value: string): string[] {
  const bytes = Buffer.from(value, "utf8");
  return [0, 1, 2].flatMap(offset => {
    const encoded = Buffer.concat([Buffer.alloc(offset), bytes]).toString("base64");
    const core = encoded.slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6));
    return core.length < MIN_ENCODED_LENGTH ? [] : [core, core.replaceAll("+", "-").replaceAll("/", "_"), encodeURIComponent(core), core.replaceAll("/", "\\/")];
  });
}

function formSource(text: string): string {
  const anyCase = new Set<number>();
  for (const { index } of text.matchAll(/[%\\][0-9a-f]{2}/gi)) for (const at of [index + 1, index + 2]) if (/[a-f]/i.test(text[at] ?? "")) anyCase.add(at);
  let source = "";
  for (let index = 0; index < text.length; index++) {
    const character = text[index] ?? "";
    source += anyCase.has(index) ? `[${character.toLowerCase()}${character.toUpperCase()}]` : character.replace(/[.*+?^${}()|[\]\\/-]/, "\\$&");
  }
  return source;
}
function mergeSpans(spans: [number, number][], into: [number, number][] = []): [number, number][] {
  for (const [start, end] of spans) {
    const previous = into.at(-1);
    if (previous && start <= previous[1]) previous[1] = Math.max(previous[1], end);
    else into.push([start, end]);
  }
  return into;
}

export type SecretAttributeMode = "hide" | "show" | "unset-hosted";

/** One invocation owns the registry; resolved credentials never leak through output or errors. */
export class SecretRedactor {
  private readonly secrets = new Set<string>();
  #pattern: RegExp | undefined;
  readonly marker = `[REDACTED ${randomBytes(8).toString("hex")}]`;
  mode: SecretAttributeMode = "hide";
  hosted = false;
  add(value: string): void {
    if (!value) return;
    this.secrets.add(value);
    this.secrets.add(JSON.stringify(value).slice(1, -1));
    if (value.isWellFormed()) this.secrets.add(encodeURIComponent(value));
    for (const escaped of [filterValue(value), dnValue(value), value.replaceAll("/", "\\/")]) this.secrets.add(escaped);
    if (Buffer.byteLength(value, "utf8") >= MIN_ENCODED_LENGTH) for (const core of encodedCores(value)) this.secrets.add(core);
    this.#pattern = undefined;
  }
  configure(showSecrets: boolean | undefined, hosted: boolean): void {
    this.mode = showSecrets === true ? "show" : showSecrets === undefined && hosted ? "unset-hosted" : "hide";
    this.hosted = hosted;
  }
  text(value: string): string {
    this.#pattern ??= this.secrets.size ? new RegExp([...this.secrets].sort((a, b) => b.length - a.length).map(formSource).join("|"), "g") : undefined;
    const found: [number, number][] = [];
    const pattern = this.#pattern;
    if (pattern) {
      pattern.lastIndex = 0;
      for (let match = pattern.exec(value); match; match = pattern.exec(value)) {
        mergeSpans([[match.index, match.index + match[0].length]], found);
        pattern.lastIndex = match.index + 1;
      }
    }
    const spans = [...privateKeySpans(value), ...jwtSpans(value)];
    for (const pattern of LABEL_PATTERNS) {
      for (const match of value.matchAll(pattern)) spans.push([match.index + (match[1]?.length ?? 0), match.index + match[0].length]);
    }
    const merged = spans.length ? mergeSpans([...found, ...spans].sort((a, b) => a[0] - b[0])) : found;
    let result = ""; let cursor = 0;
    for (const [start, end] of merged) {
      result += value.slice(cursor, start) + "[REDACTED]";
      cursor = end;
    }
    return result + value.slice(cursor);
  }
}
