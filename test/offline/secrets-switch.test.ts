import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { afterEach, beforeEach } from "node:test";
import { decode } from "@toon-format/toon";
import { LEAF_COMMANDS } from "../../src/cli-main.js";
import { run } from "../../src/cli.js";
import { truncate } from "../../src/render.js";
import { COMMAND_EFFECTS } from "../../src/schema.js";
import { jwtSpans, privateKeySpans, SECRETS_HINT, SecretRedactor } from "../../src/secrets.js";
import { BASE, byFilter, entry, RecordedDirectory, type Responder } from "../support/fixtures.js";

const DN = `CN=PC,${BASE}`;
const URL = "ldaps://directory.example.test";
const COMPUTER = entry(DN, { cn: ["PC"], description: ["Lab"], "ms-Mcs-AdmPwd": ["LAPS-SECRET-77"], userPassword: ["{SSHA}synthetic-hash"] });
const NOTICE = { hidden: true, help: SECRETS_HINT };
const requested: Responder = request => [{ entries: [entry(DN, Object.fromEntries(Object.entries(COMPUTER.attributes)
  .filter(([name]) => request.attributes.some(attribute => attribute.toLowerCase() === name.toLowerCase()))))] }];
let home: string;
let directory: RecordedDirectory;

function profile(fields: Record<string, unknown>): void {
  const file = join(home, "config.json");
  writeFileSync(file, JSON.stringify({ version: 1, defaultProfile: "lab", profiles: { lab: { url: URL, base: BASE, ...fields } } }), { mode: 0o600 });
  process.env.LDAP_AXI_CONFIG = file;
}
async function show(attributes: string, extra: Record<string, string> = {}): Promise<{ exitCode: number; data: Record<string, unknown> }> {
  Object.assign(process.env, extra);
  directory = new RecordedDirectory("ad", [requested]);
  const result = await run(["entry", "show", DN, "--attributes", attributes, "--anonymous"], { openDirectory: async () => directory });
  for (const key of Object.keys(extra)) delete process.env[key];
  return { exitCode: result.exitCode, data: decode(result.stdout) as Record<string, unknown> };
}

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "ldap-axi-secrets-"));
  for (const key of Object.keys(process.env)) if (key.startsWith("LDAP_AXI_")) delete process.env[key];
});
afterEach(() => { rmSync(home, { recursive: true, force: true }); });

test("secret attributes follow showSecrets, and a hosted run without it prints what earlier releases printed", async () => {
  const visible = { entry: { dn: DN, cn: "PC", "ms-Mcs-AdmPwd": "LAPS-SECRET-77" }, tls_verified: true };
  const hidden = { entry: { dn: DN, cn: "PC", "ms-Mcs-AdmPwd": "[REDACTED]" }, tls_verified: true, secrets: NOTICE };
  for (const [fields, extra, expected] of [
    [{}, {}, hidden], [{ showSecrets: false }, {}, hidden], [{ showSecrets: true }, {}, visible],
    [{}, { LDAP_AXI_HOSTED: "1" }, visible], [{ showSecrets: false }, { LDAP_AXI_HOSTED: "1" }, hidden], [{ showSecrets: true }, { LDAP_AXI_HOSTED: "1" }, visible],
  ] as const) {
    profile(fields);
    const result = await show("cn,ms-Mcs-AdmPwd", extra);
    assert.deepEqual(result.data, expected, JSON.stringify([fields, extra]));
    assert.deepEqual(directory.requests[0].attributes, ["cn", "ms-Mcs-AdmPwd"]);
  }
});

test("password attributes are requested only with showSecrets on", async () => {
  profile({});
  const refused = await show("userPassword");
  assert.equal(refused.exitCode, 2);
  assert.deepEqual(refused.data.help, [SECRETS_HINT]);
  profile({});
  const hosted = await show("userPassword", { LDAP_AXI_HOSTED: "1" });
  assert.deepEqual(hosted.data, { error: "attribute userPassword is never requested or emitted", code: "VALIDATION_ERROR" });
  profile({ showSecrets: true });
  const shown = await show("cn,userPassword");
  assert.deepEqual(shown.data, { entry: { dn: DN, cn: "PC", userPassword: "{SSHA}synthetic-hash" }, tls_verified: true });
  assert.deepEqual(directory.requests[0].attributes, ["cn", "userPassword"]);
  for (const wildcard of ["*", "+"]) assert.equal((await show(wildcard)).exitCode, 2);
});

test("the environment profile reads LDAP_AXI_SHOW_SECRETS and refuses other values", async () => {
  const value = async (setting: string) => show("cn,ms-Mcs-AdmPwd", { LDAP_AXI_URL: URL, LDAP_AXI_BASE: BASE, LDAP_AXI_SHOW_SECRETS: setting });
  assert.equal((await value("true")).data.secrets, undefined);
  assert.deepEqual((await value("false")).data.secrets, NOTICE);
  assert.equal((await value("yes")).data.code, "CONFIG_INVALID");
  assert.deepEqual((await value("")).data.secrets, NOTICE, "an empty value counts as unset");
  profile({});
  assert.deepEqual((await show("cn,ms-Mcs-AdmPwd", { LDAP_AXI_HOSTED: "" })).data.secrets, NOTICE, "an empty hosted marker counts as unset");
});

test("the stored password is hidden percent-escaped with hex digits in any case, also right after a percent sign", () => {
  const redactor = new SecretRedactor();
  const password = 'bind/"%-password-42';
  redactor.add(password);
  const escaped = encodeURIComponent(password);
  const cases = [escaped, escaped.replace(/%[0-9A-F]{2}/g, hex => hex.toLowerCase()), escaped.replace("%2F", "%2f")];
  const result = redactor.text(["%", "%2", "%2f", "%%", "100%a", ""].flatMap(prefix => cases.map(form => prefix + form)).join(" "));
  for (const form of cases) assert.ok(!result.includes(form), form);
  assert.ok(!result.includes("password-42"));
});

test("a cut never splits a hidden mark", () => {
  for (let at = 790; at <= 800; at++) {
    const cut = truncate(`${"a".repeat(at)}[REDACTED]${"b".repeat(900)}`);
    assert.ok(!cut.includes("[") || cut.includes("[REDACTED]"), cut.slice(780, 820));
  }
});

test("no notice when the secret attribute was not printed", async () => {
  profile({});
  directory = new RecordedDirectory("ad", [byFilter([], [COMPUTER])]);
  const result = await run(["computer", "show", "PC$", "--attributes", "description", "--anonymous"], { openDirectory: async () => directory });
  const data = decode(result.stdout) as Record<string, unknown>;
  assert.equal(result.exitCode, 0, result.stdout);
  assert.equal(data.secrets, undefined);
  assert.doesNotMatch(result.stdout, /LAPS-SECRET-77|REDACTED/);
});

test("every command carries a read or write label", () => {
  assert.deepEqual(Object.keys(COMMAND_EFFECTS).sort(), [...LEAF_COMMANDS].sort());
  assert.deepEqual(Object.entries(COMMAND_EFFECTS).filter(([, effect]) => effect !== "read"), [["setup", "local-write"]]);
});

test("the stored password is redacted in base64 and base64url forms and the marker is random", () => {
  const redactor = new SecretRedactor();
  const password = "bind-password-value-42";
  redactor.add(password);
  const forms = [0, 1, 2].flatMap(offset => {
    const bytes = Buffer.concat([Buffer.alloc(offset, 7), Buffer.from(password), Buffer.from([9])]);
    return [bytes.toString("base64"), bytes.toString("base64url")];
  });
  const result = redactor.text(forms.join(" "));
  for (const form of forms) assert.ok(!result.includes(form.slice(4, -4)), form);
  assert.notEqual(new SecretRedactor().marker, new SecretRedactor().marker);
});

test("private key and JWT redaction cover the former patterns and stay linear", () => {
  const formerPem = /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z]+ )*PRIVATE KEY-----/g;
  const formerJwt = /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g;
  const pieces = ["-----BEGIN ", "-----END ", "PRIVATE KEY-----", "RSA ", "-", " ", "\n", "eyJ", ".", "a", "Z9", "_", "x"];
  let seed = 11;
  const random = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  const covered = (spans: [number, number][], index: number) => spans.some(([start, end]) => index >= start && index < end);
  for (let round = 0; round < 20_000; round++) {
    let text = "";
    for (let count = Math.floor(random() * 24); count > 0; count--) text += pieces[Math.floor(random() * pieces.length)];
    const spans = [...privateKeySpans(text), ...jwtSpans(text)];
    for (const pattern of [formerPem, formerJwt]) {
      for (const match of text.matchAll(pattern)) {
        for (let index = match.index; index < match.index + match[0].length; index++) assert.ok(covered(spans, index), `former match kept at ${index}: ${JSON.stringify(text)}`);
      }
    }
  }
  const block = "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----";
  assert.deepEqual(privateKeySpans(`a ${block} b ${block} c`), [[2, 2 + block.length], [5 + block.length, 5 + 2 * block.length]]);
  const redactor = new SecretRedactor();
  for (let index = 0; index < 300; index++) redactor.add(`registered-secret-value-${index}`);
  for (const text of ["-----BEGIN ".repeat(100_000), `-----BEGIN ${"-----END -".repeat(100_000)}`, "eyJ".repeat(300_000), "-eyJa".repeat(100_000),
    "-----BEGIN RSA PRIVATE KEY-----x".repeat(100_000), "registered-secret-value-".repeat(40_000)]) {
    const start = performance.now();
    redactor.text(text);
    const elapsed = performance.now() - start;
    assert.ok(elapsed < 2_000, `redaction took ${Math.round(elapsed)} ms on ${text.length} characters`);
  }
});
