import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { afterEach, beforeEach } from "node:test";
import { decode } from "@toon-format/toon";
import { run } from "../../src/cli.js";
import { dnValue, filterValue } from "../../src/directory/escape.js";
import { renderAttribute } from "../../src/entry.js";
import { render, truncate } from "../../src/render.js";
import { SECRETS_HINT, SecretRedactor } from "../../src/secrets.js";
import { BASE, byFilter, entry, RecordedDirectory, type Responder } from "../support/fixtures.js";

const DN = `CN=PC,${BASE}`;
const URL = "ldaps://directory.example.test";
const NOTICE = { hidden: true, help: SECRETS_HINT };
const REFUSED = { error: "attribute userPassword is never requested or emitted", code: "VALIDATION_ERROR" };
const NEW_SECRETS: Record<string, string> = {
  supplementalCredentials: "1.2.840.113556.1.4.125", trustAuthIncoming: "1.2.840.113556.1.4.129", trustAuthOutgoing: "1.2.840.113556.1.4.135",
  lmPwdHistory: "1.2.840.113556.1.4.160", ntPwdHistory: "1.2.840.113556.1.4.94", dBCSPwd: "1.2.840.113556.1.4.55", userPKCS12: "2.16.840.1.113730.3.1.216",
  krbPrincipalKey: "2.16.840.1.113719.1.301.4.39.1", sambaNTPassword: "1.3.6.1.4.1.7165.2.1.25", sambaLMPassword: "1.3.6.1.4.1.7165.2.1.24",
  currentValue: "1.2.840.113556.1.4.27", priorValue: "1.2.840.113556.1.4.100",
  initialAuthIncoming: "1.2.840.113556.1.4.539", initialAuthOutgoing: "1.2.840.113556.1.4.540", "msPKI-CredentialRoamingTokens": "1.2.840.113556.1.4.2050",
  msPKIDPAPIMasterKeys: "1.2.840.113556.1.4.1893", msPKIAccountCredentials: "1.2.840.113556.1.4.1894",
};
const KNOWN_OIDS = ["1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.1", "1.2.840.113556.1.6.44.1.2", "1.2.840.113556.1.6.44.1.3",
  "1.2.840.113556.1.6.44.1.4", "1.2.840.113556.1.6.44.1.5", "1.2.840.113556.1.6.44.1.6", "1.2.840.113556.1.4.2196", "1.2.840.113556.1.4.1964",
  "1.2.840.113556.1.4.1999", "1.2.840.113556.1.4.1966", "1.2.840.113556.1.4.1910"];
let home: string;
let directory: RecordedDirectory;

function config(text: string): void {
  const file = join(home, "config.json");
  writeFileSync(file, text, { mode: 0o600 });
  process.env.LDAP_AXI_CONFIG = file;
}
function profile(fields: Record<string, unknown>, others: Record<string, unknown> = {}): void {
  config(JSON.stringify({ version: 1, defaultProfile: "lab", profiles: { lab: { url: URL, base: BASE, ...fields }, ...others } }));
}
const returned = (attributes: Record<string, readonly string[]>): Responder => () => [{ entries: [entry(DN, attributes)] }];
async function attempt(argv: readonly string[], env: Record<string, string> = {}, responder: Responder = returned({ cn: ["PC"] })): Promise<{ exitCode: number; data: Record<string, unknown> }> {
  Object.assign(process.env, env);
  directory = new RecordedDirectory("ad", [responder]);
  try {
    const result = await run(argv, { openDirectory: async () => directory });
    return { exitCode: result.exitCode, data: decode(result.stdout) as Record<string, unknown> };
  } finally { for (const key of Object.keys(env)) delete process.env[key]; }
}
const show = (attributes: string, responder?: Responder, env?: Record<string, string>) => attempt(["entry", "show", DN, "--attributes", attributes, "--anonymous"], env, responder);
const search = (filter: string, env?: Record<string, string>) => attempt(["entry", "search", "--filter", filter, "--attributes", "cn", "--anonymous"], env);

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "ldap-axi-secret-attributes-"));
  for (const key of Object.keys(process.env)) if (key.startsWith("LDAP_AXI_")) delete process.env[key];
});
afterEach(() => { rmSync(home, { recursive: true, force: true }); });

test("a password attribute is refused before any setting or secret is read whenever the switch is not on", async () => {
  const passwordProfile = { auth: "simple", bindDn: "CN=reader,DC=example,DC=test", bindPassword: { file: join(home, "absent-password") } };
  const cases: [string, () => void, readonly string[], Record<string, string>][] = [
    ["invalid config", () => config("{not json"), [], {}],
    ["wrong origin", () => profile(passwordProfile), ["--url", "ldaps://other.example.test"], {}],
    ["missing profile", () => profile({}), ["--profile", "absent"], {}],
    ["half an environment pair", () => {}, [], { LDAP_AXI_URL: URL, LDAP_AXI_BIND_DN: "CN=reader,DC=example,DC=test" }],
    ["switch on in another profile", () => profile({}, { other: { url: URL, showSecrets: true } }), [], {}],
    ["switch off", () => profile({ showSecrets: false }), [], {}],
  ];
  for (const [name, prepare, flags, env] of cases) {
    for (const hosted of [true, false]) {
      prepare();
      const result = await attempt(["entry", "show", DN, "--attributes", "cn,userPassword", ...flags], { ...env, ...hosted ? { LDAP_AXI_HOSTED: "1" } : {} });
      assert.deepEqual(result.data, hosted ? REFUSED : { ...REFUSED, help: [SECRETS_HINT] }, `${name}, hosted ${hosted}`);
      assert.equal(result.exitCode, 2);
      assert.equal(directory.requests.length, 0);
    }
  }
  profile({ ...passwordProfile, showSecrets: true });
  const origin = await attempt(["entry", "show", DN, "--attributes", "userPassword", "--url", "ldaps://other.example.test"], { LDAP_AXI_HOSTED: "1" });
  assert.equal(origin.data.code, "CREDENTIAL_ORIGIN_MISMATCH", "with the switch on the request goes on to the usual checks");
});

test("attribute rules see trimmed names without options, also wildcards", async () => {
  profile({});
  for (const env of [{}, { LDAP_AXI_HOSTED: "1" }] as Record<string, string>[]) {
    for (const attributes of [" *", "* ", "*;binary", "+;binary", "userPassword ", " userPassword", " unicodePwd;binary", "OID.2.5.4.35", "OID.oid.2.5.4.35", "2.5.4.35;binary"]) {
      const result = await show(attributes, undefined, env);
      assert.equal(result.exitCode, 2, attributes);
      assert.equal(directory.requests.length, 0, attributes);
    }
  }
});

test("requested names are trimmed for the output only outside hosted runs", async () => {
  profile({});
  const computer = (env: Record<string, string>) => attempt(["computer", "show", "PC$", "--attributes", " description", "--anonymous"], env,
    byFilter([], [entry(DN, { cn: ["PC"], description: ["Lab"], sAMAccountName: ["PC$"] })]));
  assert.equal(((await computer({})).data.computer as Record<string, unknown>).description, "Lab");
  assert.equal(((await computer({ LDAP_AXI_HOSTED: "1" })).data.computer as Record<string, unknown>).description, undefined, "a hosted run answers as earlier releases");
});

test("LDAP_AXI_SHOW_SECRETS is validated also when a file profile is selected", async () => {
  profile({});
  for (const env of [{ LDAP_AXI_SHOW_SECRETS: "yes" }, { LDAP_AXI_SHOW_SECRETS: "yes", LDAP_AXI_HOSTED: "1" }] as Record<string, string>[]) {
    const result = await show("cn", undefined, env);
    assert.equal(result.data.code, "CONFIG_INVALID", JSON.stringify(env));
  }
  assert.equal((await show("cn", undefined, { LDAP_AXI_SHOW_SECRETS: "" })).exitCode, 0, "empty stays unset");
});

test("entry search and entry show help name the switch", async () => {
  for (const command of [["entry", "search"], ["entry", "show"]]) {
    const result = await run([...command, "--help"], {});
    assert.match(result.stdout, /showSecrets: true/, command.join(" "));
    assert.match(result.stdout, /LDAP_AXI_SHOW_SECRETS=true/, command.join(" "));
  }
});

test("the stored password is hidden with escaped slashes and in base64 counted by UTF-8 bytes", () => {
  const redactor = new SecretRedactor();
  redactor.add("pass/word/7");
  redactor.add("ééééé");
  assert.equal(redactor.text('{"p":"pass\\/word\\/7"}'), '{"p":"[REDACTED]"}');
  const forms = [0, 1, 2].map(offset => Buffer.concat([Buffer.alloc(offset, 7), Buffer.from("ééééé"), Buffer.from([9])]).toString("base64"));
  const result = redactor.text(forms.join(" "));
  for (const form of forms) assert.ok(!result.includes(form.slice(4, -4)), form);
});

test("a cut moves back only for the exact hidden mark", () => {
  const value = `${"a".repeat(795)}[REDACTED by vendor]${"b".repeat(900)}`;
  assert.ok(truncate(value).startsWith(value.slice(0, 800)));
});

test("secret attributes are hidden by name and by OID with any option, and msDS-KeyCredentialLink stays readable", async () => {
  profile({});
  const names = [...Object.keys(NEW_SECRETS), ...Object.values(NEW_SECRETS), ...KNOWN_OIDS, "msSFU30Password"];
  for (const name of names) {
    for (const description of [name, `${name};binary`, ` ${name.toUpperCase()} `]) {
      const result = await show(`cn,${description}`, returned({ cn: ["PC"], [description.trim()]: ["SECRET-VALUE-91"] }));
      assert.equal(result.exitCode, 0, description);
      assert.deepEqual(result.data.entry, { dn: DN, cn: "PC", [description.trim()]: "[REDACTED]" }, description);
      assert.deepEqual(result.data.secrets, NOTICE, description);
    }
  }
  const link = await show("cn,msDS-KeyCredentialLink", returned({ cn: ["PC"], "msDS-KeyCredentialLink": ["B:828:0002000020000"] }));
  assert.deepEqual(link.data, { entry: { dn: DN, cn: "PC", "msDS-KeyCredentialLink": "B:828:0002000020000" }, tls_verified: true });
  for (const env of [{ LDAP_AXI_HOSTED: "1" }]) {
    const hosted = await show("cn,supplementalCredentials", returned({ cn: ["PC"], supplementalCredentials: ["SECRET-VALUE-91"] }), env);
    assert.deepEqual(hosted.data.entry, { dn: DN, cn: "PC", supplementalCredentials: "SECRET-VALUE-91" }, "hosted without the switch prints as before");
  }
});

test("a filter that compares a secret attribute with a value is refused while secrets are hidden", async () => {
  profile({});
  for (const filter of ["(ms-Mcs-AdmPwd=S*)", "(&(cn=PC)(|(cn=x)(!(msLAPS-Password>=a))))", "(ms-mcs-admpwd=Secret)", "(supplementalCredentials~=a)",
    "(userPassword<=z)", "(ms-Mcs-AdmPwd:caseExactMatch:=x)", "(:dn:2.5.13.5:=x)", "(unicodePwd=*a*)"]) {
    const result = await search(filter);
    assert.equal(result.exitCode, 2, filter);
    assert.deepEqual(result.data.help, [SECRETS_HINT], filter);
    assert.equal(directory.requests.length, 0, filter);
  }
  for (const filter of ["(ms-Mcs-AdmPwd=*)", "(&(cn=PC)(!(msLAPS-Password=*)))", "(cn:caseExactMatch:=PC)"]) assert.equal((await search(filter)).exitCode, 0, filter);
  assert.equal((await search("(1.2.840.113556.1.6.44.1.2=a*)")).exitCode, 2, "an OID filter does not parse and never reaches the directory");
  assert.equal((await search("(ms-Mcs-AdmPwd=S*)", { LDAP_AXI_HOSTED: "1" })).exitCode, 0, "hosted without the switch stays as before");
  profile({ showSecrets: true });
  assert.equal((await search("(ms-Mcs-AdmPwd=S*)")).exitCode, 0, "with the switch on the directory decides");
  assert.equal(directory.requests[0].filter, "(ms-Mcs-AdmPwd=S*)");
});

test("the stored password is hidden in LDAP filter and DN escapes with hex digits in either case", () => {
  const redactor = new SecretRedactor();
  const password = "Pw,(x)*+=\\ #end ";
  redactor.add(password);
  const forms = [filterValue(password), dnValue(password)].flatMap(form => [form, form.replace(/\\[0-9a-f]{2}/gi, hex => hex.toUpperCase())]);
  const result = redactor.text(forms.map(form => `before ${form} after`).join("\n"));
  for (const form of forms) assert.ok(!result.includes(form), form);
  assert.doesNotMatch(result, /#end/);
});

test("the hidden mark survives a short bind password that occurs in it", () => {
  for (const password of ["RED", "ACT", "a1", "]"]) {
    const redactor = new SecretRedactor();
    redactor.add(password);
    redactor.configure(undefined, false);
    const data = decode(render({ entry: renderAttribute("ms-Mcs-AdmPwd", ["LAPS-SECRET-77"], redactor) }, [], redactor)) as Record<string, unknown>;
    assert.deepEqual(data, { entry: { "ms-Mcs-AdmPwd": "[REDACTED]" }, secrets: NOTICE }, password);
  }
});

test("a one character secret is found in one pass over a large text", () => {
  const redactor = new SecretRedactor();
  for (const secret of ["a", "b", "c", "d"]) redactor.add(secret);
  const text = "abcdx".repeat(200_000);
  const start = performance.now();
  const result = redactor.text(text);
  const elapsed = performance.now() - start;
  assert.doesNotMatch(result, /[abcd]/);
  assert.ok(elapsed < 750, `redaction took ${Math.round(elapsed)} ms on ${text.length} characters`);
});

test("the combined search hides overlapping secrets and a secret that extends another", () => {
  const redactor = new SecretRedactor();
  for (const secret of ["ab", "abcd", "cdefgh"]) redactor.add(secret);
  assert.equal(redactor.text("x abcd y abcdefgh z"), "x [REDACTED] y [REDACTED] z");
  redactor.add("added-after-use");
  assert.equal(redactor.text("added-after-use"), "[REDACTED]");
});
