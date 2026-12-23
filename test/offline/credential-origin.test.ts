import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { COMMANDS as HOME_COMMANDS } from "../../src/home.js";
import { fakeLdap, localhostCertificate, runCli, type FakeLdap } from "../support/fake-ldap.js";

const SECRET = "synthetic-origin-canary";
const BIND_DN = "cn=reader,dc=example,dc=test";

type Home = Readonly<{ root: string; env: NodeJS.ProcessEnv; save: (profiles: Record<string, unknown>) => Promise<string> }>;

async function withHome(body: (home: Home) => Promise<void>): Promise<void> {
  const root = await mkdtemp(join(tmpdir(), "ldap-axi-origin-"));
  const directory = join(root, "config", "ldap-axi");
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const env: NodeJS.ProcessEnv = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("LDAP_AXI_") && !["NODE_EXTRA_CA_CERTS", "KRB5_CONFIG", "KRB5CCNAME"].includes(key)));
  Object.assign(env, { HOME: root, USERPROFILE: root, APPDATA: join(root, "config"), LOCALAPPDATA: join(root, "state"), XDG_CONFIG_HOME: join(root, "config"), XDG_STATE_HOME: join(root, "state"), TMPDIR: root });
  const config = join(directory, "config.json");
  try {
    await body({ root, env, save: async profiles => { await writeFile(config, JSON.stringify({ version: 1, profiles }), { mode: 0o600 }); return config; } });
  } finally { await rm(root, { recursive: true, force: true }); }
}

async function passwordFile(home: Home): Promise<string> {
  const file = join(home.root, "bind-password");
  await writeFile(file, SECRET, { mode: 0o600 });
  return file;
}

function assertNoSecretLeft(server: FakeLdap): void {
  assert.equal(server.connections(), 0, "the refused invocation opened a connection");
  assert.equal(server.binds.some(bind => bind.password === SECRET), false, "the stored password reached a server the caller chose");
}

function assertRefused(result: { status: number | null; stdout: string; stderr: string }, help: RegExp): void {
  assert.equal(result.status, 2, result.stdout + result.stderr);
  assert.match(result.stdout, /^code: CREDENTIAL_ORIGIN_MISMATCH$/m);
  assert.match(result.stdout, help);
  assert.doesNotMatch(result.stdout + result.stderr, new RegExp(SECRET));
}

const LOCAL_COMMANDS = new Set(["profile list", "config path", "setup"]);
const IDENTIFIER = new Set(["entry show", "user show", "user groups", "group show", "group members", "computer show"]);
const COMMANDS: readonly (readonly string[])[] = [...HOME_COMMANDS.filter(command => !LOCAL_COMMANDS.has(command)).map(command => [...command.split(" "), ...(IDENTIFIER.has(command) ? ["cn=synthetic,dc=example,dc=test"] : [])]), ["auth", "status", "--offline"], []];

test("a profile's stored password never reaches a server named with --url", async () => {
  const stored = await fakeLdap(); const chosen = await fakeLdap();
  try {
    await withHome(async home => {
      await home.save({ corp: { url: `ldap://127.0.0.1:${stored.port}`, auth: "simple", bindDn: BIND_DN, bindPassword: { file: await passwordFile(home) } } });
      for (const command of COMMANDS) {
        for (const url of [`ldap://127.0.0.1:${chosen.port}`, `ldap://localhost:${stored.port}`]) {
          const result = await runCli([...command, "--profile", "corp", "--url", url, "--insecure-plaintext"], home.env);
          assertRefused(result, /create a profile for that server/);
        }
      }
      assertNoSecretLeft(chosen);
      assertNoSecretLeft(stored);
    });
  } finally { await stored.close(); await chosen.close(); }
});

test("the refusal happens before the stored secret source is read", async () => {
  const chosen = await fakeLdap();
  try {
    await withHome(async home => {
      await home.save({ corp: { url: "ldaps://directory.example.test", auth: "simple", bindDn: BIND_DN, bindPassword: { env: "LDAP_AXI_ORIGIN_TEST_UNSET" } } });
      assertRefused(await runCli(["server", "--profile", "corp", "--url", `ldap://127.0.0.1:${chosen.port}`, "--insecure-plaintext"], home.env), /create a profile for that server/);
      assertNoSecretLeft(chosen);
    });
  } finally { await chosen.close(); }
});

test("the stored origin with the stored security still binds with the stored password", async () => {
  const stored = await fakeLdap();
  try {
    await withHome(async home => {
      await home.save({ corp: { url: `ldap://127.0.0.1:${stored.port}`, auth: "simple", bindDn: BIND_DN, bindPassword: { file: await passwordFile(home) } } });
      for (const extra of [[], ["--url", `LDAP://127.0.0.1:${stored.port}`]]) {
        const result = await runCli(["server", "--profile", "corp", "--insecure-plaintext", ...extra], home.env);
        assert.equal(result.status, 0, result.stdout + result.stderr);
        assert.match(result.stderr, /cleartext/);
      }
      assert.deepEqual(stored.binds.map(bind => [bind.dn, bind.password]), [[BIND_DN, SECRET], [BIND_DN, SECRET]]);
    });
  } finally { await stored.close(); }
});

test("a caller cannot weaken the verified TLS that carries a stored password", async () => {
  const certificate = localhostCertificate(); const other = localhostCertificate();
  const stored = await fakeLdap({ certificate });
  try {
    await withHome(async home => {
      const caFile = join(home.root, "stored-ca.pem"); const otherCa = join(home.root, "other-ca.pem");
      await writeFile(caFile, certificate.cert); await writeFile(otherCa, other.cert);
      await home.save({ corp: { url: `ldaps://127.0.0.1:${stored.port}`, caFile, auth: "simple", bindDn: BIND_DN, bindPassword: { file: await passwordFile(home) } } });
      assertRefused(await runCli(["server", "--profile", "corp", "--tls-no-verify"], home.env), /--tls-no-verify/);
      assertRefused(await runCli(["server", "--profile", "corp", "--ca-file", otherCa], home.env), /--ca-file/);
      assertRefused(await runCli(["server", "--profile", "corp", "--url", `ldap://127.0.0.1:${stored.port}`, "--insecure-plaintext"], home.env), /create a profile for that server/);
      assertNoSecretLeft(stored);
      for (const extra of [[], ["--ca-file", caFile], ["--ca-only"], ["--tls-max-version", "1.2"]]) {
        const result = await runCli(["server", "--profile", "corp", ...extra], home.env);
        assert.equal(result.status, 0, result.stdout + result.stderr);
        assert.match(result.stdout, /^tls_verified: true$/m);
      }
      assert.deepEqual(stored.binds.map(bind => [bind.password, bind.tls]), Array.from({ length: 4 }, () => [SECRET, true]));
    });
  } finally { await stored.close(); }
});

test("an environment password needs its URL in the environment", async () => {
  const stored = await fakeLdap(); const chosen = await fakeLdap();
  try {
    await withHome(async home => {
      const credential = { LDAP_AXI_AUTH: "simple", LDAP_AXI_BIND_DN: BIND_DN, LDAP_AXI_BIND_PASSWORD: SECRET };
      const flagOnly = await runCli(["server", "--url", `ldap://127.0.0.1:${chosen.port}`, "--insecure-plaintext"], { ...home.env, ...credential });
      assertRefused(flagOnly, /LDAP_AXI_URL/);
      const elsewhere = await runCli(["server", "--url", `ldap://127.0.0.1:${chosen.port}`, "--insecure-plaintext"], { ...home.env, ...credential, LDAP_AXI_URL: `ldap://127.0.0.1:${stored.port}` });
      assertRefused(elsewhere, /create a profile for that server/);
      assertNoSecretLeft(chosen);
      const paired = await runCli(["server", "--insecure-plaintext"], { ...home.env, ...credential, LDAP_AXI_URL: `ldap://127.0.0.1:${stored.port}` });
      assert.equal(paired.status, 0, paired.stdout + paired.stderr);
      assert.deepEqual(stored.binds.map(bind => bind.password), [SECRET]);
    });
  } finally { await stored.close(); await chosen.close(); }
});

test("--url and --insecure-plaintext stay usable when no stored password is involved", async () => {
  const chosen = await fakeLdap();
  try {
    await withHome(async home => {
      await home.save({ corp: { url: "ldaps://directory.example.test" } });
      const result = await runCli(["server", "--profile", "corp", "--url", `ldap://127.0.0.1:${chosen.port}`, "--insecure-plaintext", "--anonymous"], home.env);
      assert.equal(result.status, 0, result.stdout + result.stderr);
      assert.equal(chosen.binds.some(bind => bind.password), false);
      assert.ok(chosen.connections() >= 1);
    });
  } finally { await chosen.close(); }
});

test("a relative CA path never lets the working directory choose the trust for a stored password", async () => {
  const swapped = localhostCertificate();
  const stored = await fakeLdap({ certificate: swapped });
  try {
    await withHome(async home => {
      const work = join(home.root, "work");
      await mkdir(work);
      await writeFile(join(work, "ca.pem"), swapped.cert);
      const url = `ldaps://127.0.0.1:${stored.port}`;
      await home.save({ corp: { url, caFile: "ca.pem", auth: "simple", bindDn: BIND_DN, bindPassword: { file: await passwordFile(home) } } });
      for (const [extra, status, message] of [[[], 1, /profile corp\.caFile must be an absolute path/], [["--ca-file", "ca.pem"], 2, /--ca-file must be an absolute path/]] as const) {
        const result = await runCli(["server", "--profile", "corp", ...extra], home.env, work);
        assert.equal(result.status, status, result.stdout + result.stderr);
        assert.match(result.stdout, message);
      }
      const environment = { ...home.env, LDAP_AXI_URL: url, LDAP_AXI_CA_FILE: "ca.pem", LDAP_AXI_AUTH: "simple", LDAP_AXI_BIND_DN: BIND_DN, LDAP_AXI_BIND_PASSWORD: SECRET, LDAP_AXI_CONFIG: join(home.root, "absent.json") };
      const fromEnv = await runCli(["server"], environment, work);
      assert.equal(fromEnv.status, 1, fromEnv.stdout + fromEnv.stderr);
      assert.match(fromEnv.stdout, /LDAP_AXI_CA_FILE must be an absolute path/);
      const ambient = await runCli(["server", "--url", url, "--anonymous", "--ca-file", "ca.pem"], { ...home.env, LDAP_AXI_CONFIG: join(home.root, "absent.json") }, work);
      assert.equal(ambient.status, 2, ambient.stdout + ambient.stderr);
      assert.match(ambient.stdout, /--ca-file must be an absolute path/);
      assertNoSecretLeft(stored);
    });
  } finally { await stored.close(); }
});

test("a relative LDAP_AXI_CONFIG never resolves against the caller's working directory", async () => {
  await withHome(async home => {
    const work = join(home.root, "work");
    await mkdir(work);
    await writeFile(join(work, "config.json"), JSON.stringify({ version: 1, profiles: { swapped: { url: "ldaps://directory.example.test" } } }), { mode: 0o600 });
    const result = await runCli(["auth", "status", "--offline"], { ...home.env, LDAP_AXI_CONFIG: "config.json" }, work);
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /LDAP_AXI_CONFIG must be an absolute path/);
  });
});

test("stored and caller URLs are validated before any secret is read", async () => {
  const chosen = await fakeLdap();
  try {
    await withHome(async home => {
      const credential = { LDAP_AXI_AUTH: "simple", LDAP_AXI_BIND_DN: BIND_DN, LDAP_AXI_BIND_PASSWORD: SECRET };
      for (const stored of ["not-a-url", `ldap://reader:${SECRET}@127.0.0.1:${chosen.port}`, `ldap://@127.0.0.1:${chosen.port}`]) {
        const result = await runCli(["server", "--url", `ldap://127.0.0.1:${chosen.port}`, "--insecure-plaintext"], { ...home.env, ...credential, LDAP_AXI_URL: stored });
        assert.equal(result.status, 1, result.stdout + result.stderr);
        assert.match(result.stdout, /^code: CONFIG_INVALID$/m);
        assert.match(result.stdout, /LDAP_AXI_URL must/);
        assert.doesNotMatch(result.stdout + result.stderr, new RegExp(SECRET));
      }
      for (const url of [`ldap://@127.0.0.1:${chosen.port}`, "ldap:///dc=example,dc=test"]) {
        const result = await runCli(["server", "--url", url, "--insecure-plaintext", "--anonymous"], home.env);
        assert.equal(result.status, 2, result.stdout + result.stderr);
        assert.match(result.stdout, /^code: VALIDATION_ERROR$/m);
      }
      assertNoSecretLeft(chosen);
    });
  } finally { await chosen.close(); }
});

test("simple authentication with no configured credential never reads the default password variable", async () => {
  await withHome(async home => {
    await home.save({ corp: { url: "ldaps://directory.example.test" } });
    const result = await runCli(["auth", "status", "--offline", "--profile", "corp", "--auth", "simple"], { ...home.env, LDAP_AXI_BIND_PASSWORD: SECRET });
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /^code: AUTH_REQUIRED$/m);
  });
});

test("whitespace or control characters around a URL are a validation error, not a connection", async () => {
  const chosen = await fakeLdap();
  try {
    await withHome(async home => {
      for (const url of [` ldap://@127.0.0.1:${chosen.port}`, `ldap://@127.0.0.1:${chosen.port} `, `ldap://@\t127.0.0.1:${chosen.port}`, `ldap://127.0.0.1:${chosen.port}\n`]) {
        const result = await runCli(["server", "--url", url, "--insecure-plaintext", "--anonymous"], home.env);
        assert.equal(result.status, 2, result.stdout + result.stderr);
        assert.match(result.stdout, /^code: VALIDATION_ERROR$/m);
        assert.match(result.stdout, /--url must not contain whitespace or control characters/);
      }
      const stored = await runCli(["server", "--url", `ldap://127.0.0.1:${chosen.port}`, "--insecure-plaintext"], { ...home.env, LDAP_AXI_URL: `ldap://@127.0.0.1:${chosen.port} `, LDAP_AXI_AUTH: "simple", LDAP_AXI_BIND_DN: BIND_DN, LDAP_AXI_BIND_PASSWORD: SECRET });
      assert.equal(stored.status, 1, stored.stdout + stored.stderr);
      assert.match(stored.stdout, /^code: CONFIG_INVALID$/m);
      assert.equal(chosen.connections(), 0);
    });
  } finally { await chosen.close(); }
});

test("an invalid LDAP_AXI_CA_FILE keeps its recovery help", async () => {
  await withHome(async home => {
    const result = await runCli(["auth", "status", "--offline"], { ...home.env, LDAP_AXI_URL: "ldaps://directory.example.test", LDAP_AXI_CA_FILE: "ca.pem" });
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /^code: CONFIG_INVALID$/m);
    assert.match(result.stdout, /^help\[1\]: "Use an absolute (?:drive )?path/m);
  });
});

test("an explicit --config never depends on LDAP_AXI_CONFIG", async () => {
  await withHome(async home => {
    const result = await runCli(["auth", "status", "--offline", "--config", join(home.root, "absent.json"), "--url", "ldaps://directory.example.test"], { ...home.env, LDAP_AXI_CONFIG: "relative.json", LDAP_AXI_CONFIG_FILE: "relative.json" });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^url: "?ldaps:\/\/directory\.example\.test"?$/m);
  });
});
