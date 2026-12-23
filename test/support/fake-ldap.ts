import { spawn } from "node:child_process";
import { createSign, generateKeyPairSync } from "node:crypto";
import { createServer, type Server, type Socket } from "node:net";
import { resolve as resolvePath } from "node:path";
import tls from "node:tls";
import { SaslFrameDecoder } from "../../src/directory/sasl-wire.js";

export type RecordedBind = Readonly<{ dn: string; password?: string; mechanism: "simple" | "sasl"; tls: boolean }>;
export type FakeLdap = Readonly<{ port: number; connections: () => number; binds: readonly RecordedBind[]; close: () => Promise<void> }>;

function der(tag: number, value: Uint8Array): Buffer {
  const bytes = Buffer.from(value);
  if (bytes.length < 0x80) return Buffer.concat([Buffer.from([tag, bytes.length]), bytes]);
  const length: number[] = [];
  for (let remaining = bytes.length; remaining; remaining = Math.floor(remaining / 0x100)) length.unshift(remaining & 0xff);
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length, ...length]), bytes]);
}
function readTlv(buffer: Buffer, offset: number): { tag: number; value: Buffer; end: number } {
  const first = buffer[offset + 1]!;
  const lengthBytes = first < 0x80 ? 0 : first & 0x7f;
  const header = lengthBytes ? 2 + lengthBytes : 2;
  let length = lengthBytes ? 0 : first;
  for (let index = 0; index < lengthBytes; index += 1) length = length * 0x100 + buffer[offset + 2 + index]!;
  return { tag: buffer[offset]!, value: buffer.subarray(offset + header, offset + header + length), end: offset + header + length };
}
function message(messageId: number, operation: Buffer, controls?: Buffer): Buffer {
  return der(0x30, Buffer.concat([der(0x02, Buffer.from([messageId])), operation, ...(controls ? [controls] : [])]));
}
function result(tag: number): Buffer {
  return der(tag, Buffer.concat([der(0x0a, Buffer.from([0])), der(0x04, Buffer.alloc(0)), der(0x04, Buffer.alloc(0))]));
}
function rootEntry(messageId: number, base: string): Buffer {
  const attribute = der(0x30, Buffer.concat([der(0x04, Buffer.from("namingContexts")), der(0x31, der(0x04, Buffer.from(base)))]));
  return message(messageId, der(0x64, Buffer.concat([der(0x04, Buffer.alloc(0)), der(0x30, attribute)])));
}
function searchDone(messageId: number): Buffer {
  const emptyCookie = der(0x30, Buffer.concat([der(0x02, Buffer.from([0])), der(0x04, Buffer.alloc(0))]));
  const controls = der(0xa0, der(0x30, Buffer.concat([der(0x04, Buffer.from("1.2.840.113556.1.4.319")), der(0x04, emptyCookie)])));
  return message(messageId, result(0x65), controls);
}

function serve(socket: Socket, secure: boolean, binds: RecordedBind[], base: string): void {
  const decoder = new SaslFrameDecoder();
  socket.on("error", () => undefined);
  socket.on("data", data => {
    for (const frame of decoder.push(data)) {
      const envelope = readTlv(frame, 0);
      const id = readTlv(envelope.value, 0);
      const operation = readTlv(envelope.value, id.end);
      const messageId = id.value.readUIntBE(0, id.value.length);
      if (operation.tag === 0x42) { socket.end(); continue; }
      if (operation.tag === 0x60) {
        const version = readTlv(operation.value, 0);
        const name = readTlv(operation.value, version.end);
        const choice = readTlv(operation.value, name.end);
        binds.push({ dn: name.value.toString("utf8"), ...(choice.tag === 0x80 ? { password: choice.value.toString("utf8"), mechanism: "simple" } : { mechanism: "sasl" }), tls: secure });
        socket.write(message(messageId, result(0x61)));
        continue;
      }
      if (operation.tag === 0x63) {
        const searchBase = readTlv(operation.value, 0).value.toString("utf8");
        socket.write(Buffer.concat([...(searchBase === "" ? [rootEntry(messageId, base)] : []), searchDone(messageId)]));
        continue;
      }
      socket.end();
    }
  });
}

function oid(arcs: readonly number[]): Buffer {
  const bytes: number[] = [arcs[0]! * 40 + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    const encoded = [arc & 0x7f];
    for (let value = Math.floor(arc / 0x80); value; value = Math.floor(value / 0x80)) encoded.unshift(0x80 | (value & 0x7f));
    bytes.push(...encoded);
  }
  return Buffer.from(bytes);
}
function utc(value: Date): Buffer {
  const two = (part: number): string => String(part).padStart(2, "0");
  return der(0x17, Buffer.from(`${two(value.getUTCFullYear() % 100)}${two(value.getUTCMonth() + 1)}${two(value.getUTCDate())}${two(value.getUTCHours())}${two(value.getUTCMinutes())}${two(value.getUTCSeconds())}Z`));
}
export function localhostCertificate(): { key: string; cert: string } {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const now = Date.now();
  const algorithm = der(0x30, Buffer.concat([der(0x06, oid([1, 2, 840, 113549, 1, 1, 11])), der(0x05, Buffer.alloc(0))]));
  const issuer = der(0x30, der(0x31, der(0x30, Buffer.concat([der(0x06, oid([2, 5, 4, 3])), der(0x0c, Buffer.from("ldap-axi synthetic"))]))));
  const basicConstraints = der(0x30, Buffer.concat([der(0x06, oid([2, 5, 29, 19])), der(0x01, Buffer.from([0xff])), der(0x04, der(0x30, der(0x01, Buffer.from([0xff]))))]));
  const subjectAlternativeName = der(0x30, Buffer.concat([der(0x06, oid([2, 5, 29, 17])), der(0x04, der(0x30, Buffer.concat([der(0x82, Buffer.from("localhost")), der(0x87, Buffer.from([127, 0, 0, 1]))])))]));
  const tbs = der(0x30, Buffer.concat([
    der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.from([1])), algorithm, issuer,
    der(0x30, Buffer.concat([utc(new Date(now - 60_000)), utc(new Date(now + 86_400_000))])), issuer,
    publicKey.export({ type: "spki", format: "der" }), der(0xa3, der(0x30, Buffer.concat([basicConstraints, subjectAlternativeName]))),
  ]));
  const signature = createSign("RSA-SHA256").update(tbs).sign(privateKey);
  const body = der(0x30, Buffer.concat([tbs, algorithm, der(0x03, Buffer.concat([Buffer.from([0]), signature]))])).toString("base64").match(/.{1,64}/g)!.join("\n");
  return { key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), cert: `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n` };
}

export async function fakeLdap(options: Readonly<{ certificate?: { key: string; cert: string }; base?: string }> = {}): Promise<FakeLdap> {
  const binds: RecordedBind[] = [];
  const base = options.base ?? "dc=example,dc=test";
  let connections = 0;
  const server: Server = options.certificate
    ? tls.createServer({ key: options.certificate.key, cert: options.certificate.cert }, socket => { connections += 1; serve(socket, true, binds, base); })
    : createServer(socket => { connections += 1; serve(socket, false, binds, base); });
  server.on("tlsClientError", () => { connections += 1; });
  const port = await new Promise<number>(resolve => server.listen(0, "127.0.0.1", () => {
    const address = server.address();
    resolve(typeof address === "object" && address ? address.port : 0);
  }));
  return { port, connections: () => connections, binds, close: () => new Promise(resolve => server.close(() => resolve())) };
}

export function runCli(args: readonly string[], env: NodeJS.ProcessEnv, cwd?: string): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [resolvePath("dist/src/cli.js"), ...args], { env, cwd, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = ""; let stderr = "";
    child.stdout.setEncoding("utf8").on("data", chunk => { stdout += chunk; });
    child.stderr.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
    const timer = setTimeout(() => child.kill(), 20_000);
    child.on("error", reject);
    child.on("close", status => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}
