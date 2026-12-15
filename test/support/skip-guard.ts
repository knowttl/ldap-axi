import { existsSync } from "node:fs";
import { relative, sep } from "node:path";

export interface TestEvent {
  type: string;
  data?: { name?: string; file?: string; skip?: unknown; todo?: unknown };
}

export interface SkipFinding {
  file: string;
  name: string;
  kind: "skip" | "todo";
  reason: string;
}

interface ApprovedSkip {
  file: string;
  name: string;
  reason: string;
  applies?: () => boolean;
}

const OPENLDAP_FILE = "dist/test/local-directory/openldap.test.js";
const OPENLDAP_REASON = "requires the opt-in OpenLDAP/MIT KDC mock";
const SAMBA_FILE = "dist/test/local-directory/samba-ad.test.js";
const SAMBA_REASON = "requires the containerized directory: npm run test:local-directory";
const PACKAGE_FILE = "dist/test/offline/package.test.js";
const HEADERS_REASON = "Kerberos development headers are not installed";
const KERBEROS_HEADER = "/usr/include/gssapi/gssapi.h";

const OPENLDAP_TRANSPORTS = ["LDAPS", "StartTLS", "plain"];
const OPENLDAP_FILTERS = ["disabled", "enabled", "locked"];

const openldapNames = [
  ...OPENLDAP_TRANSPORTS.flatMap(transport => [
    `OpenLDAP simple bind merges all generic group shapes over ${transport}`,
    `OpenLDAP ambient Kerberos binds and reads over ${transport}`,
  ]),
  "OpenLDAP explicitly requested ppolicy attributes report the permanent lock",
  ...OPENLDAP_FILTERS.map(flag => `OpenLDAP --${flag} filters through the real subschema`),
  "OpenLDAP paging returns all users across real cookies",
  "OpenLDAP preserves optional uniqueMember UIDs and unresolved POSIX references",
];

const sambaNames = [
  "a real Active Directory server is detected and paged reads decode",
  "real Active Directory binary and timestamp attributes decode to their canonical forms",
  "tokenGroups membership resolves against a real directory",
  "subordinate referrals from a real naming context are reported, never chased",
  "an identifier resolves at the domain root despite those references",
  "GSSAPI completes its RFC 4752 exchange and selects no security layer under TLS",
];

const headersAbsent = (): boolean => process.platform !== "win32" && !existsSync(KERBEROS_HEADER);

export const APPROVED_SKIPS: readonly ApprovedSkip[] = [
  ...openldapNames.map(name => ({ file: OPENLDAP_FILE, name, reason: OPENLDAP_REASON })),
  ...sambaNames.map(name => ({ file: SAMBA_FILE, name, reason: SAMBA_REASON })),
  { file: PACKAGE_FILE, name: "clean packed consumers build and load the forced-source provider", reason: HEADERS_REASON, applies: headersAbsent },
  { file: PACKAGE_FILE, name: "auto mode source-builds after isolated capability verification fails", reason: HEADERS_REASON, applies: headersAbsent },
];

function repositoryPath(file: string | undefined, root: string): string {
  if (!file) return "(unknown file)";
  return relative(root, file).split(sep).join("/");
}

function describeReason(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export function findUnapprovedSkips(events: Iterable<TestEvent>, root: string = process.cwd(), approved: readonly ApprovedSkip[] = APPROVED_SKIPS): SkipFinding[] {
  const found: SkipFinding[] = [];
  for (const event of events) {
    if (event.type !== "test:pass" && event.type !== "test:fail") continue;
    const data = event.data ?? {};
    const kinds = (["skip", "todo"] as const).filter(kind => data[kind] !== undefined && data[kind] !== false);
    for (const kind of kinds) {
      const file = repositoryPath(data.file, root);
      const name = data.name ?? "(unnamed test)";
      const reason = describeReason(data[kind]);
      const allowed = kind === "skip" && approved.some(entry => entry.file === file && entry.name === name && entry.reason === reason && (entry.applies?.() ?? true));
      if (!allowed) found.push({ file, name, kind, reason });
    }
  }
  return found;
}

export function formatFindings(findings: readonly SkipFinding[]): string {
  const lines = findings.map(finding => `unapproved ${finding.kind}: ${finding.file} > ${finding.name}${finding.reason ? ` (${finding.reason})` : ""}`);
  return `${lines.join("\n")}\n${findings.length} skipped or todo test(s) are not in APPROVED_SKIPS (test/support/skip-guard.ts). Run the test or remove it.\n`;
}
