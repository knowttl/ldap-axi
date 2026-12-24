import { attributeBaseName, CliError, type Directory, type Entry, type Scope, PASSWORD_ATTRIBUTES } from "./core.js";
import { comparedAttributes, validateFilter } from "./directory/client.js";
import { walkHelp, walkMetadata, walkPages } from "./directory/walk.js";
import { redactText, truncate } from "./render.js";
import { SECRETS_HINT, type SecretRedactor } from "./secrets.js";

export { filterValue, dnValue } from "./directory/escape.js";
export type EntrySearchOptions = Readonly<{ base: string; filter: string; scope: Scope; attributes: readonly string[]; pageSize: number; maxRows?: number; all: boolean; redactor?: SecretRedactor }>;
export const DEFAULT_ENTRY_ATTRIBUTES = ["objectClass", "cn"] as const;
const PASSWORD_ATTRIBUTE_OIDS = new Set(["2.5.4.35", "1.2.840.113556.1.4.90"]);
const SECRET_ATTRIBUTE_OIDS: Readonly<Record<string, string>> = {
  "ms-mcs-admpwd": "1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.1",
  "mslaps-password": "1.2.840.113556.1.6.44.1.2", "mslaps-encryptedpassword": "1.2.840.113556.1.6.44.1.3", "mslaps-encryptedpasswordhistory": "1.2.840.113556.1.6.44.1.4",
  "mslaps-encrypteddsrmpassword": "1.2.840.113556.1.6.44.1.5", "mslaps-encrypteddsrmpasswordhistory": "1.2.840.113556.1.6.44.1.6",
  "msds-managedpassword": "1.2.840.113556.1.4.2196", "msfve-recoverypassword": "1.2.840.113556.1.4.1964", "msfve-keypackage": "1.2.840.113556.1.4.1999",
  "mstpm-ownerinformation": "1.2.840.113556.1.4.1966", "unixuserpassword": "1.2.840.113556.1.4.1910", "supplementalcredentials": "1.2.840.113556.1.4.125",
  "trustauthincoming": "1.2.840.113556.1.4.129", "trustauthoutgoing": "1.2.840.113556.1.4.135", "lmpwdhistory": "1.2.840.113556.1.4.160",
  "ntpwdhistory": "1.2.840.113556.1.4.94", "dbcspwd": "1.2.840.113556.1.4.55", "currentvalue": "1.2.840.113556.1.4.27", "priorvalue": "1.2.840.113556.1.4.100",
  "userpkcs12": "2.16.840.1.113730.3.1.216", "krbprincipalkey": "2.16.840.1.113719.1.301.4.39.1",
  "sambantpassword": "1.3.6.1.4.1.7165.2.1.25", "sambalmpassword": "1.3.6.1.4.1.7165.2.1.24",
  "initialauthincoming": "1.2.840.113556.1.4.539", "initialauthoutgoing": "1.2.840.113556.1.4.540", "mspki-credentialroamingtokens": "1.2.840.113556.1.4.2050",
  "mspkidpapimasterkeys": "1.2.840.113556.1.4.1893", "mspkiaccountcredentials": "1.2.840.113556.1.4.1894",
};
const NAME_ONLY_SECRET_ATTRIBUTES = ["mssfu30password"];
const SECRET_ATTRIBUTES = new Set([...Object.entries(SECRET_ATTRIBUTE_OIDS).flat(), ...NAME_ONLY_SECRET_ATTRIBUTES]);
export function attributeKey(attribute: string): string {
  const base = attributeBaseName(attribute.trim()).trim().toLowerCase();
  return base.replace(/^(?:oid\.)+/, "");
}
function isPasswordAttribute(attribute: string): boolean {
  const key = attributeKey(attribute);
  return PASSWORD_ATTRIBUTES.has(key) || PASSWORD_ATTRIBUTE_OIDS.has(key);
}
function isSecretAttribute(attribute: string): boolean { return SECRET_ATTRIBUTES.has(attributeKey(attribute)) || isPasswordAttribute(attribute); }
export class PasswordAttributeRefusal extends CliError {}
export function assertAttributes(attributes: readonly string[], redactor?: SecretRedactor, passwords = true): void {
  for (const attribute of attributes) {
    const key = attributeKey(attribute);
    if (key === "*" || key === "+") throw new CliError("VALIDATION_ERROR", `attribute wildcard ${attribute} is forbidden because it can return password attributes`);
    if (passwords && isPasswordAttribute(attribute) && redactor?.mode !== "show") {
      throw new PasswordAttributeRefusal("VALIDATION_ERROR", `attribute ${attribute} is never requested or emitted`, redactor?.mode === "hide" ? [SECRETS_HINT] : []);
    }
  }
}
export function assertFilter(filter: string, redactor?: SecretRedactor): void {
  if (redactor?.mode !== "hide") return;
  for (const attribute of comparedAttributes(filter)) {
    if (!attributeKey(attribute)) throw new CliError("VALIDATION_ERROR", "--filter has an extensible match without an attribute, which also compares secret attributes", [SECRETS_HINT]);
    if (isSecretAttribute(attribute)) throw new CliError("VALIDATION_ERROR", `--filter compares secret attribute ${attribute.trim()} with a value; only a presence test such as (${attribute.trim()}=*) is allowed`, [SECRETS_HINT]);
  }
}
export function renderAttribute(name: string, values: readonly string[], redactor?: SecretRedactor, asList = false): Record<string, unknown> {
  const hidden = redactor?.mode === "hide" && isSecretAttribute(name.replace(/_raw$/, ""));
  const shown = (value: string): string => hidden ? redactor.marker : truncate(redactText(value, redactor));
  const rendered = values.length === 1 && !asList ? shown(values[0]) : values.slice(0, 50).map(shown);
  return values.length > 50
    ? { [name]: rendered, [`${name}_value_count`]: values.length, [`${name}_values_truncated`]: true }
    : { [name]: rendered };
}
function renderAttributes(attributes: Entry["attributes"], redactor?: SecretRedactor): Record<string, unknown> {
  return Object.assign({}, ...Object.entries(attributes)
    .filter(([name]) => redactor?.mode === "show" || !isPasswordAttribute(name.replace(/_raw$/, "")))
    .map(([name, values]) => renderAttribute(name, values, redactor)));
}
export function requestedAttributes(entry: Entry, names: readonly string[] | undefined, redactor?: SecretRedactor): Record<string, unknown> {
  if (!names?.length) return {};
  const requested = names.map(name => (redactor?.hosted ? name : name.trim()).toLowerCase());
  return renderAttributes(Object.fromEntries(Object.entries(entry.attributes)
    .filter(([name]) => {
      const description = name.toLowerCase().replace(/_raw$/, "");
      return requested.some(request => request.includes(";") ? request === description : request === attributeBaseName(description));
    })), redactor);
}
function renderEntry(entry: Entry, redactor?: SecretRedactor): Record<string, unknown> { return { dn: entry.dn, ...renderAttributes(entry.attributes, redactor) }; }
export async function searchEntries(directory: Directory, options: EntrySearchOptions): Promise<{ data: Record<string, unknown>; help: string[] }> {
  validateFilter(options.filter); assertFilter(options.filter, options.redactor); assertAttributes(options.attributes, options.redactor);
  const walk = await walkPages(directory, { base: options.base, filter: options.filter, scope: options.scope, attributes: options.attributes, pageSize: options.pageSize }, { maxRows: options.maxRows, all: options.all });
  if (walk.entries.length === 0 && !walk.stopReason) return { data: { entries: `0 entries matched under ${options.base}`, note: "an entry hidden by access control is indistinguishable from an absent one" }, help: [] };
  const data: Record<string, unknown> = { ...walkMetadata(walk), entries: walk.entries.map(entry => renderEntry(entry, options.redactor)) };
  return { data, help: walkHelp(walk) };
}
export async function showEntry(directory: Directory, dn: string, pageSize: number, attributes: readonly string[] = DEFAULT_ENTRY_ATTRIBUTES, redactor?: SecretRedactor): Promise<{ data: Record<string, unknown>; help: string[] }> {
  const result = await searchEntries(directory, { base: dn, filter: "(objectClass=*)", scope: "base", attributes, pageSize, all: true, redactor });
  if (result.data.partial || result.data.incomplete) {
    const reason = String(result.data.stop_reason ?? result.data.incomplete);
    throw new CliError("SERVER_LIMIT", `the directory could not complete the entry read (${reason})`, result.help);
  }
  const entries = result.data.entries;
  if (!Array.isArray(entries) || entries.length === 0) throw new CliError("NOT_FOUND", "no entry matched that distinguished name");
  return { data: { entry: entries[0] }, help: [] };
}
