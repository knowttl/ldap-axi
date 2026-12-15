import { findUnapprovedSkips, formatFindings, type TestEvent } from "./skip-guard.js";

export default async function* skipGuardReporter(source: AsyncIterable<TestEvent>): AsyncGenerator<string> {
  const events: TestEvent[] = [];
  for await (const event of source) {
    if (event.type === "test:pass" || event.type === "test:fail") events.push(event);
  }
  const findings = findUnapprovedSkips(events);
  if (findings.length === 0) return;
  process.exitCode = 1;
  yield formatFindings(findings);
}
