export function log(event: string, fields: Record<string, string | number | boolean> = {}): void {
  process.stderr.write(`${JSON.stringify({ event, ...fields, at: new Date().toISOString() })}\n`);
}
