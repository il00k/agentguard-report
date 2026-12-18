import { ENGINE_IDS, type EngineId, type Report } from "../domain/model.ts";
import { resolveBinary } from "../process/which.ts";

export function sampleNeedsRescan(
  report: Report,
  present: (id: EngineId) => boolean = (id) => resolveBinary(id) !== undefined,
): boolean {
  return ENGINE_IDS.some((id) => {
    const status = report.engines[id];
    return status.state === "skipped" && status.detail.includes("not installed") && present(id);
  });
}
