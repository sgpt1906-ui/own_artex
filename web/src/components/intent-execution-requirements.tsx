"use client";

type Requirements = {
  backend: string;
  capabilities: string[];
  evidence: string;
  fallback: string;
};

function readRequirements(payload?: string): Requirements | null {
  if (!payload || payload.length > 256 * 1024) return null;
  try {
    const value: unknown = JSON.parse(payload);
    if (!value || typeof value !== "object" || !("execution_requirements" in value)) return null;
    const requirements: unknown = value.execution_requirements;
    if (!requirements || typeof requirements !== "object") return null;
    const record = requirements as Record<string, unknown>;
    if (typeof record.backend !== "string" || typeof record.evidence_expectation !== "string") return null;
    return {
      backend: record.backend.slice(0, 64),
      capabilities: Array.isArray(record.capabilities)
        ? record.capabilities.filter((item): item is string => typeof item === "string").slice(0, 16).map((item) => item.slice(0, 128))
        : [],
      evidence: record.evidence_expectation.slice(0, 1024),
      fallback: typeof record.fallback === "string" ? record.fallback.slice(0, 1024) : "",
    };
  } catch {
    return null;
  }
}

/** Read-only planning metadata. No links, commands, HTML, probes or permissions. */
export function IntentExecutionRequirements({ payload }: { payload?: string }) {
  const requirements = readRequirements(payload);
  if (!requirements) return null;
  return (
    <section className="space-y-3 rounded-md border p-3 text-sm" aria-label="Intent execution handoff">
      <div>
        <h4 className="font-medium">Execution handoff</h4>
        <p className="text-muted-foreground mt-1 text-xs">Planning prerequisites only—not verified readiness, automatic backend routing or permission to execute.</p>
      </div>
      <dl className="space-y-3">
        <div>
          <dt className="text-muted-foreground text-xs">Requested backend hint</dt>
          <dd className="break-words font-mono">{requirements.backend}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground text-xs">Tooling prerequisites</dt>
          <dd className="break-words">{requirements.capabilities.join(" · ") || "None declared; not an availability assertion"}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground text-xs">Expected evidence</dt>
          <dd className="break-words whitespace-pre-wrap">{requirements.evidence}</dd>
        </div>
        {requirements.fallback && (
          <div>
            <dt className="text-muted-foreground text-xs">Fallback / provisioning gap</dt>
            <dd className="break-words whitespace-pre-wrap">{requirements.fallback}</dd>
          </div>
        )}
      </dl>
    </section>
  );
}
