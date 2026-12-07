"use client";

import { useEffect, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

import { acknowledgePlan, pendingPlan, reservePlan } from "./plan-reservation";
import { reserveRecipe } from "./recipe-reservation";

type Plan = {
  plan_id: string;
  profile: string;
  sample_id: string | null;
  state: string;
  session_id: string;
  static_baseline_plan_id?: string | null;
  static_assessment_policy?: string | null;
  revision: number;
  reason: string | null;
  supplemental_static_phase?: { policy: string; selected_tools: string[] | null; source_blob: string | null } | null;
  final_report?: { report_id: string; blob_id: string } | null;
  terminal_report?: { report_id: string; blob_id: string } | null;
};
type Extension = { name: string; revision: number; kind: "recipe" | "skill"; sha256: string };
type Sample = { sample_id: string; length: number; sha256: string };
type Props = {
  profile: string;
  sampleId: string | null;
  sessionId: string | null;
  onSelectSession: (id: string) => void;
};

async function call<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(`/lab/${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!response.ok) throw new Error(`Private workbench unavailable (${response.status}); no success is implied.`);
  return response.json() as Promise<T>;
}

export function AnalysisWorkbench({ profile, sampleId, sessionId, onSelectSession }: Props) {
  const [tab, setTab] = useState<"plans" | "extensions" | "samples">("plans");
  const [plans, setPlans] = useState<Plan[]>([]);
  const [extensions, setExtensions] = useState<Extension[]>([]);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<"recipe" | "skill">("recipe");
  const [revision, setRevision] = useState(0);
  const [recipeProfile, setRecipeProfile] = useState("android-fixture");
  const [description, setDescription] = useState("");
  const [content, setContent] = useState("fixture.observe\nfixture.screen\nfixture.logs");
  const [preview, setPreview] = useState("");
  const [cursor, setCursor] = useState<string | number>(0);
  const [more, setMore] = useState(false);

  useEffect(() => {
    setCursor(tab === "plans" ? 0 : "");
    setMore(false);
    setError("");
  }, [tab]);

  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Private workbench operation failed; outcome may be uncertain.");
    } finally {
      setBusy(false);
    }
  }

  async function refresh(append = false) {
    if (tab === "plans") {
      const page = await call<{ plans: Plan[]; next_after: number; has_more: boolean }>("plans/list", {
        after: append ? cursor : 0,
      });
      setPlans((old) => (append ? [...old, ...page.plans] : page.plans));
      setCursor(page.next_after);
      setMore(page.has_more);
    } else if (tab === "extensions") {
      const page = await call<{ extensions: Extension[]; next_after: string; has_more: boolean }>("extensions/list", {
        after: append ? cursor : "",
      });
      setExtensions((old) => (append ? [...old, ...page.extensions] : page.extensions));
      setCursor(page.next_after);
      setMore(page.has_more);
    } else {
      const page = await call<{ samples: Sample[]; next_after: string; has_more: boolean }>("samples/list", {
        after: append ? cursor : "",
      });
      setSamples((old) => (append ? [...old, ...page.samples] : page.samples));
      setCursor(page.next_after);
      setMore(page.has_more);
    }
  }

  async function createPlan() {
    const sample = profile !== "android-fixture" ? sampleId : null;
    const pending = reservePlan(profile, sample);
    const value = await call<Plan>("plans/create", pending);
    if (
      value.plan_id !== pending.plan_id ||
      value.profile !== pending.profile ||
      value.sample_id !== pending.sample_id ||
      typeof value.session_id !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value.session_id)
    )
      throw new Error("Plan acknowledgement identity mismatch; recovery reference retained.");
    setPlans((old) => [value, ...old.filter((p) => p.plan_id !== value.plan_id)]);
    onSelectSession(value.session_id);
    acknowledgePlan(pending.plan_id);
  }

  async function recoverPlan() {
    const pending = pendingPlan();
    if (!pending) throw new Error("No same-tab pending plan reference. Use the persisted plan catalog for older work.");
    // Creation is idempotent under this exact immutable request. Do not mint a
    // replacement ID when the original acknowledgement was lost.
    const value = await call<Plan>("plans/create", pending);
    if (
      value.plan_id !== pending.plan_id ||
      value.profile !== pending.profile ||
      value.sample_id !== pending.sample_id ||
      typeof value.session_id !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value.session_id)
    )
      throw new Error("Recovered plan identity mismatch; reference retained.");
    setPlans((old) => [value, ...old.filter((p) => p.plan_id !== value.plan_id)]);
    onSelectSession(value.session_id);
    acknowledgePlan(pending.plan_id);
  }

  async function saveExtension() {
    if (!sessionId) throw new Error("Select a session for private extension provenance.");
    const body =
      kind === "recipe"
        ? {
            description,
            profile: recipeProfile,
            steps: content
              .split("\n")
              .map((line) => line.trim())
              .filter(Boolean),
          }
        : { description, markdown: content };
    const saved = await call<Extension>(`sessions/${sessionId}/extension-put`, {
      name,
      kind,
      body,
      expected_revision: revision,
    });
    setRevision(saved.revision);
    setExtensions((old) => [saved, ...old.filter((e) => e.name !== saved.name)]);
    setPreview(JSON.stringify(saved, null, 2));
  }

  return (
    <section className="space-y-4 rounded-xl border bg-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-medium">Resumable plans & private extensions</h2>
        <span className="rounded border px-2 py-1 text-xs">New build · unverified · opt-in engine</span>
      </div>
      <p className="text-muted-foreground text-sm">
        Plans use static, harmless-fixture or explicitly policy-admitted submitted-file capabilities. Submitted plans
        coordinate a linked static baseline before dynamic actions. Recipes compose fixed actions; skills remain
        untrusted text, not executable plugins. Static plans never escalate to execution. No host shell is provided.
      </p>
      <div className="flex flex-wrap gap-2">
        {(["plans", "extensions", "samples"] as const).map((item) => (
          <button
            key={item}
            disabled={busy}
            type="button"
            className={`rounded border px-3 py-2 text-xs ${tab === item ? "border-primary" : ""}`}
            onClick={() => setTab(item)}
          >
            {item}
          </button>
        ))}
        <button
          type="button"
          disabled={busy}
          className="rounded border px-3 py-2 text-xs"
          onClick={() => void perform(() => refresh())}
        >
          Refresh {tab}
        </button>
        {more && (
          <button
            type="button"
            disabled={busy}
            className="rounded border px-3 py-2 text-xs"
            onClick={() => void perform(() => refresh(true))}
          >
            Load next page
          </button>
        )}
      </div>
      {error && (
        <p role="alert" className="rounded border border-destructive p-3 text-sm">
          {error}
        </p>
      )}
      {tab === "plans" && (
        <div className="space-y-3">
          <button
            type="button"
            disabled={busy || (profile !== "android-fixture" && !sampleId)}
            className="rounded bg-primary px-3 py-2 text-primary-foreground text-sm disabled:opacity-40"
            onClick={() => void perform(createPlan)}
          >
            Reserve {profile} plan
          </button>
          <button
            type="button"
            disabled={busy}
            className="rounded border px-3 py-2 text-sm disabled:opacity-40"
            onClick={() => void perform(recoverPlan)}
          >
            Recover pending plan
          </button>
          <p className="text-muted-foreground text-xs">
            A disabled coordinator leaves the plan queued. Android also needs a separately enabled private allocator.
            Neither waiting nor reservation means a worker is ready. An uncertain create response preserves the same
            plan ID on retry.
          </p>
          {plans.map((plan) => (
            <article key={plan.plan_id} className="space-y-2 rounded border p-3 text-xs">
              <div className="flex flex-wrap justify-between gap-2">
                <strong>
                  {plan.profile} · {plan.state}
                  {plan.static_baseline_plan_id ? ` · linked static plan ${plan.static_baseline_plan_id}` : ""}
                </strong>
                <span>revision {plan.revision}</span>
              </div>
              <p className="break-all font-mono">{plan.plan_id}</p>
              <p className="break-words text-muted-foreground">{plan.reason}</p>
              {plan.supplemental_static_phase && (
                <p className="break-all text-muted-foreground">
                  Supplemental policy: {plan.supplemental_static_phase.policy} · tools:{" "}
                  {plan.supplemental_static_phase.selected_tools?.join(", ") ?? "selection pending base report"}. Tool
                  failures remain report limitations.
                </p>
              )}
              {plan.static_assessment_policy && (
                <p className="text-muted-foreground">Static assessment policy: {plan.static_assessment_policy}</p>
              )}
              {plan.terminal_report && (
                <p className="break-all font-mono">
                  Partial-outcome report: {plan.terminal_report.report_id} · blob {plan.terminal_report.blob_id}. This
                  records interruption or failure, not successful execution or cleanup.
                </p>
              )}
              {plan.final_report && (
                <p className="break-all font-mono">
                  Scoped report: {plan.final_report.report_id} · blob {plan.final_report.blob_id}. Open the session and
                  refresh private results to recover/download it.
                </p>
              )}
              <div className="flex gap-2">
                <button
                  type="button"
                  className="rounded border px-2 py-1"
                  onClick={() => onSelectSession(plan.session_id)}
                >
                  Open session
                </button>
                <button
                  type="button"
                  disabled={busy}
                  className="rounded border px-2 py-1"
                  onClick={() =>
                    void perform(async () => {
                      const updated = await call<Plan>("plans/status", { plan_id: plan.plan_id });
                      setPlans((old) => old.map((p) => (p.plan_id === updated.plan_id ? updated : p)));
                    })
                  }
                >
                  Read state
                </button>
                {!["finished", "failed", "cancelled", "lost"].includes(plan.state) && (
                  <button
                    type="button"
                    disabled={busy}
                    className="rounded border px-2 py-1"
                    onClick={() =>
                      void perform(async () => {
                        const updated = await call<Plan>("plans/cancel", {
                          plan_id: plan.plan_id,
                          revision: plan.revision,
                        });
                        setPlans((old) => old.map((p) => (p.plan_id === updated.plan_id ? updated : p)));
                      })
                    }
                  >
                    Cancel at revision
                  </button>
                )}
              </div>
            </article>
          ))}
        </div>
      )}
      {tab === "extensions" && (
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-3">
            <h3 className="font-medium text-sm">Create a private version</h3>
            <label className="block text-xs">
              Name
              <input
                value={name}
                maxLength={64}
                onChange={(e) => setName(e.target.value)}
                className="mt-1 w-full rounded border bg-background p-2"
                placeholder="fixture-observation"
              />
            </label>
            <label className="block text-xs">
              Kind
              <select
                value={kind}
                onChange={(e) => {
                  setKind(e.target.value as "recipe" | "skill");
                  setContent("");
                }}
                className="mt-1 w-full rounded border bg-background p-2"
              >
                <option value="recipe">Fixed-action static/fixture recipe</option>
                <option value="skill">Private skill markdown (text only)</option>
              </select>
            </label>
            {kind === "recipe" && (
              <label className="block text-xs">
                Recipe profile
                <select
                  value={recipeProfile}
                  onChange={(e) => {
                    setRecipeProfile(e.target.value);
                    setContent("");
                  }}
                  className="mt-1 w-full rounded border bg-background p-2"
                >
                  <option value="android-fixture">Harmless Android fixture actions</option>
                  <option value="android-offline">Policy-admitted offline APK fixed actions</option>
                  <option value="android-network">Policy-admitted network-enabled APK fixed actions</option>
                  <option value="windows-host">Policy-admitted direct Windows fixed actions</option>
                  <option value="static">Reviewed static toolbox actions</option>
                </select>
              </label>
            )}
            <label className="block text-xs">
              Description
              <input
                value={description}
                maxLength={2048}
                onChange={(e) => setDescription(e.target.value)}
                className="mt-1 w-full rounded border bg-background p-2"
              />
            </label>
            <label className="block text-xs">
              Expected current revision
              <input
                type="number"
                min={0}
                value={revision}
                onChange={(e) => setRevision(Number(e.target.value))}
                className="mt-1 w-full rounded border bg-background p-2"
              />
            </label>
            <label className="block text-xs">
              {kind === "recipe"
                ? "One fixed action per line (fixture.*, static.* or admitted dynamic.* for the exact selected profile)"
                : "Untrusted markdown text"}
              <textarea
                value={content}
                maxLength={65536}
                onChange={(e) => setContent(e.target.value)}
                rows={7}
                className="mt-1 w-full rounded border bg-background p-2 font-mono text-xs"
              />
            </label>
            <button
              type="button"
              disabled={busy || !sessionId || !name || !description || !content}
              className="rounded border px-3 py-2 text-xs"
              onClick={() => void perform(saveExtension)}
            >
              Save immutable version
            </button>
            <p className="text-muted-foreground text-xs">
              Exact revision conflicts are not overwritten. Do not blindly save again after an uncertain response: read
              the current version first.
            </p>
          </div>
          <div className="space-y-3">
            {extensions.map((extension) => (
              <article key={extension.name} className="space-y-2 rounded border p-3 text-xs">
                <strong>
                  {extension.name} · v{extension.revision} · {extension.kind}
                </strong>
                <p className="break-all font-mono text-muted-foreground">{extension.sha256}</p>
                <button
                  type="button"
                  disabled={busy}
                  className="rounded border px-2 py-1"
                  onClick={() =>
                    void perform(async () => {
                      const value = await call("extensions/get", {
                        name: extension.name,
                        revision: extension.revision,
                      });
                      setPreview(JSON.stringify(value, null, 2));
                      setName(extension.name);
                      setRevision(extension.revision);
                    })
                  }
                >
                  Read exact version
                </button>
                {extension.kind === "recipe" && (
                  <button
                    type="button"
                    disabled={busy || !sessionId}
                    className="ml-2 rounded border px-2 py-1"
                    onClick={() =>
                      void perform(async () => {
                        if (!sessionId) return;
                        const reference = reserveRecipe(sessionId, extension.name, extension.revision);
                        const result = await call<{ batch_id: string; extension: { name: string; revision: number } }>(
                          `sessions/${reference.sessionId}/extension-invoke`,
                          {
                            name: extension.name,
                            revision: extension.revision,
                            batch_id: reference.batchId,
                          },
                        );
                        if (
                          result.batch_id !== reference.batchId ||
                          result.extension?.name !== reference.name ||
                          result.extension.revision !== reference.revision
                        )
                          throw new Error("Recipe acknowledgement identity mismatch; retain the original invocation.");
                        setPreview(JSON.stringify(result, null, 2));
                      })
                    }
                  >
                    Queue/recover exact recipe (same target/version identity)
                  </button>
                )}
              </article>
            ))}
            <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/50 p-3 text-xs">
              {preview || "Private extension content is shown literally, never rendered as HTML or treated as policy."}
            </pre>
          </div>
        </div>
      )}
      {tab === "samples" && (
        <div className="space-y-2">
          {samples.map((sample) => (
            <article key={sample.sample_id} className="rounded border p-3 font-mono text-xs">
              <p className="break-all">{sample.sample_id}</p>
              <p>{sample.length} bytes</p>
              <p className="break-all text-muted-foreground">SHA-256 {sample.sha256}</p>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
