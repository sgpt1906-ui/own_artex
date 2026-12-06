"use client";

import { useEffect, useRef, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

type Job = {
  job_id: string;
  tool: string;
  state: string;
  blob_id?: string;
  error_category?: string;
  worker_location?: string;
  allocation?: { state: string; remote_run_correlated: boolean; cancel_state: string } | null;
};
type Finding = { finding_id: string; body: unknown; sha256: string };
type PageCursor = { has_more: boolean; next_after: string };
type Artifact = { blob_id: string; sha256: string; length: number; report_id: string };
class ResultError extends Error {
  constructor(readonly status: number) {
    super(`Private result operation unavailable (${status}); do not infer a successful run.`);
  }
}
const tools = ["pefile", "lief", "yara", "disassemble"] as const;
async function call<T>(sessionId: string, action: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(`/lab/sessions/${sessionId}/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!response.ok) throw new ResultError(response.status);
  return response.json() as Promise<T>;
}

export function AnalysisResultsPanel({ sessionId, profile }: { sessionId: string | null; profile?: string }) {
  const [jobs, setJobs] = useState<Job[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [title, setTitle] = useState("");
  const [detail, setDetail] = useState("");
  const [category, setCategory] = useState("static_indicator");
  const [certainty, setCertainty] = useState("inferred");
  const [blobIds, setBlobIds] = useState("");
  const [operationIds, setOperationIds] = useState("");
  const [jobCursor, setJobCursor] = useState<PageCursor>({ has_more: false, next_after: "" });
  const [findingCursor, setFindingCursor] = useState<PageCursor>({ has_more: false, next_after: "" });
  const activeSession = useRef(sessionId);
  activeSession.current = sessionId;
  const [report, setReport] = useState<Artifact | null>(null);
  const [reports, setReports] = useState<Artifact[]>([]);
  const [reportCursor, setReportCursor] = useState<PageCursor>({ has_more: false, next_after: "" });
  const [findingPending, setFindingPending] = useState(false);
  const pendingFinding = useRef<{ sessionId: string; findingId: string; body: unknown } | null>(null);
  const pendingJobs = useRef(new Map<string, string>());
  const reportIds = useRef(new Map<string, { id: string; accepted: boolean }>());

  useEffect(() => {
    setJobs([]);
    setFindings([]);
    setError("");
    setReport(null);
    setReports([]);
    setBusy(false);
    setReportCursor({ has_more: false, next_after: "" });
    setJobCursor({ has_more: false, next_after: "" });
    setFindingCursor({ has_more: false, next_after: "" });
    setFindingPending(pendingFinding.current?.sessionId === sessionId);
  }, [sessionId]);

  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (e) {
      if (activeSession.current === sessionId)
        setError(e instanceof Error ? e.message : "Private outcome unavailable; preserve request identity.");
    } finally {
      if (activeSession.current === sessionId) setBusy(false);
    }
  }
  async function refresh() {
    if (!sessionId) return;
    const [jobPage, findingPage, reportPage] = await Promise.all([
      call<{ jobs: Job[] } & PageCursor>(sessionId, "tools", { after: "" }),
      call<{ findings: Finding[] } & PageCursor>(sessionId, "findings", { after: "" }),
      call<{ reports: Artifact[] } & PageCursor>(sessionId, "reports", { after: "" }),
    ]);
    if (activeSession.current !== sessionId) return;
    setJobs(jobPage.jobs);
    setFindings(findingPage.findings);
    setJobCursor(jobPage);
    setFindingCursor(findingPage);
    setReports(reportPage.reports);
    setReportCursor(reportPage);
  }
  async function loadMore(kind: "tools" | "findings" | "reports") {
    if (!sessionId) return;
    if (kind === "tools") {
      const page = await call<{ jobs: Job[] } & PageCursor>(sessionId, kind, { after: jobCursor.next_after });
      if (activeSession.current !== sessionId) return;
      setJobs((old) => [...old, ...page.jobs.filter((item) => !old.some((known) => known.job_id === item.job_id))]);
      setJobCursor(page);
    } else if (kind === "findings") {
      const page = await call<{ findings: Finding[] } & PageCursor>(sessionId, kind, {
        after: findingCursor.next_after,
      });
      if (activeSession.current !== sessionId) return;
      setFindings((old) => [
        ...old,
        ...page.findings.filter((item) => !old.some((known) => known.finding_id === item.finding_id)),
      ]);
      setFindingCursor(page);
    } else {
      const page = await call<{ reports: Artifact[] } & PageCursor>(sessionId, kind, {
        after: reportCursor.next_after,
      });
      if (activeSession.current !== sessionId) return;
      setReports((old) => [
        ...old,
        ...page.reports.filter((item) => !old.some((known) => known.report_id === item.report_id)),
      ]);
      setReportCursor(page);
    }
  }
  async function downloadReport() {
    if (!sessionId || !report) return;
    if (!Number.isSafeInteger(report.length) || report.length < 0 || report.length > 8 * 1024 * 1024)
      throw new Error("Report exceeds the browser download policy; use the private evidence reader.");
    const bytes = new Uint8Array(report.length);
    let offset = 0;
    while (offset < bytes.length) {
      const chunk = await call<{ blob_id: string; sha256: string; length: number; offset: number; base64: string }>(
        sessionId,
        "evidence",
        { blob_id: report.blob_id, offset },
      );
      if (activeSession.current !== sessionId) return;
      const raw = Uint8Array.from(atob(chunk.base64), (char) => char.charCodeAt(0));
      if (
        chunk.blob_id !== report.blob_id ||
        chunk.sha256 !== report.sha256 ||
        chunk.length !== report.length ||
        chunk.offset !== offset ||
        raw.length === 0 ||
        raw.length > 256 * 1024 ||
        offset + raw.length > bytes.length
      )
        throw new Error("Private report chunk identity mismatch; download discarded.");
      bytes.set(raw, offset);
      offset += raw.length;
    }
    const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)))
      .map((item) => item.toString(16).padStart(2, "0"))
      .join("");
    if (activeSession.current !== sessionId) return;
    if (hash !== report.sha256) throw new Error("Private report digest mismatch; download discarded.");
    const url = URL.createObjectURL(new Blob([bytes], { type: "application/json" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `artex-report-${report.report_id}.json`;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }
  async function saveFinding() {
    if (!sessionId) return;
    let request = pendingFinding.current;
    if (request && request.sessionId !== sessionId)
      throw new Error(
        "An uncertain finding exists for another session; return there and reconcile it before creating a new assertion.",
      );
    if (!request) {
      request = {
        sessionId,
        findingId: crypto.randomUUID(),
        body: {
          category,
          certainty,
          title,
          detail,
          blob_ids: blobIds.split(/[\s,]+/).filter(Boolean),
          operation_ids: operationIds.split(/[\s,]+/).filter(Boolean),
        },
      };
      pendingFinding.current = request;
      setFindingPending(true);
    }
    try {
      await call(sessionId, "finding-put", { finding_id: request.findingId, body: request.body });
    } catch (e) {
      if (e instanceof ResultError && e.status === 400) {
        pendingFinding.current = null;
        setFindingPending(false);
      }
      throw e;
    }
    pendingFinding.current = null;
    setFindingPending(false);
    await refresh();
  }

  if (!sessionId) return null;
  return (
    <section className="space-y-4 rounded-lg border p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium text-sm">Supplemental tools, findings & report</h3>
        <button
          type="button"
          className="rounded border px-3 py-1 text-xs"
          disabled={busy}
          onClick={() => void perform(refresh)}
        >
          Refresh private results
        </button>
      </div>
      <p className="text-muted-foreground text-xs">
        New build, unverified. Supplemental requests require a separately enabled reviewed toolbox worker. Queue
        acceptance does not install a tool. Assertions remain author claims; source linkage does not automatically prove
        their meaning.
      </p>
      {error && (
        <p role="alert" className="rounded border border-destructive p-3 text-xs">
          {error}
        </p>
      )}
      {profile === "static" && (
        <div className="flex flex-wrap gap-2">
          {tools.map((tool) => (
            <button
              key={tool}
              type="button"
              disabled={busy}
              className="rounded border px-3 py-2 text-xs"
              onClick={() =>
                void perform(async () => {
                  const key = `${sessionId}:${tool}`;
                  const jobId = pendingJobs.current.get(key) ?? crypto.randomUUID();
                  pendingJobs.current.set(key, jobId);
                  const value = await call<Job>(sessionId, "tool-start", { job_id: jobId, tool });
                  if (activeSession.current !== sessionId) return;
                  setJobs((old) => [value, ...old.filter((j) => j.job_id !== value.job_id)]);
                })
              }
            >
              Queue/read {tool}
            </button>
          ))}
        </div>
      )}
      {jobs.map((job) => (
        <article
          key={job.job_id}
          className="flex flex-wrap items-center justify-between gap-2 rounded border p-3 text-xs"
        >
          <div>
            <strong>
              {job.tool} · {job.state}
            </strong>
            <p className="break-all font-mono text-muted-foreground">{job.job_id}</p>
            {job.blob_id && <p className="break-all">Evidence: {job.blob_id}</p>}
            {job.error_category && <p>{job.error_category}</p>}
            {job.worker_location && <p>Worker claim: {job.worker_location} (not attested)</p>}
            {job.allocation && (
              <p>
                Allocation: {job.allocation.state} · remote run{" "}
                {job.allocation.remote_run_correlated ? "correlated" : "not yet correlated"} · cancellation{" "}
                {job.allocation.cancel_state}. No automatic uncertain redispatch or cleanup claim.
              </p>
            )}
          </div>
          {!["succeeded", "failed", "cancelled", "cancel_requested"].includes(job.state) && (
            <button
              type="button"
              disabled={busy}
              className="rounded border px-2 py-1"
              onClick={() =>
                void perform(async () => {
                  await call(sessionId, "tool-cancel", { job_id: job.job_id, expected_state: job.state });
                  await refresh();
                })
              }
            >
              Request parser stop
            </button>
          )}
        </article>
      ))}
      {jobCursor.has_more && (
        <button
          type="button"
          disabled={busy}
          className="rounded border px-3 py-2 text-xs"
          onClick={() => void perform(() => loadMore("tools"))}
        >
          Load more tool jobs
        </button>
      )}
      <details className="rounded border p-3">
        <summary className="cursor-pointer text-sm">Record an evidence-linked assertion</summary>
        <div className="mt-3 space-y-3">
          <label className="block text-xs">
            Title
            <input
              value={title}
              maxLength={200}
              disabled={findingPending}
              onChange={(e) => setTitle(e.target.value)}
              className="mt-1 w-full rounded border bg-background p-2"
            />
          </label>
          <div className="grid gap-3 md:grid-cols-2">
            <label className="text-xs">
              Category
              <select
                value={category}
                disabled={findingPending}
                onChange={(e) => setCategory(e.target.value)}
                className="mt-1 w-full rounded border bg-background p-2"
              >
                {["behavior", "static_indicator", "risk", "question", "limitation"].map((item) => (
                  <option key={item}>{item}</option>
                ))}
              </select>
            </label>
            <label className="text-xs">
              Certainty
              <select
                value={certainty}
                disabled={findingPending}
                onChange={(e) => setCertainty(e.target.value)}
                className="mt-1 w-full rounded border bg-background p-2"
              >
                {["observed", "inferred", "unverified"].map((item) => (
                  <option key={item}>{item}</option>
                ))}
              </select>
            </label>
          </div>
          <label className="block text-xs">
            Detail
            <textarea
              rows={4}
              value={detail}
              maxLength={8192}
              disabled={findingPending}
              onChange={(e) => setDetail(e.target.value)}
              className="mt-1 w-full rounded border bg-background p-2"
            />
          </label>
          <label className="block text-xs">
            Same-session blob UUIDs (comma/space separated)
            <input
              value={blobIds}
              disabled={findingPending}
              onChange={(e) => setBlobIds(e.target.value)}
              className="mt-1 w-full rounded border bg-background p-2 font-mono"
            />
          </label>
          <label className="block text-xs">
            Successful same-session operation UUIDs
            <input
              value={operationIds}
              disabled={findingPending}
              onChange={(e) => setOperationIds(e.target.value)}
              className="mt-1 w-full rounded border bg-background p-2 font-mono"
            />
          </label>
          <button
            type="button"
            disabled={busy || (!findingPending && (!title || !detail))}
            className="rounded border px-3 py-2 text-xs"
            onClick={() => void perform(saveFinding)}
          >
            {findingPending ? "Reconcile exact pending finding" : "Record immutable finding"}
          </button>
          {findingPending && (
            <p className="text-muted-foreground text-xs">
              The original body and finding identity are frozen until acknowledgement. Do not create a duplicate
              assertion after a network failure.
            </p>
          )}
        </div>
      </details>
      <div className="max-h-80 space-y-2 overflow-auto">
        {findings.map((finding) => (
          <article key={finding.finding_id} className="rounded bg-muted/50 p-3">
            <p className="break-all font-mono text-xs">{finding.finding_id}</p>
            <pre className="mt-2 whitespace-pre-wrap break-all text-xs">{JSON.stringify(finding.body, null, 2)}</pre>
          </article>
        ))}
      </div>
      {findingCursor.has_more && (
        <button
          type="button"
          disabled={busy}
          className="rounded border px-3 py-2 text-xs"
          onClick={() => void perform(() => loadMore("findings"))}
        >
          Load more findings
        </button>
      )}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          disabled={busy}
          className="rounded border px-3 py-2 text-xs"
          onClick={() =>
            void perform(async () => {
              let pending = reportIds.current.get(sessionId);
              if (!pending) {
                pending = { id: crypto.randomUUID(), accepted: false };
                reportIds.current.set(sessionId, pending);
              }
              const value = await call<Artifact>(sessionId, "report", { report_id: pending.id });
              pending.accepted = true;
              if (activeSession.current !== sessionId) return;
              setReport(value);
              setReports((old) => [value, ...old.filter((item) => item.report_id !== value.report_id)]);
            })
          }
        >
          Assemble/read retry-stable scoped report
        </button>
        {report && (
          <button
            type="button"
            disabled={busy}
            className="rounded border px-3 py-2 text-xs"
            onClick={() => {
              if (reportIds.current.get(sessionId)?.accepted) {
                reportIds.current.delete(sessionId);
                setReport(null);
              }
            }}
          >
            Prepare a new report snapshot
          </button>
        )}
      </div>
      {reports.length > 0 && (
        <details className="rounded border p-3">
          <summary className="cursor-pointer text-sm">Recover an existing immutable report snapshot</summary>
          <div className="mt-2 max-h-60 space-y-2 overflow-auto">
            {reports.map((item) => (
              <button
                key={item.report_id}
                type="button"
                disabled={busy}
                className="block w-full break-all rounded border p-2 text-left font-mono text-xs"
                onClick={() => {
                  reportIds.current.set(sessionId, { id: item.report_id, accepted: true });
                  setReport(item);
                }}
              >
                {item.report_id} · {item.length} bytes
              </button>
            ))}
          </div>
        </details>
      )}
      {reportCursor.has_more && (
        <button
          type="button"
          disabled={busy}
          className="rounded border px-3 py-2 text-xs"
          onClick={() => void perform(() => loadMore("reports"))}
        >
          Load more report snapshots
        </button>
      )}
      {report && (
        <button
          type="button"
          disabled={busy}
          className="rounded border px-3 py-2 text-xs"
          onClick={() => void perform(downloadReport)}
        >
          Download hash-checked private JSON report
        </button>
      )}
      <p className="text-muted-foreground text-xs">
        Pending request identities are retained only while this page stays open. After a reload, inspect persisted
        results before creating new work. Downloaded reports contain private untrusted evidence; store them accordingly.
      </p>
      {report && (
        <p className="break-all font-mono text-xs">
          Report {report.report_id} · blob {report.blob_id} · {report.length} bytes · SHA-256 {report.sha256}. Retrieve
          it from the private evidence stream. It explicitly does not issue a malware verdict.
        </p>
      )}
    </section>
  );
}
