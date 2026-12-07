"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

import { CapabilityBindings } from "./capability-bindings";

type CapabilityTool = {
  id: string;
  capabilities: string[];
  executables: string[];
  source: string;
  backend?: string;
  package?: string;
  acquisition?: string;
  skill?: string;
  note?: string;
};

type CapabilityCatalog = {
  schema: number;
  catalog: { tools: CapabilityTool[] };
  builtin_tool_definitions: number;
  control_plane_cli_packaged: boolean;
  task_inventory_observed: boolean;
  functional_readiness_verified: boolean;
  server_side_installation: boolean;
  status_note: string;
};

const stages = [
  { name: "Understand", text: "Authorized objectives, assets, scope, credentials and budgets." },
  { name: "Plan", text: "The orchestrator delegates focused intents to execution workers." },
  { name: "Discover", text: "Use built-in tools, skills and deferred MCP schemas before acquiring more." },
  { name: "Acquire", text: "Install missing utilities into the task workspace when network and execution policy allow." },
  { name: "Execute", text: "Use the task shell or an appropriate remote backend, retaining action identities." },
  { name: "Substantiate", text: "Corroborate observations with evidence and produce reproducible findings." },
];

export default function CapabilitiesPage() {
  const [data, setData] = useState<CapabilityCatalog | null>(null);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setError("");
    setData(null);
    void (async () => {
      try {
        const response = await apiFetch("/capabilities", { signal: controller.signal });
        if (!response.ok) throw new Error("Capability catalog is unavailable on this server revision.");
        const value = (await response.json()) as CapabilityCatalog;
        if (value.schema !== 1 || !Array.isArray(value.catalog?.tools)) {
          throw new Error("The server returned an unsupported capability catalog.");
        }
        if (!controller.signal.aborted) setData(value);
      } catch (cause) {
        if (!controller.signal.aborted) {
          setError(cause instanceof Error ? cause.message : "Capability catalog could not be loaded.");
        }
      }
    })();
    return () => controller.abort();
  }, [revision]);

  const needle = query.trim().toLowerCase();
  const tools = (data?.catalog.tools ?? []).filter((tool) =>
    [tool.id, ...tool.capabilities, tool.backend ?? "", tool.skill ?? ""].join(" ").toLowerCase().includes(needle),
  );

  return (
    <main className="mx-auto flex w-full max-w-6xl flex-col gap-6 p-4 md:p-8">
      <header className="space-y-2">
        <p className="text-muted-foreground text-sm">ARTEX · Capability-first operations</p>
        <h1 className="font-semibold text-3xl">From objective to evidence</h1>
        <p className="text-muted-foreground max-w-3xl">
          The binary/mobile lab is one backend—not the whole assistant. Plan authorized work, discover relevant
          capabilities, acquire missing tools when permitted, and preserve evidence for every conclusion.
        </p>
      </header>

      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3" aria-label="Operation lifecycle">
        {stages.map((stage, index) => (
          <article key={stage.name} className="rounded-xl border p-4">
            <p className="text-muted-foreground text-xs">0{index + 1}</p>
            <h2 className="mt-1 font-medium">{stage.name}</h2>
            <p className="text-muted-foreground mt-2 text-sm">{stage.text}</p>
          </article>
        ))}
      </section>

      <section className="space-y-3 rounded-xl border p-5">
        <h2 className="font-semibold text-lg">Definitions are not readiness</h2>
        <p className="text-muted-foreground text-sm">
          This page does not run checks, install software, scan targets or contact providers. A catalog entry or
          packaged installer is not proof that a worker has the executable, runtime, network access or required privileges.
        </p>
        {data && (
          <dl className="grid gap-4 text-sm sm:grid-cols-3">
            <div><dt className="text-muted-foreground">Built-in tool definitions</dt><dd>{data.builtin_tool_definitions}</dd></div>
            <div><dt className="text-muted-foreground">CLI packaged in server image</dt><dd>{data.control_plane_cli_packaged ? "Present; use only in task execution" : "Not present on server PATH"}</dd></div>
            <div><dt className="text-muted-foreground">Task execution readiness</dt><dd>Not observed by this page</dd></div>
          </dl>
        )}
        <div className="flex flex-wrap gap-4 text-sm underline underline-offset-4">
          <Link href="/function/tasks">Tasks and scope</Link>
          <Link href="/system/tools">Built-in tools</Link>
          <Link href="/system/mcp">MCP connections</Link>
          <Link href="/system/skills">Skills</Link>
          <Link href="/system/llm">Model profiles and key pool</Link>
          <Link href="/analysis">Binary &amp; mobile backend</Link>
        </div>
      </section>

      <CapabilityBindings />

      <section className="space-y-3" aria-labelledby="catalog-heading">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="catalog-heading" className="font-semibold text-xl">Tool discovery catalog</h2>
          <button type="button" className="rounded-md border px-3 py-2 text-sm" onClick={() => setRevision((value) => value + 1)}>
            Reload definitions
          </button>
        </div>
        <label className="block">
          <span className="sr-only">Filter by capability or tool</span>
          <input className="w-full rounded-md border bg-transparent px-3 py-2" placeholder="Find a capability, tool, backend or skill…" value={query} onChange={(event) => setQuery(event.target.value)} />
        </label>
        {error && <p role="alert" className="rounded-md border p-3 text-sm">{error} No execution was attempted.</p>}
        {!data && !error && <p className="text-muted-foreground text-sm">Loading definitions…</p>}
        {data && tools.length === 0 && <p className="text-muted-foreground text-sm">No catalog match. Relevant MCP tools or an authorized task-local acquisition may still provide the capability.</p>}
        <div className="grid gap-3 md:grid-cols-2">
          {tools.map((tool) => (
            <article key={tool.id} className="space-y-3 rounded-xl border p-4">
              <div className="flex items-start justify-between gap-3">
                <h3 className="font-semibold">{tool.id}</h3>
                <span className="text-muted-foreground rounded-md border px-2 py-1 text-xs">Discovery hint · not checked</span>
              </div>
              <p className="text-muted-foreground text-sm">{tool.capabilities.join(" · ")}</p>
              <p className="break-words text-sm">{tool.backend ? `${tool.backend} acquisition; select an exact version` : tool.acquisition}</p>
              {tool.skill && <p className="text-sm">Skill: <code>{tool.skill}</code></p>}
              {tool.note && <p className="text-muted-foreground text-sm">{tool.note}</p>}
              {tool.source.startsWith("https://github.com/") && (
                <a className="text-sm underline underline-offset-4" href={tool.source} target="_blank" rel="noreferrer noopener">Official source reference</a>
              )}
            </article>
          ))}
        </div>
      </section>

      <section className="space-y-3 rounded-xl border p-5">
        <h2 className="font-semibold text-lg">Task-local acquisition</h2>
        <p className="text-muted-foreground text-sm">
          A shell-capable agent can use the tool-acquisition skill and packaged CLI. Install plans record exact versions,
          sources and network requirements. Release binaries require a digest. Interrupted installations retain their
          identity; repeating a request does not silently execute it again. Native/root-only dependencies may still need
          an operator-provisioned backend.
        </p>
        <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs">{`# Run through the authorized task shell, not the server host\nartex-toolbox --workspace "$PWD" inventory\nartex-toolbox --workspace "$PWD" status PLAN_ID`}</pre>
        <p className="text-muted-foreground text-sm">
          Provider keys stay in the control plane. Four Numes profiles supply failover capacity, not a guarantee of
          fourfold throughput or permission to evade provider limits. Model names and quotas must match your provider account.
        </p>
      </section>
    </main>
  );
}
