"use client";

import { useEffect, useRef, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

type BindingInventory = {
  schema: number;
  agent_key: string;
  agent_enabled: boolean;
  observed_at: string;
  more_bound_skills: boolean;
  more_mcp_servers: boolean;
  tools: { key: string; kind: string; enabled: boolean; bound_to_agent: boolean; configured_enabled_binding: boolean }[];
  more_tool_matches: boolean;
  bound_skill_names: string[];
  mcp_servers: { id: number; name: string; enabled: boolean; directly_visible_to_agent: boolean; cached_tool_count: number; last_recorded_connect_ok: boolean | null }[];
};

export function CapabilityBindings() {
  const [agentKey, setAgentKey] = useState("worker");
  const [query, setQuery] = useState("");
  const [data, setData] = useState<BindingInventory | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  async function readBindings() {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    setData(null);
    try {
      const params = new URLSearchParams({ agent_key: agentKey.trim(), query: query.trim() });
      const response = await apiFetch(`/capabilities/inventory?${params}`, { signal: controller.signal });
      if (!response.ok) throw new Error("Configuration metadata is unavailable for that agent.");
      const value = (await response.json()) as BindingInventory;
      if (value.schema !== 1 || !Array.isArray(value.tools) || !Array.isArray(value.mcp_servers) || !Array.isArray(value.bound_skill_names)) {
        throw new Error("Unsupported metadata response.");
      }
      if (!controller.signal.aborted) setData(value);
    } catch (cause) {
      if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : "Unable to read metadata.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <section className="space-y-4 rounded-xl border p-5">
      <div>
        <h2 className="font-semibold text-lg">Configured agent access</h2>
        <p className="text-muted-foreground text-sm">Read saved bindings only. This does not connect an MCP server, inspect a task filesystem, run tools or change permissions.</p>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <label className="space-y-1 text-sm">
          <span className="block">Agent key</span>
          <input className="rounded-md border bg-transparent px-3 py-2" value={agentKey} maxLength={128} onChange={(event) => setAgentKey(event.target.value)} />
        </label>
        <label className="min-w-48 flex-1 space-y-1 text-sm">
          <span className="block">Tool-key filter</span>
          <input className="w-full rounded-md border bg-transparent px-3 py-2" value={query} maxLength={256} onChange={(event) => setQuery(event.target.value)} placeholder="Optional tool keyword" />
        </label>
        <button type="button" disabled={busy || !agentKey.trim()} className="rounded-md border px-3 py-2 text-sm disabled:opacity-50" onClick={() => void readBindings()}>
          {busy ? "Reading metadata…" : "Read configuration"}
        </button>
      </div>
      {error && <p role="alert" className="text-sm">{error} No execution or configuration change was attempted.</p>}
      {data && (
        <div className="space-y-4 text-sm">
          <p>Showing <strong>{data.agent_key}</strong> · agent {data.agent_enabled ? "enabled" : "disabled"}. Metadata is a snapshot from the button click, not live session assembly. Read at {data.observed_at}.</p>
          <div className="grid gap-5 lg:grid-cols-2">
            <div>
              <h3 className="mb-2 font-medium">Built-in and custom definitions</h3>
              <ul className="max-h-72 space-y-2 overflow-auto rounded-md border p-3">
                {data.tools.map((tool) => (
                  <li key={tool.key} className="flex flex-wrap justify-between gap-2">
                    <code className="break-all">{tool.key}</code>
                    <span className="text-muted-foreground">{!tool.enabled ? "disabled" : !tool.bound_to_agent ? "not bound" : !data.agent_enabled ? "agent disabled" : "enabled binding; not executed"}</span>
                  </li>
                ))}
                {data.tools.length === 0 && <li>No matching configured definitions.</li>}
              </ul>
              {data.more_tool_matches && <p className="text-muted-foreground mt-2">More matches exist. Refine the tool-key filter.</p>}
            </div>
            <div className="space-y-4">
              <div>
                <h3 className="mb-2 font-medium">Bound skill names</h3>
                <p className="text-muted-foreground break-words">{data.bound_skill_names.join(", ") || "None configured"}</p>
                {data.more_bound_skills && <p className="text-muted-foreground mt-2">Showing the first 128 names. Review full bindings on the Skills page.</p>}
              </div>
              <div>
                <h3 className="mb-2 font-medium">MCP configuration</h3>
                <ul className="space-y-2">
                  {data.mcp_servers.map((server) => (
                    <li key={server.id} className="rounded-md border p-2">
                      <strong>{server.name}</strong> · {server.enabled ? "enabled" : "disabled"} · {server.directly_visible_to_agent ? "directly visible" : "not directly visible; skill gating may apply"} · {server.cached_tool_count} cached tools
                      <p className="text-muted-foreground">Last recorded connect: {server.last_recorded_connect_ok === null ? "unknown" : server.last_recorded_connect_ok ? "success (may be stale)" : "failed"}. Not probed here.</p>
                    </li>
                  ))}
                  {data.mcp_servers.length === 0 && <li className="text-muted-foreground">No configured MCP servers.</li>}
                  {data.more_mcp_servers && <li className="text-muted-foreground">Showing the first 128 servers. Review the MCP page for the full configuration.</li>}
                </ul>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
