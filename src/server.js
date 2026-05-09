#!/usr/bin/env node
// Firebase / Firestore Rules Security MCP server — stdio transport.
//
// Tools:
//   audit_rules     — scan a firestore.rules file (and optionally probe a project ID), return findings
//   list_findings   — list cached findings filtered by severity
//   preview_fix     — describe the rule snippet that would close a given finding
//
// Inputs: pass `rules_path` (local file) and/or `project_id`. Project ID enables the active anonymous probe.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { audit } from "./audit.js";

const server = new McpServer({ name: "firebase-security", version: "0.1.0" });
const cache = new Map();

function shortSummary(r) {
  const s = r.summary;
  return `${r.rules_path || r.project_id}: ${s.critical}C / ${s.high}H / ${s.medium}M / ${s.low}L — ${r.findings.length} findings across ${r.n_match_blocks} match blocks (${r.active_probe.confirmed} CONFIRMED via active probe).`;
}

server.registerTool("audit_rules", {
  description: "Scan a firestore.rules file for the infamous Firebase data-leak patterns (open match-all, 'if true', auth-only-no-ownership, expired test-mode). Optional project_id triggers an anonymous GET against the Firestore REST endpoint to PROVE the leak. Caches result.",
  inputSchema: {
    rules_path: z.string().optional().describe("Path to firestore.rules file. Either this or project_id is required."),
    project_id: z.string().optional().describe("Firebase project ID (for active anonymous probe)."),
    no_probe: z.boolean().optional(),
  },
}, async ({ rules_path, project_id, no_probe }) => {
  const path = rules_path || process.env.FIREBASE_RULES_PATH;
  const pid = project_id || process.env.FIREBASE_PROJECT_ID;
  if (!path && !pid) {
    return { content: [{ type: "text", text: "Error: provide rules_path and/or project_id." }], isError: true };
  }
  try {
    const result = await audit({ rulesPath: path, projectId: pid, activeProbe: !no_probe });
    const key = path || pid;
    cache.set(key, { result, ts: Date.now() });
    return { content: [{ type: "text", text: shortSummary(result) + "\n\n" + JSON.stringify(result, null, 2) }] };
  } catch (e) {
    return { content: [{ type: "text", text: `Audit failed: ${e.message}` }], isError: true };
  }
});

server.registerTool("list_findings", {
  description: "List findings from the most recent audit, optionally filtered by severity.",
  inputSchema: {
    key: z.string().optional().describe("rules_path or project_id used in audit_rules"),
    severity: z.enum(["critical", "high", "medium", "low", "info"]).optional(),
  },
}, async ({ key, severity }) => {
  const k = key || Array.from(cache.keys()).pop();
  const cached = k ? cache.get(k) : null;
  if (!cached) return { content: [{ type: "text", text: `No cached audit. Run audit_rules first.` }], isError: true };
  let findings = cached.result.findings;
  if (severity) findings = findings.filter((f) => f.severity === severity);
  const lines = findings.map((f, i) => `[${i}] ${f.severity.toUpperCase()} ${f.target}: ${f.title}${f.probe?.confirmed ? "  ★ CONFIRMED" : ""}`);
  return { content: [{ type: "text", text: lines.join("\n") || "(no findings)" }] };
});

server.registerTool("preview_fix", {
  description: "Show the rule snippet that would close a given finding. Firestore rules are full-file replacements — agent should integrate the snippet into the existing rules file before deploying.",
  inputSchema: {
    key: z.string().optional(),
    finding_index: z.number(),
  },
}, async ({ key, finding_index }) => {
  const k = key || Array.from(cache.keys()).pop();
  const cached = k ? cache.get(k) : null;
  if (!cached) return { content: [{ type: "text", text: `No cached audit.` }], isError: true };
  const f = cached.result.findings[finding_index];
  if (!f) return { content: [{ type: "text", text: `No finding at ${finding_index}.` }], isError: true };
  const snippet = f.fix_snippet || "// (no fix snippet for this check — manual review required)";
  return { content: [{ type: "text", text: `Finding [${finding_index}]: ${f.title}\nPath: ${f.target}\n\n${snippet}\n\n// After editing firestore.rules:\n//   firebase deploy --only firestore:rules` }] };
});

const transport = new StdioServerTransport();
await server.connect(transport);
