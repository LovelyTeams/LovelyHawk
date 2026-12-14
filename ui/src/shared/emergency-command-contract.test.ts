import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  emergencyGuideSteps,
  isEmergencyCommandCatalog,
  isEmergencyCommandOpaqueHandle,
  isEmergencyCommandResult,
  isEmergencyPathDetail,
  isEmergencyPathPlan,
  isEmergencyPathReceipt,
  isEmergencyPathUndoResult,
  isEmergencyHistoryLocation,
  type EmergencyCommandCatalog,
  type EmergencyCommandResult,
  type EmergencyPathDetail,
  type EmergencyPathPlan,
  type EmergencyPathReceipt,
} from "./emergency-command-contract";

const catalog: EmergencyCommandCatalog = {
  snapshotHandle: "snapshot-opaque",
  containers: [],
  expiresInSeconds: 300,
  commandSet: "detected",
  commands: [{
    commandHandle: "command-opaque",
    category: "network",
    title: "监听端口",
    description: "只读收集监听状态。",
    timeoutSeconds: 30,
  }],
};

const result: EmergencyCommandResult = {
  snapshotHandle: "snapshot-opaque",
  commandHandle: "command-opaque",
  resultKind: "success",
  exitCode: 0,
  output: "</pre><script>steal()</script>\nplain evidence",
  observedLineCount: 2,
  displayedLineCount: 2,
  findingLines: [],
  findingReason: null,
  truncated: false,
  paths: [],
};

const detail: EmergencyPathDetail = {
  pathHandle: "path-opaque",
  path: "/usr/local/bin/.sysd",
  kind: "file",
  size: "125688",
  mode: "4755",
  ownerId: 0,
  groupId: 0,
  modifiedAt: "2026-08-25T23:31:00+00:00",
  executable: true,
};

const plan: EmergencyPathPlan = {
  planHandle: "plan-opaque",
  pathHandle: "path-opaque",
  path: "/usr/local/bin/.sysd",
  action: "disarm",
  summary: "change /usr/local/bin/.sysd permissions from 4755 to 0644",
  dangerous: true,
  restoreDescription: "restore the captured permission bits",
  state: "planned",
  expiresInSeconds: 300,
};

const receipt: EmergencyPathReceipt = {
  planHandle: "plan-opaque",
  path: "/usr/local/bin/.sysd",
  action: "disarm",
  passed: true,
  detail: "remote mode is 0644",
  restored: false,
  untouched: false,
  undoable: true,
};

describe("emergency command contract", () => {
  it("accepts only the shipped guide steps, each mapped to one opaque handle", () => {
    const source = readFileSync(new URL("../../../crates/lovelyhawk-core/src/command_workbench.rs", import.meta.url), "utf8");
    const mapping = source.split("pub fn investigation_step(")[1]!.split("_ => return None")[0]!;
    expect([...mapping.matchAll(/=> "([a-z]+)"/gu)].map((match) => match[1]).sort()).toEqual([...emergencyGuideSteps].sort());
    const command = { ...catalog.commands[0], guideStep: "sockets" };
    expect(isEmergencyCommandCatalog({ ...catalog, commands: [command] })).toBe(true);
    expect(isEmergencyCommandCatalog({ ...catalog, commands: [command, { ...command, commandHandle: "other" }] })).toBe(false);
    for (const guideStep of ["network-listen", "unknown", "", "__proto__", null, 3]) {
      expect(isEmergencyCommandCatalog({ ...catalog, commands: [{ ...command, guideStep }] })).toBe(false);
    }
  });

  it("accepts exact bounded catalog and hostile plain-text output", () => {
    expect(isEmergencyCommandCatalog(catalog)).toBe(true);
    expect(isEmergencyCommandResult(result)).toBe(true);
  });

  /** The shipped catalog now carries well over a hundred entries. */
  it("insists the catalogue says which command set it is", () => {
    // A machine that will not say what it runs still gets a workbench, but the
    // commands it gets are the portable ones. That used to happen in silence.
    expect(isEmergencyCommandCatalog({ ...catalog, commandSet: "portable" })).toBe(true);
    // A closed pair of words. Anything else — including the distribution
    // itself, which is the target's business — is not a catalogue.
    for (const wrong of ["rhel", "", "Detected", null, undefined, 1]) {
      expect(isEmergencyCommandCatalog({ ...catalog, commandSet: wrong })).toBe(false);
    }
    const { commandSet: _dropped, ...without } = catalog;
    expect(isEmergencyCommandCatalog(without)).toBe(false);
  });

  it("admits the full catalog but still bounds its size", () => {
    const many = (count: number) => ({
      ...catalog,
      commands: Array.from({ length: count }, (_item, index) => ({
        ...catalog.commands[0], commandHandle: `opaque-handle-${index}`,
      })),
    });
    expect(isEmergencyCommandCatalog(many(200))).toBe(true);
    expect(isEmergencyCommandCatalog(many(257))).toBe(false);
  });

  it("rejects unknown keys, duplicate handles and internal metadata", () => {
    expect(isEmergencyCommandCatalog({ ...catalog, family: "debian" })).toBe(false);
    expect(isEmergencyCommandCatalog({
      ...catalog,
      commands: [...catalog.commands, { ...catalog.commands[0] }],
    })).toBe(false);
    expect(isEmergencyCommandCatalog({ ...catalog, expiresInSeconds: 301 })).toBe(false);
    expect(isEmergencyCommandCatalog({
      ...catalog,
      commands: [{ ...catalog.commands[0], command: "ss -tulpen" }],
    })).toBe(false);
  });

  it("rejects malformed handles, categories, timeouts and text controls", () => {
    expect(isEmergencyCommandOpaqueHandle("opaque-good-123")).toBe(true);
    for (const invalid of ["", "space value", "slash/value", "control\n", "x".repeat(129)]) {
      expect(isEmergencyCommandOpaqueHandle(invalid)).toBe(false);
    }
    expect(isEmergencyCommandCatalog({
      ...catalog,
      commands: [{ ...catalog.commands[0], category: "unknown" }],
    })).toBe(false);
    expect(isEmergencyCommandCatalog({
      ...catalog,
      commands: [{ ...catalog.commands[0], timeoutSeconds: 0 }],
    })).toBe(false);
    expect(isEmergencyCommandCatalog({
      ...catalog,
      commands: [{ ...catalog.commands[0], description: "line\nbreak" }],
    })).toBe(false);
  });

  /**
   * The tool runs against targets the operator owns, so output is shown as the
   * target printed it. Only what breaks rendering is refused.
   */
  it("passes credential-shaped output through and still refuses control characters", () => {
    for (const verbatim of [
      "root:$6$salt$hash:19000:0:99999:7:::",
      "Failed password for invalid user admin from 10.0.0.9",
      "ctf ALL=(ALL) NOPASSWD: ALL",
      "https://user:secret@example.internal/repo.git",
    ]) {
      expect(isEmergencyCommandResult({
        ...result, output: verbatim, observedLineCount: 1, displayedLineCount: 1,
      }), verbatim).toBe(true);
    }
    expect(isEmergencyCommandResult({
      ...result,
      output: "control\u0007character",
      observedLineCount: 1,
      displayedLineCount: 1,
    })).toBe(false);
    expect(isEmergencyCommandResult({
      ...result,
      observedLineCount: 3,
      truncated: false,
    })).toBe(false);
  });

  /** A highlight must point at a line that is still here and still readable. */
  it("bounds abnormal-line marks to readable displayed lines", () => {
    expect(isEmergencyCommandResult({ ...result, findingLines: [0, 1] })).toBe(true);
    expect(isEmergencyCommandResult({ ...result, findingLines: [2] })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, findingLines: [1, 0] })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, findingLines: [0, 0] })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, findingLines: [-1] })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, findingLines: ["0"] })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, findingLines: 0 })).toBe(false);
  });

  it("requires the reason to be plain bounded text or nothing at all", () => {
    expect(isEmergencyCommandResult({ ...result, findingReason: "标红的行不在标准名单内。" })).toBe(true);
    expect(isEmergencyCommandResult({ ...result, findingReason: "line\nbreak" })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, findingReason: "x".repeat(513) })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, findingReason: 0 })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, findingReason: undefined })).toBe(false);
  });

  it("enforces line, aggregate, serialized and result-kind semantics", () => {
    expect(isEmergencyCommandResult({ ...result, output: "x".repeat(4 * 1_024 + 1), observedLineCount: 1, displayedLineCount: 1 })).toBe(false);
    expect(isEmergencyCommandResult({ ...result, resultKind: "empty", output: "", observedLineCount: 0, displayedLineCount: 0 })).toBe(true);
    expect(isEmergencyCommandResult({ ...result, resultKind: "non-zero", exitCode: 7 })).toBe(true);
    expect(isEmergencyCommandResult({ ...result, resultKind: "unknown-exit", exitCode: 0 })).toBe(false);
    const escaped = "\\\"".repeat(90_000);
    expect(isEmergencyCommandResult({
      ...result,
      output: escaped,
      observedLineCount: 1,
      displayedLineCount: 1,
    })).toBe(false);
  });

  it("declares exactly nine finite methods and no raw execution arguments", () => {
    const source = readFileSync(new URL("./emergency-command-contract.ts", import.meta.url), "utf8");
    const api = source.slice(source.indexOf("export interface EmergencyCommandApi"), source.indexOf("type JsonRecord"));
    // Nine methods: seven fit on one line, planEmergencyPathAction and
    // runEmergencyCommand do not — the latter since it gained the container it
    // may be pointed at.
    expect(api.match(/^  [a-zA-Z][A-Za-z]*\(/gmu)).toHaveLength(9);
    expect(api.match(/^\s{2}[a-zA-Z].*Promise<(?:unknown|void)>;/gmu)).toHaveLength(7);
    expect(api).toContain("loadEmergencyCommandCatalog(bindingHandle: string)");
    // Optional, and the only thing it may be besides absent is a handle: the
    // renderer cannot name a container by id or by name.
    expect(api).toMatch(
      /runEmergencyCommand\(\s*bindingHandle: string,\s*snapshotHandle: string,\s*commandHandle: string,\s*containerHandle\?: string,\s*\): Promise<unknown>;/u,
    );
    expect(api).toContain("inspectEmergencyPath(bindingHandle: string, pathHandle: string)");
    expect(api).toContain("confirmEmergencyPathAction(bindingHandle: string, planHandle: string)");
    expect(api).toContain("executeEmergencyPathAction(bindingHandle: string, planHandle: string)");
    expect(api).toContain("cancelEmergencyPathAction(bindingHandle: string, planHandle: string)");
    expect(api).toContain("undoEmergencyPathAction(bindingHandle: string, planHandle: string)");
    // A history record is named by its id; which check it ran never comes from the window.
    expect(api).toContain("locateEmergencyHistoryCommand(bindingHandle: string, snapshotHandle: string, historyId: string)");
    // Every parameter is a handle or the closed action name. A window cannot
    // put a path of its own into any of these.
    expect(api).not.toMatch(/\b(?:commandId|family|sessionId|generation|guard|host|shell|commandText)\b/u);
    expect(api).not.toMatch(/path: string/u);
  });

  it("offers a path only where the output actually shows one", () => {
    const named = {
      ...result,
      output: "-rwsr-xr-x 1 root root 125688 Jan  1  2024 /usr/local/bin/.sysd\nplain evidence",
      paths: [{ pathHandle: "path-opaque", line: 0, path: "/usr/local/bin/.sysd" }],
    };
    expect(isEmergencyCommandResult(named)).toBe(true);
    // A mark past the end of the output, or on a line that does not mention
    // the file, is a mismatch the window must not draw a menu from.
    expect(isEmergencyCommandResult({ ...named, paths: [{ ...named.paths[0], line: 9 }] })).toBe(false);
    expect(isEmergencyCommandResult({ ...named, paths: [{ ...named.paths[0], line: 1 }] })).toBe(false);
    // Two offers on one line, or one handle reused, cannot both be acted on.
    expect(isEmergencyCommandResult({
      ...named,
      paths: [named.paths[0], { pathHandle: "other-opaque", line: 0, path: "/usr/local/bin/.sysd" }],
    })).toBe(false);
    expect(isEmergencyCommandResult({ ...named, paths: [{ ...named.paths[0], path: "relative" }] })).toBe(false);
    expect(isEmergencyCommandResult({ ...named, paths: [{ ...named.paths[0], path: "" }] })).toBe(false);
    expect(isEmergencyCommandResult({
      ...named,
      paths: [{ ...named.paths[0], path: "/usr/local/bin/.sy\u0007sd" }],
    })).toBe(false);
    // The field itself is required, so an older reply cannot pass silently.
    const { paths: _dropped, ...without } = named;
    expect(isEmergencyCommandResult(without)).toBe(false);
  });

  it("bounds what the target may say about one file", () => {
    expect(isEmergencyPathDetail(detail)).toBe(true);
    expect(isEmergencyPathDetail({ ...detail, mode: null, ownerId: null, groupId: null, modifiedAt: null }))
      .toBe(true);
    expect(isEmergencyPathDetail({ ...detail, kind: "socket" })).toBe(false);
    expect(isEmergencyPathDetail({ ...detail, mode: "8755" })).toBe(false);
    expect(isEmergencyPathDetail({ ...detail, mode: "755" })).toBe(false);
    expect(isEmergencyPathDetail({ ...detail, size: "-1" })).toBe(false);
    expect(isEmergencyPathDetail({ ...detail, path: "../etc/passwd" })).toBe(false);
    expect(isEmergencyPathDetail({ ...detail, extra: true })).toBe(false);
  });

  it("bounds the plan and the receipt to the closed action set", () => {
    expect(isEmergencyPathPlan(plan)).toBe(true);
    expect(isEmergencyPathPlan({ ...plan, restoreDescription: null })).toBe(true);
    expect(isEmergencyPathPlan({ ...plan, state: "confirmed" })).toBe(true);
    expect(isEmergencyPathPlan({ ...plan, action: "delete" })).toBe(false);
    expect(isEmergencyPathPlan({ ...plan, state: "running" })).toBe(false);
    expect(isEmergencyPathPlan({ ...plan, expiresInSeconds: 0 })).toBe(false);
    expect(isEmergencyPathPlan({ ...plan, expiresInSeconds: 301 })).toBe(false);
    expect(isEmergencyPathPlan({ ...plan, summary: "x".repeat(513) })).toBe(false);

    expect(isEmergencyPathReceipt(receipt)).toBe(true);
    expect(isEmergencyPathReceipt({ ...receipt, passed: false, restored: true, undoable: false })).toBe(true);
    expect(isEmergencyPathReceipt({ ...receipt, passed: false, untouched: true, undoable: false })).toBe(true);
    // Untouched means refused before writing: never with a pass or a restore.
    expect(isEmergencyPathReceipt({ ...receipt, passed: true, untouched: true })).toBe(false);
    expect(isEmergencyPathReceipt({ ...receipt, passed: false, restored: true, untouched: true, undoable: false })).toBe(false);
    const { untouched: _untouched, ...withoutUntouched } = receipt;
    expect(isEmergencyPathReceipt(withoutUntouched)).toBe(false);
    expect(isEmergencyPathReceipt({ ...receipt, action: "shred" })).toBe(false);
    expect(isEmergencyPathReceipt({ ...receipt, detail: "line\nbreak" })).toBe(false);
    // Only a verified action is offered for undo; a failed one has nothing to put back.
    expect(isEmergencyPathReceipt({ ...receipt, undoable: false })).toBe(true);
    expect(isEmergencyPathReceipt({ ...receipt, passed: false, restored: true, undoable: true })).toBe(false);
    const { undoable: _undoable, ...withoutUndoable } = receipt;
    expect(isEmergencyPathReceipt(withoutUndoable)).toBe(false);
  });

  it("finds a history check only as a handle, and says why when it cannot", () => {
    expect(isEmergencyHistoryLocation({ status: "found", commandHandle: "command-opaque" })).toBe(true);
    for (const status of ["missing", "not-recorded", "not-in-catalog"]) {
      expect(isEmergencyHistoryLocation({ status, commandHandle: null })).toBe(true);
      // No handle without a find.
      expect(isEmergencyHistoryLocation({ status, commandHandle: "command-opaque" })).toBe(false);
    }
    expect(isEmergencyHistoryLocation({ status: "found", commandHandle: null })).toBe(false);
    expect(isEmergencyHistoryLocation({ status: "found", commandHandle: "network-listen; id" })).toBe(false);
    expect(isEmergencyHistoryLocation({ status: "run", commandHandle: null })).toBe(false);
    expect(isEmergencyHistoryLocation({ status: "found", commandHandle: "command-opaque", entry: "network-listen" })).toBe(false);
  });

  it("bounds what an undo may report", () => {
    const undone = { planHandle: "plan-opaque", path: "/usr/local/bin/.sysd", undone: true, detail: "权限已经恢复为 4755" };
    expect(isEmergencyPathUndoResult(undone)).toBe(true);
    expect(isEmergencyPathUndoResult({ ...undone, undone: false, detail: "那次操作之后，目标机上的这个位置又有了变化" })).toBe(true);
    expect(isEmergencyPathUndoResult({ ...undone, path: "relative" })).toBe(false);
    expect(isEmergencyPathUndoResult({ ...undone, undone: "yes" })).toBe(false);
    expect(isEmergencyPathUndoResult({ ...undone, detail: "x".repeat(513) })).toBe(false);
    expect(isEmergencyPathUndoResult({ ...undone, extra: true })).toBe(false);
    const { detail: _detail, ...withoutDetail } = undone;
    expect(isEmergencyPathUndoResult(withoutDetail)).toBe(false);
  });
});
