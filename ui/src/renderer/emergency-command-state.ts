import type {
  EmergencyCommandCatalog,
  EmergencyCommandCategory,
  EmergencyCommandResult,
  EmergencyCommandResultKind,
  EmergencyGuideStep,
} from "../shared/emergency-command-contract";
import { filterEmergencyCommands } from "./emergency-command-helpers";
import type { LinuxGuideId, LinuxGuideStart } from "./linux-guides";

export type EmergencyCommandLoadStatus = "idle" | "loading" | "ready" | "error";

interface EmergencyCommandRunRequest {
  id: number;
  snapshotHandle: string;
  commandHandle: string;
}

/** One finished step of a group run; either a result or a fixed public error. */
export interface EmergencyCommandGroupEntry {
  commandHandle: string;
  result: EmergencyCommandResult | null;
  error: string | null;
  elapsedMs: number;
}

export interface EmergencyCommandGroupRun {
  id: number;
  snapshotHandle: string;
  category: EmergencyCommandCategory;
  commandHandles: readonly string[];
  entries: readonly EmergencyCommandGroupEntry[];
  status: "loading" | "stopping" | "ready" | "stopped";
}

export interface EmergencyCommandState {
  scope: string | null;
  collapsedCategories: readonly EmergencyCommandCategory[];
  search: string;
  catalogStatus: EmergencyCommandLoadStatus;
  catalogRequest: number | null;
  catalog: EmergencyCommandCatalog | null;
  catalogError: string | null;
  selectedCommandHandle: string | null;
  runStatus: EmergencyCommandLoadStatus;
  runRequest: EmergencyCommandRunRequest | null;
  result: EmergencyCommandResult | null;
  runError: string | null;
  groupRun: EmergencyCommandGroupRun | null;
  /** Latest outcome per guide step, only for this catalog and run location. */
  observations: GuideObservations;
  guide: LinuxGuideId | null;
}

export interface GuideObservation {
  kind: EmergencyCommandResultKind | "failed";
  findings: number;
  rows: number;
  truncated: boolean;
}

export type GuideObservations = Partial<Record<EmergencyGuideStep, GuideObservation>>;

function recordObservation(state: EmergencyCommandState, handle: string, result: EmergencyCommandResult | null): GuideObservations {
  const step = state.catalog?.commands.find((command) => command.commandHandle === handle)?.guideStep;
  if (!step) return state.observations;
  // Keep only structured counts. Neither pasted output nor paths, handles
  // or host/user labels belong in a cross-check summary.
  return {
    ...state.observations,
    [step]: {
      kind: result?.resultKind ?? "failed",
      findings: result?.findingLines.length ?? 0,
      rows: result?.displayedLineCount ?? 0,
      truncated: result?.truncated ?? false,
    },
  };
}

export function createEmergencyCommandState(): EmergencyCommandState {
  return {
    scope: null,
    collapsedCategories: [],
    search: "",
    catalogStatus: "idle",
    catalogRequest: null,
    catalog: null,
    catalogError: null,
    selectedCommandHandle: null,
    runStatus: "idle",
    runRequest: null,
    result: null,
    runError: null,
    groupRun: null,
    observations: {},
    guide: null,
  };
}

export type EmergencyCommandAction =
  | { type: "scope-changed"; scope: string | null }
  | { type: "category-toggled"; category: EmergencyCommandCategory }
  | { type: "search-changed"; search: string }
  | { type: "catalog-started"; scope: string; request: number }
  | { type: "catalog-loaded"; scope: string; request: number; catalog: EmergencyCommandCatalog }
  | { type: "catalog-failed"; scope: string; request: number; error: string }
  | { type: "command-selected"; commandHandle: string }
  | { type: "run-place-changed" }
  | { type: "guide-selected"; scope: string; snapshotHandle: string; start: LinuxGuideStart | null }
  /** Puts one check in view and selected, e.g. one reopened from command history. */
  | { type: "command-revealed"; scope: string; snapshotHandle: string; commandHandle: string }
  | { type: "run-started"; scope: string; request: EmergencyCommandRunRequest }
  | { type: "run-loaded"; scope: string; request: EmergencyCommandRunRequest; result: EmergencyCommandResult }
  | { type: "run-failed"; scope: string; request: EmergencyCommandRunRequest; error: string }
  | {
    type: "group-run-started";
    scope: string;
    run: { id: number; snapshotHandle: string; category: EmergencyCommandCategory; commandHandles: readonly string[] };
  }
  | { type: "group-run-progress"; scope: string; runId: number; entry: EmergencyCommandGroupEntry }
  | { type: "group-run-stop-requested"; scope: string; runId: number }
  | { type: "group-run-finished"; scope: string; runId: number; stopped?: boolean };

export function emergencyCommandBusy(state: EmergencyCommandState): boolean {
  return state.runStatus === "loading" || state.groupRun?.status === "loading" || state.groupRun?.status === "stopping";
}

export function emergencyCommandReducer(
  state: EmergencyCommandState,
  action: EmergencyCommandAction,
): EmergencyCommandState {
  switch (action.type) {
    case "scope-changed":
      return action.scope === state.scope ? state : { ...createEmergencyCommandState(), scope: action.scope };
    case "category-toggled": {
      // Collapsing is presentation only: it never drops a selection or a result.
      const collapsed = state.collapsedCategories.includes(action.category)
        ? state.collapsedCategories.filter((category) => category !== action.category)
        : [...state.collapsedCategories, action.category];
      return { ...state, collapsedCategories: collapsed };
    }
    case "search-changed":
      return emergencyCommandBusy(state) ? state : withVisibleSelection({ ...state, search: action.search });
    case "catalog-started":
      if (state.scope !== action.scope || emergencyCommandBusy(state)) return state;
      return {
        ...state,
        catalogStatus: "loading",
        observations: {},
        catalogRequest: action.request,
        catalog: null,
        catalogError: null,
        runStatus: "idle",
        runRequest: null,
        result: null,
        runError: null,
        groupRun: null,
      };
    case "catalog-loaded": {
      if (state.scope !== action.scope || state.catalogRequest !== action.request) return state;
      const visible = filterEmergencyCommands(action.catalog.commands, state.search);
      const selectedCommandHandle = visible.some((command) => command.commandHandle === state.selectedCommandHandle)
        ? state.selectedCommandHandle : visible[0]?.commandHandle ?? null;
      return {
        ...state,
        catalogStatus: "ready",
        catalogRequest: null,
        catalog: action.catalog,
        catalogError: null,
        selectedCommandHandle,
      };
    }
    case "catalog-failed":
      if (state.scope !== action.scope || state.catalogRequest !== action.request) return state;
      return {
        ...state,
        catalogStatus: "error",
        catalogRequest: null,
        catalog: null,
        catalogError: action.error,
        selectedCommandHandle: null,
      };
    case "command-selected":
      if (emergencyCommandBusy(state) ||
        !state.catalog?.commands.some((command) => command.commandHandle === action.commandHandle)) return state;
      return {
        ...state,
        selectedCommandHandle: action.commandHandle,
        runStatus: "idle",
        runRequest: null,
        result: null,
        runError: null,
        groupRun: null,
      };
    case "run-place-changed":
      return emergencyCommandBusy(state) ? state : { ...state,
        runStatus: "idle", runRequest: null, result: null, runError: null, groupRun: null, observations: {} };
    case "guide-selected":
    case "command-revealed": {
      // Never in the middle of a run: the operator would lose what is running.
      if (state.scope !== action.scope || state.catalog?.snapshotHandle !== action.snapshotHandle ||
        emergencyCommandBusy(state)) return state;
      if (action.type === "guide-selected" && !action.start) return { ...state, guide: null };
      const command = action.type === "command-revealed"
        ? state.catalog.commands.find((entry) => entry.commandHandle === action.commandHandle)
        : state.catalog.commands.find((entry) => entry.guideStep === action.start?.step);
      // A missing guide step must never leave an unrelated default check ready to run.
      if (!command && action.type === "command-revealed") return state;
      const keepResult = command?.commandHandle === state.selectedCommandHandle && !state.groupRun;
      return {
        ...state,
        guide: action.type === "guide-selected" ? action.start?.guide ?? null : state.guide,
        // A search or a collapsed group that would hide it is set aside.
        search: command ? "" : state.search,
        collapsedCategories: state.collapsedCategories.filter((category) => category !== command?.category),
        selectedCommandHandle: command?.commandHandle ?? null,
        runStatus: keepResult ? state.runStatus : "idle",
        runRequest: null,
        result: keepResult ? state.result : null,
        runError: keepResult ? state.runError : null,
        groupRun: null,
      };
    }
    case "run-started":
      if (state.scope !== action.scope || state.catalogStatus !== "ready" || emergencyCommandBusy(state) ||
        state.catalog?.snapshotHandle !== action.request.snapshotHandle ||
        state.selectedCommandHandle !== action.request.commandHandle ||
        !state.catalog.commands.some((command) => command.commandHandle === action.request.commandHandle)) return state;
      return {
        ...state,
        runStatus: "loading",
        runRequest: action.request,
        result: null,
        runError: null,
        groupRun: null,
      };
    case "run-loaded":
      if (!sameRun(state, action.scope, action.request) ||
        action.result.snapshotHandle !== action.request.snapshotHandle ||
        action.result.commandHandle !== action.request.commandHandle) return state;
      return { ...state, runStatus: "ready", runRequest: null, result: action.result, runError: null,
        observations: recordObservation(state, action.request.commandHandle, action.result) };
    case "run-failed":
      if (!sameRun(state, action.scope, action.request)) return state;
      return { ...state, runStatus: "error", runRequest: null, result: null, runError: action.error,
        observations: recordObservation(state, action.request.commandHandle, null) };
    case "group-run-started": {
      const catalog = state.catalog;
      if (state.scope !== action.scope || state.catalogStatus !== "ready" || catalog === null ||
        catalog.snapshotHandle !== action.run.snapshotHandle || action.run.commandHandles.length === 0 ||
        emergencyCommandBusy(state) || new Set(action.run.commandHandles).size !== action.run.commandHandles.length ||
        !action.run.commandHandles.every((handle) => catalog.commands.some((command) =>
          command.commandHandle === handle && command.category === action.run.category))) return state;
      return {
        ...state,
        runStatus: "idle",
        runRequest: null,
        result: null,
        runError: null,
        groupRun: { ...action.run, entries: [], status: "loading" },
      };
    }
    case "group-run-progress": {
      const run = state.groupRun;
      if (run === null || !sameGroupRun(state, run, action.scope, action.runId) ||
        run.entries.length >= run.commandHandles.length ||
        run.commandHandles[run.entries.length] !== action.entry.commandHandle) return state;
      const { commandHandle, result } = action.entry;
      if (result && (result.commandHandle !== commandHandle || result.snapshotHandle !== run.snapshotHandle)) return state;
      return { ...state, groupRun: { ...run, entries: [...run.entries, action.entry] },
        observations: recordObservation(state, commandHandle, result) };
    }
    case "group-run-stop-requested": {
      const run = state.groupRun;
      if (run === null || !sameGroupRun(state, run, action.scope, action.runId)) return state;
      return { ...state, groupRun: { ...run, status: "stopping" } };
    }
    case "group-run-finished": {
      const run = state.groupRun;
      if (run === null || !sameGroupRun(state, run, action.scope, action.runId)) return state;
      if (run.entries.length < run.commandHandles.length && !action.stopped) return state;
      return { ...state, groupRun: { ...run,
        status: run.entries.length === run.commandHandles.length ? "ready" : "stopped" } };
    }
  }
}

function withVisibleSelection(state: EmergencyCommandState): EmergencyCommandState {
  const visible = filterEmergencyCommands(state.catalog?.commands ?? [], state.search);
  const selectedCommandHandle = visible.some((command) => command.commandHandle === state.selectedCommandHandle)
    ? state.selectedCommandHandle : visible[0]?.commandHandle ?? null;
  if (selectedCommandHandle === state.selectedCommandHandle) return state;
  return {
    ...state,
    selectedCommandHandle,
    runStatus: "idle",
    runRequest: null,
    result: null,
    runError: null,
  };
}

function sameRun(
  state: EmergencyCommandState,
  scope: string,
  request: EmergencyCommandRunRequest,
): boolean {
  return state.scope === scope && state.runRequest?.id === request.id &&
    state.runRequest.snapshotHandle === request.snapshotHandle &&
    state.runRequest.commandHandle === request.commandHandle &&
    state.catalog?.snapshotHandle === request.snapshotHandle &&
    state.selectedCommandHandle === request.commandHandle;
}

function sameGroupRun(
  state: EmergencyCommandState,
  run: EmergencyCommandGroupRun,
  scope: string,
  runId: number,
): boolean {
  return state.scope === scope && run.id === runId && (run.status === "loading" || run.status === "stopping") &&
    state.catalog?.snapshotHandle === run.snapshotHandle;
}
