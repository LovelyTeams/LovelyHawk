import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { emergencyGuideSteps } from "../shared/emergency-command-contract";
import { securityReferenceCatalog } from "./catalog";
import { CommandGuide, ReferenceGuides } from "./LinuxGuide";
import { guideIds, guideSummary, linuxGuides, observationLabel, referenceGuides } from "./linux-guides";
import { SidebarTarget } from "./SidebarTarget";

describe("Linux investigation guides", () => {
  it("links the bundled references to six guides with three reachable steps each", () => {
    const referenceIds = new Set(securityReferenceCatalog.snippets.map((entry) => entry.id));
    for (const id of Object.keys(referenceGuides)) expect(referenceIds.has(id), id).toBe(true);
    const markup = renderToStaticMarkup(<ReferenceGuides selected={null} onSelect={() => undefined} onOpen={() => undefined} />);
    expect(guideIds).toHaveLength(6);
    const allSteps = new Set<string>();
    for (const guide of Object.values(linuxGuides)) {
      expect(markup).toContain(guide.title);
      expect(new Set(guide.steps).size).toBe(3);
      guide.steps.forEach((step) => allSteps.add(step));
    }
    expect(allSteps).toEqual(new Set(emergencyGuideSteps));
  });

  it("marks missing checks without offering a fallback or starting AI", () => {
    const markup = renderToStaticMarkup(<CommandGuide guide="web" commands={[]} current={undefined}
      observations={{}} place={null} busy={false} ai={{ aiAssist: async () => { throw new Error(); } }}
      onChange={() => undefined} />);
    expect(markup.match(/当前目录不提供/gu)).toHaveLength(3);
    expect(markup.match(/disabled=""/gu)).toHaveLength(3);
    expect(markup).not.toContain("AI 关联解读");
  });

  it("distinguishes flags, gaps, failure, no output and unrun checks without sending source text", () => {
    const flagged = { kind: "non-zero", rows: 10, findings: 2, truncated: true, output: "private" } as const;
    expect(observationLabel(flagged)).toBe("优先复核 2 行 · 有缺口");
    expect(observationLabel({ ...flagged, findings: 0 })).toBe("待补查");
    expect(observationLabel({ ...flagged, kind: "failed" })).toBe("检查失败");
    expect(observationLabel({ kind: "empty", rows: 0, findings: 0, truncated: false })).toBe("无输出");
    const text = guideSummary("web", { scripts: flagged, keys: flagged, requests: { ...flagged, kind: "permission-denied" } }, "pod");
    expect(text).toContain("Pod");
    expect(text).toContain("已截断");
    expect(text).toContain("权限不足");
    expect(text).toContain("近期文件 · 未检查");
    expect(text).not.toMatch(/private|公钥|undefined/u);
  });

  it("exposes switching beside the terminal and disables it during disconnection", () => {
    const html = renderToStaticMarkup(<SidebarTarget target={{
      connectionId: "one", host: "host.example", port: 22, username: "ops.team", timestamp: "2026-11-01",
    }} disconnecting onConnect={() => undefined} onOpenTerminal={() => undefined} onDisconnect={() => undefined} />);
    expect(html).toMatch(/data-testid="sidebar-switch-target"[^>]*disabled=""[^>]*>切换主机/u);
    expect(html).toContain("终端");
  });
});
