import { useState } from "react";

import type { EmergencyCommandCatalogItem, EmergencyCommandPlace, EmergencyGuideStep } from "../shared/emergency-command-contract";
import { AiAssistPanel, type AiAssistApi } from "./AiAssistPanel";
import type { GuideObservations } from "./emergency-command-state";
import { guideIds, guideSteps, guideSummary, linuxGuides, observationLabel, type LinuxGuideId, type LinuxGuideStart } from "./linux-guides";
import "./linux-guide.css";

export function ReferenceGuides({ onOpen, selected, onSelect }: {
  onOpen(start: LinuxGuideStart): void;
  selected: LinuxGuideId | null;
  onSelect(guide: LinuxGuideId | null): void;
}) {
  return <section aria-label="Linux 应急方案" className="linux-guide">
    <div className="linux-guide-options">
      <strong>Linux 应急方案</strong>
      {guideIds.map((id) => <button key={id} type="button" aria-pressed={id === selected}
        onClick={() => onSelect(selected === id ? null : id)}>{linuxGuides[id].title}</button>)}
    </div>
    {selected && <>
      <p>选择一步，在命令工作台查看对应检查。连接目标后可手动运行。</p>
      <div className="linux-guide-steps">
        {linuxGuides[selected].steps.map((step, index) => <button type="button" key={step} onClick={() => onOpen({ guide: selected, step })}>
          <strong>{index + 1}. {guideSteps[step].title}</strong>
          <span>{guideSteps[step].advice}</span>
        </button>)}
      </div>
    </>}
  </section>;
}

export function CommandGuide({ guide, commands, current, observations, place, busy, ai, onChange }: {
  guide: LinuxGuideId | null;
  commands: readonly EmergencyCommandCatalogItem[];
  current: EmergencyGuideStep | undefined;
  observations: GuideObservations;
  place: EmergencyCommandPlace | null;
  busy: boolean;
  ai: AiAssistApi;
  onChange(start: LinuxGuideStart | null): void;
}) {
  const steps: readonly EmergencyGuideStep[] = guide ? linuxGuides[guide].steps : [];
  const stepIndex = current ? steps.indexOf(current) : -1;
  const count = steps.filter((step) => observations[step]).length;
  const next = steps[stepIndex + 1];
  return <section className="linux-guide" aria-label="Linux 应急方案">
    <div className="linux-guide-options">
      <label>Linux 应急方案
        <select aria-label="选择排查场景" value={guide ?? ""} disabled={busy}
          onChange={(event) => {
            const id = guideIds.find((id) => id === event.currentTarget.value);
            onChange(id ? { guide: id, step: linuxGuides[id].steps[0] } : null);
          }}>
          <option value="">按场景排查…</option>
          {guideIds.map((id) => <option key={id} value={id}>{linuxGuides[id].title}</option>)}
        </select>
      </label>
      {guide && <span>仅定位检查项，需手动运行</span>}
    </div>
    {guide && <>
      <div className="linux-guide-steps">
        {steps.map((step, index) => {
          const available = commands.some((item) => item.guideStep === step);
          return <button key={step} type="button" disabled={busy || !available}
            aria-current={current === step ? "step" : undefined} onClick={() => onChange({ guide, step })}>
            <strong>{index + 1}. {guideSteps[step].title}</strong>
            <span>{available ? observationLabel(observations[step]) : "当前目录不提供"}</span>
          </button>;
        })}
      </div>
      {stepIndex >= 0 && current ? <p>
        {guideSteps[current].advice}
        {observations[current] && next ? <strong> 下一步可核对{guideSteps[next].title}。</strong> : null}
      </p> : <p>请在上方选择当前目录可用的步骤。</p>}
      {count > 0 && !busy && <GuideAnalysis key={guide} api={ai} summary={guideSummary(guide, observations, place)} />}
    </>}
  </section>;
}

function GuideAnalysis({ api, summary }: { api: AiAssistApi; summary: string }) {
  const [open, setOpen] = useState(false);
  return open ? <div className="linux-guide-analysis">
    <strong>待解读的摘要</strong>
    <pre>{summary}</pre>
    <AiAssistPanel api={api} task="explain-triage" what="上方检查状态和行数统计，不含原始输出"
      subject="检查摘要" build={() => ({ text: summary, omitted: 0 })} onClose={() => setOpen(false)} />
  </div> : <button type="button" className="linux-guide-ai" onClick={() => setOpen(true)}>AI 关联解读</button>;
}
