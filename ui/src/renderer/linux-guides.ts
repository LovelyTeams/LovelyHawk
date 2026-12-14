import type { EmergencyGuideStep, EmergencyCommandPlace } from "../shared/emergency-command-contract";
import { emergencyCommandResultLabel } from "./emergency-command-helpers";
import type { GuideObservation, GuideObservations } from "./emergency-command-state";

export const linuxGuides = {
  process: { title: "异常进程", steps: ["ancestry", "images", "sockets"] },
  login: { title: "异常登录", steps: ["signins", "keys", "privileges"] },
  persistence: { title: "可疑持久化", steps: ["units", "profiles", "authentication"] },
  cron: { title: "计划任务", steps: ["schedules", "timers", "executions"] },
  mining: { title: "疑似挖矿", steps: ["load", "sockets", "schedules"] },
  web: { title: "WebShell", steps: ["scripts", "changes", "requests"] },
} as const satisfies Record<string, { title: string; steps: readonly EmergencyGuideStep[] }>;

export type LinuxGuideId = keyof typeof linuxGuides;
export interface LinuxGuideStart { guide: LinuxGuideId; step: EmergencyGuideStep }
export const guideIds = Object.keys(linuxGuides) as LinuxGuideId[];

// Only bundled reference ids link to a guide. Snippet text never supplies a command.
export const referenceGuides: Readonly<Partial<Record<string, LinuxGuideId>>> = {
  "em-user-clean": "login", "em-ssh-keys": "login", "sh-log": "login", "sh-ssh": "login",
  "em-process-hunt": "process", "em-network-lock": "process", "sh-network": "process",
  "em-persist-check": "persistence", "sh-persist": "persistence", "sh-rootkit": "persistence",
  "em-cron-clean": "cron", "em-webshell-hunt": "web", "sh-webshell": "web",
};

export const guideSteps: Record<EmergencyGuideStep, { title: string; advice: string }> = {
  ancestry: { title: "进程树", advice: "核对父进程、启动时间和运行账号。先记录进程关系，再查映像和网络连接，避免把复用的 PID 当作同一进程。" },
  images: { title: "映像路径", advice: "临时目录或已删除的映像值得复核。先排除正常升级，对照进程启动时间、文件属性和部署记录。" },
  sockets: { title: "端口与进程", advice: "核对监听和外联是否符合业务用途。记录时间、进程和对端，结合进程树复核，单次连接不能证明入侵。" },
  signins: { title: "SSH 登录", advice: "按账号核对登录时间、来源和认证方式。先与值班、跳板机及变更记录比对，再查密钥和权限。" },
  keys: { title: "授权公钥", advice: "向账号负责人核实陌生密钥及使用限制。保留文件属性和授权记录，避免误删自动化任务使用的密钥。" },
  privileges: { title: "特权组", advice: "核对组成员是否有审批记录，再对照登录活动。发现意外授权时先留证，确认业务影响后再调整权限。" },
  units: { title: "服务变更", advice: "对照发布窗口核实近期改动的服务及文件属主。还要核实启用状态和启动日志，区分文件改动与实际运行。" },
  profiles: { title: "登录脚本", advice: "检查全局及用户脚本的属主、权限与时间，结合登录时间核实。可疑脚本先留存原件，避免直接运行。" },
  authentication: { title: "PAM 规则", advice: "核对标记所在的完整认证链、软件包来源和维护记录。先留存配置，修改认证前确认备用登录渠道。" },
  schedules: { title: "定时任务", advice: "对照业务清单检查新增任务文件、执行账号和引用路径，留存任务定义，再核对实际执行记录。" },
  timers: { title: "系统定时器", advice: "在使用 systemd 的主机上，对照触发时间和关联服务。若系统不支持，继续核对 cron 及调度日志。" },
  executions: { title: "执行记录", advice: "按任务名、账号和时间与调度定义交叉核对。日志缺失时先查轮转和读取权限，不能据此判断从未执行。" },
  load: { title: "CPU 占用", advice: "批处理也可能占用大量 CPU。核对业务时段，间隔复测同一进程，再查外联和周期性拉起记录。" },
  scripts: { title: "可疑代码", advice: "命中代码特征后先保存文件和对应行，核对上下文与发布版本。避免访问或运行可疑脚本。" },
  changes: { title: "近期文件", advice: "把文件修改时间与发布清单及访问日志对照。修改时间可以改变，不能单独作为首次入侵时间。" },
  requests: { title: "访问日志", advice: "核对请求路径、时间、响应及来源，与文件变更交叉验证。扫描请求本身不能证明代码已执行。" },
};

export function observationLabel(value: GuideObservation | undefined): string {
  if (!value) return "未检查";
  if (value.kind === "failed") return "检查失败";
  const gap = value.truncated || !["empty", "success"].includes(value.kind);
  if (value.findings) return `优先复核 ${value.findings} 行${gap ? " · 有缺口" : ""}`;
  if (gap) return "待补查";
  return value.rows === 0 ? "无输出" : "已返回";
}

/** At most three lines of counts and fixed labels, never target-supplied text. */
export function guideSummary(guide: LinuxGuideId, observations: GuideObservations, place: EmergencyCommandPlace | null): string {
  const { title, steps } = linuxGuides[guide];
  const location = place === null ? "主机" : place === "pod" ? "Pod" : "容器";
  return [`Linux 应急方案 · ${title} · ${location} · 各项最近一次检查`, ...steps.map((step) => {
    const result = observations[step];
    const name = guideSteps[step].title;
    if (!result || result.kind === "failed") return `${name} · ${observationLabel(result)}`;
    return `${name} · ${emergencyCommandResultLabel(result.kind)} · 显示 ${result.rows} 行 · 标记 ${result.findings} 行${result.truncated ? " · 已截断" : ""}`;
  })].join("\n");
}
