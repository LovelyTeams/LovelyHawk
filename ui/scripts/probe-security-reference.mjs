// Security reference under the Tauri shell: the offline catalog renders in
// full, search and language filters narrow it, an entry expands into plain
// text, copy goes through the host, and a favourite survives a restart. Runs
// the debug build twice against one throwaway data root; touches no target.
// Copied text lands in a file through the debug-only clipboard hook, so the
// system clipboard is left alone.

import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { attach, launchDesktop, waitFor } from "./cdp.mjs";

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const executable = path.join(repositoryRoot, "target", "debug", process.platform === "win32" ? "lovelyhawk.exe" : "lovelyhawk");
const runRoot = path.join(repositoryRoot, "target", "desktop-debug", `security-reference-${randomUUID()}`);
const evidence = path.join(runRoot, "evidence");
const clipboardFile = path.join(runRoot, "clipboard.txt");
const catalog = JSON.parse(fs.readFileSync(path.join(repositoryRoot, "ui", "assets", "security_reference.json"), "utf8"));
const catalogSize = catalog.snippets.length;
const checks = [];
function check(name, ok, detail = null) {
  checks.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail === null ? "" : ` — ${JSON.stringify(detail)}`}`);
}

fs.mkdirSync(evidence, { recursive: true });

async function run(phase, scenario) {
  const port = 9950 + Math.floor(Math.random() * 40);
  const { child, output } = launchDesktop({
    executable,
    archiveRoot: runRoot,
    port,
    extraEnv: { LOVELYHAWK_TEST_CLIPBOARD_FILE: clipboardFile },
  });
  let exitCode = null;
  child.once("exit", (code) => { exitCode = code; });
  const errors = [];
  try {
    const { session } = await attach(port, (url) => /^https:\/\/tauri\.localhost\/(index\.html)?$/u.test(url));
    const observedFrom = new Date().toISOString();
    session.onEvent((method, params) => {
      if (method === "Runtime.exceptionThrown" || (method === "Runtime.consoleAPICalled" && params?.type === "error") ||
        (method === "Log.entryAdded" && params?.entry?.level === "error")) {
        errors.push(JSON.stringify(params).slice(0, 1_500));
      }
    });
    await session.send("Runtime.enable");
    await session.send("Log.enable");
    check(`${phase}: CDP attached to the main document`, true, observedFrom);
    await waitFor(() => session.evaluate("!!document.querySelector('[data-testid=welcome-tool-security-reference]')"), { label: "the welcome tool" });
    await session.evaluate("document.querySelector('[data-testid=welcome-tool-security-reference]').click(), true");
    await waitFor(() => session.evaluate("document.querySelectorAll('.snippet-card').length > 0"), { timeoutMs: 20_000, label: "the catalog" });
    await scenario(session);
    await session.evaluate("document.querySelector('[data-testid=\"window-close\"]').click(), true");
    await waitFor(() => exitCode !== null, { timeoutMs: 15_000, label: "exit" }).catch(() => undefined);
    check(`${phase}: the app exits cleanly`, exitCode === 0, exitCode);
  } catch (error) {
    check(`${phase}: completed`, false, error instanceof Error ? error.message : String(error));
    console.error(output.join("").slice(-3_000));
  } finally {
    check(`${phase}: no console errors`, errors.length === 0, errors);
    if (exitCode === null) child.kill();
  }
}

const count = "Number(document.querySelector('.security-reference .result-count strong')?.textContent ?? -1)";
const cards = "document.querySelectorAll('.snippet-card').length";
function setSearch(value) {
  return `(() => {
    const input = document.querySelector('input[aria-label="搜索安全速查目录"]');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`;
}

let favouriteTitle = null;
await run("first launch", async (session) => {
  const full = await session.evaluate(`({ count: ${count}, cards: ${cards} })`);
  check("the whole offline catalog is listed", full.count === catalogSize && full.cards === catalogSize, { ...full, catalogSize });

  const remote = await session.evaluate(`performance.getEntriesByType('resource').map((entry) => entry.name).filter((name) => !/^(https?:\\/\\/(tauri|ipc)\\.localhost\\/|ipc:|data:)/u.test(name))`);
  check("nothing loads from outside the application", remote.length === 0, remote.slice(0, 5));

  await session.evaluate(setSearch("redis"));
  const searched = await waitFor(() => session.evaluate(`(() => { const shown = ${count}; return shown < ${catalogSize} ? shown : null; })()`), { timeoutMs: 5_000, label: "the search" }).catch(() => -1);
  check("search narrows the list", searched > 0 && searched < catalogSize, searched);
  await session.evaluate(setSearch("zz-no-such-entry-zz"));
  const empty = await waitFor(() => session.evaluate(`${count} === 0 && document.querySelector('.security-reference .empty-state') !== null`), { timeoutMs: 5_000, label: "the empty state" }).catch(() => false);
  check("a search with no match says so", empty);
  await session.evaluate(setSearch(""));

  const language = await session.evaluate(`(() => {
    const pills = [...document.querySelectorAll('.language-strip .language-pill')];
    const second = pills[1];
    second.click();
    return { pills: pills.length, label: second.textContent, group: document.querySelector('.language-strip').getAttribute('role') };
  })()`);
  const filtered = await waitFor(() => session.evaluate(`(() => {
    const pressed = [...document.querySelectorAll('.language-strip .language-pill')].filter((pill) => pill.getAttribute('aria-pressed') === 'true').map((pill) => pill.textContent);
    const shown = ${count};
    return shown < ${catalogSize} && pressed.length === 1 ? { shown, pressed } : null;
  })()`), { timeoutMs: 5_000, label: "the language filter" }).catch(() => null);
  check("a language filter narrows the list and shows which one is on", filtered !== null && filtered.shown > 0 && filtered.pressed[0] === language.label && language.group === "group", { language, filtered });
  await session.evaluate("document.querySelector('.language-strip .language-pill').click(), true");

  const expanded = await session.evaluate(`(() => {
    const summary = document.querySelector('.snippet-card .snippet-summary');
    summary.click();
    return new Promise((resolve) => setTimeout(() => {
      const card = summary.closest('.snippet-card');
      const blocks = [...card.querySelectorAll('.snippet-detail pre')];
      resolve({
        ariaExpanded: summary.getAttribute('aria-expanded'),
        blocks: blocks.length,
        plainText: blocks.every((block) => block.children.length === 0),
        firstText: blocks[0]?.textContent ?? null,
        activeContent: card.querySelectorAll('script, iframe, img, a, object, embed').length,
      });
    }, 300));
  })()`);
  check("an entry expands into plain-text blocks", expanded.ariaExpanded === "true" && expanded.blocks > 0 && expanded.plainText && expanded.activeContent === 0, { ...expanded, firstText: undefined });

  fs.rmSync(clipboardFile, { force: true });
  await session.evaluate("document.querySelector('.snippet-card .snippet-detail .code-block button').click(), true");
  const copied = await waitFor(() => fs.existsSync(clipboardFile) ? fs.readFileSync(clipboardFile, "utf8") : null, { timeoutMs: 5_000, label: "the copied text" }).catch(() => null);
  const notice = await waitFor(() => session.evaluate("document.querySelector('.notification-card p')?.textContent ?? null"), { label: "copy notification" });
  check("copy hands the exact block text to the host", copied === expanded.firstText && notice === "已复制到剪贴板。", { notice, length: copied?.length ?? null });

  favouriteTitle = await session.evaluate("document.querySelector('.snippet-card .snippet-summary strong').textContent");
  await session.evaluate("document.querySelector('.snippet-card .favorite-button').click(), true");
  const favourite = await waitFor(() => session.evaluate(`(() => {
    const label = document.querySelector('.snippet-card .favorite-button').getAttribute('aria-label');
    return label.startsWith('取消收藏') ? label : null;
  })()`), { timeoutMs: 8_000, label: "the favourite to save" }).catch(() => null);
  check("a favourite is saved and named after its entry", favourite === `取消收藏：${favouriteTitle}`, favourite);

  const unnamed = await session.evaluate(`[...document.querySelectorAll('.security-reference button, .security-reference input')].filter((element) => (element.getAttribute('aria-label') ?? element.textContent ?? '').trim() === '').length`);
  check("every control has an accessible name", unnamed === 0, unnamed);
  await session.screenshot(path.join(evidence, "security-reference.png"));

  await session.evaluate("[...document.querySelectorAll('.snippet-summary')].find(b => b.textContent.includes('恶意 Crontab')).click(); true");
  await waitFor(() => session.evaluate("document.querySelector('.snippet-guide')?.textContent.includes('计划任务')"), { label: "linked cron entry" });
  await session.evaluate("document.querySelector('.snippet-guide').click(); true");
  await waitFor(() => session.evaluate("!!document.querySelector('.content-connect-action')"), { label: "linked check" });
  check("a reference link opens the selected check behind the connection requirement", await session.evaluate(`
    document.querySelector('.content-connect-action').textContent.includes('连接后可查看并手动运行') &&
    !document.querySelector('.emergency-command-run,.ssh-attempt-dialog')`));
  await session.evaluate("document.querySelector('[data-testid=linux-back-welcome]').click(); true");
  await waitFor(() => session.evaluate("!!document.querySelector('[data-testid=welcome-view]')"), { label: "Linux back to welcome" });
  check("returning home restores the welcome screen and its Windows entry", await session.evaluate("!!document.querySelector('[data-testid=welcome-enter-windows]')"));
  await session.evaluate("document.querySelector('[data-testid=welcome-tool-security-reference]').click(); true");
  await waitFor(() => session.evaluate("!!document.querySelector('.snippet-guide')"), { label: "retained expanded entry" });
  await session.evaluate(setSearch("ssh"));
  await session.evaluate("[...document.querySelectorAll('.linux-guide-options button')].find(b => b.textContent === '异常登录').click(); true");
  await waitFor(() => session.evaluate("document.querySelectorAll('.linux-guide-steps button').length === 3"), { label: "login steps" });
  check("six Linux scenarios and the selected reference remain available", await session.evaluate("document.querySelectorAll('.linux-guide-options button').length === 6 && document.querySelector('.linux-guide-steps').textContent.includes('授权公钥')"));
  await session.screenshot(path.join(evidence, "linux-guides.png"));
  await session.evaluate("document.querySelectorAll('.linux-guide-steps button')[1].click(); true");
  await waitFor(() => session.evaluate("document.querySelector('.content-connect-action')?.textContent.includes('授权公钥')"), { label: "the specific SSH key step" });
  await session.evaluate("[...document.querySelectorAll('.nav-item')].find(b => b.textContent.includes('安全速查')).click(); true");
  await waitFor(() => session.evaluate("!!document.querySelector('.linux-guide-steps')"), { label: "retained scenario" });
  check("returning to reference retains the scenario and search", await session.evaluate("document.querySelector('[aria-label=搜索安全速查目录]').value === 'ssh' && document.querySelector('.linux-guide-options [aria-pressed=true]').textContent === '异常登录'"));
  await session.evaluate("document.querySelector('[data-testid=sidebar-rail-toggle]').click(); true");
  await waitFor(() => session.evaluate("!!document.querySelector('.is-rail [data-testid=linux-back-welcome]')"), { label: "icon rail" });
  check("the home button receives focus in the collapsed rail", await session.evaluate("document.querySelector('[data-testid=linux-back-welcome]').focus(); document.activeElement.matches('[data-testid=linux-back-welcome]')"));
  await session.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
  await session.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  check("the collapsed rail returns home by keyboard", await waitFor(() => session.evaluate("!!document.querySelector('[data-testid=welcome-view]')"), { label: "keyboard return" }));
});

await run("after restart", async (session) => {
  const favourite = await session.evaluate(`[...document.querySelectorAll('.snippet-card')].filter((card) => card.querySelector('.favorite-button.active')).map((card) => card.querySelector('.snippet-summary strong').textContent)`);
  check("the favourite survives a restart", favourite.length === 1 && favourite[0] === favouriteTitle, favourite);
  await session.evaluate("[...document.querySelectorAll('.security-reference .chip')].find((chip) => chip.textContent.includes('仅收藏')).click(), true");
  const only = await waitFor(() => session.evaluate(`(() => {
    const chip = [...document.querySelectorAll('.security-reference .chip')].find((candidate) => candidate.textContent.includes('仅收藏'));
    return chip.getAttribute('aria-pressed') === 'true' ? ${count} : null;
  })()`), { timeoutMs: 5_000, label: "the favourites filter" }).catch(() => null);
  check("仅收藏 shows just the saved entry", only === 1, only);
});

const failed = checks.filter((entry) => !entry.ok);
fs.writeFileSync(path.join(evidence, "report.json"), `${JSON.stringify({
  schema: "lovelyhawk-security-reference-probe/v1",
  status: failed.length === 0 ? "PASS" : "FAIL",
  generatedAt: new Date().toISOString(),
  catalogSize,
  checks,
}, null, 2)}\n`);
console.log(`${failed.length === 0 ? "PASS" : "FAIL"}: ${checks.length - failed.length}/${checks.length}; evidence in ${evidence}`);
process.exitCode = failed.length === 0 ? 0 : 1;
