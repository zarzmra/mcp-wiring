import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";

/** Environment variable that marks a probed server and all it starts (Linux). */
export const PROBE_MARKER = "MCP_WIRING_PROBE_ID";

const active = new Set<ServerProcesses>();

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Every running process with its parent and start time; zombies are left out,
 * nothing runs in them. The system reuses pids: only pid and start time
 * together identify a process.
 */
interface Entry {
  parent: number;
  started: string;
}
function processTable(): Map<number, Entry> {
  const table = new Map<number, Entry>();
  if (process.platform === "linux") {
    for (const entry of readdirSync("/proc")) {
      if (!/^\d+$/.test(entry)) continue;
      try {
        const text = readFileSync(`/proc/${entry}/stat`, "utf8");
        // The name may contain spaces and parentheses; after the last ") "
        // come fields 3 (state), 4 (parent) ... 22 (start time).
        const fields = text.slice(text.lastIndexOf(") ") + 2).split(" ");
        if (fields[0] !== "Z" && fields[0] !== "X")
          table.set(Number(entry), { parent: Number(fields[1]), started: fields[19] ?? "" });
      } catch {
        // the process ended during the scan
      }
    }
    return table;
  }
  const ps = spawnSync("ps", ["-axo", "pid=,ppid=,stat=,lstart="], {
    encoding: "utf8",
    timeout: 2000,
    maxBuffer: 16 * 1024 * 1024,
  });
  for (const line of (ps.stdout ?? "").split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/.exec(line);
    if (m && !(m[3] as string).startsWith("Z"))
      table.set(Number(m[1]), { parent: Number(m[2]), started: m[4] as string });
  }
  return table;
}

/**
 * The process of one probed server and everything it starts.
 *
 * A process that dies hands its children to init, so the tree cannot be
 * walked afterwards. It is sampled while the server runs, and on Linux every
 * process that inherited the marker variable is also found, whoever its
 * parent is now. On Windows `taskkill /T` walks the tree itself, which needs
 * the server to be alive.
 */
export class ServerProcesses {
  readonly id = randomUUID();
  private root: number | null = null;
  /** Pid and start time of everything known to belong to the server. */
  private readonly seen = new Map<number, string>();
  private readonly sampler: NodeJS.Timeout;

  /** `currentPid` returns the server's pid while its transport knows it. */
  constructor(private readonly currentPid: () => number | null) {
    let ticks = 0;
    this.sampler = setInterval(() => {
      this.capture();
      // 25, 50, 100, 200 ms after the start, then every 200 ms.
      ticks++;
      if (process.platform !== "win32" && (ticks % 8 === 0 || [1, 2, 4].includes(ticks)))
        this.extend(processTable());
    }, 25);
    this.sampler.unref();
    active.add(this);
  }

  /** Record the server now; the SDK forgets its pid as soon as it starts closing. */
  capture(): void {
    if (this.root !== null) return;
    this.root = this.currentPid();
    if (this.root === null || process.platform === "win32") return;
    const entry = processTable().get(this.root);
    if (entry) this.seen.set(this.root, entry.started);
  }

  /** Forget what ended (its pid may be reused) and add new descendants. */
  private extend(table: Map<number, Entry>): void {
    for (const [pid, started] of this.seen)
      if (table.get(pid)?.started !== started) this.seen.delete(pid);
    let grew = true;
    while (grew) {
      grew = false;
      for (const [pid, entry] of table)
        if (this.seen.has(entry.parent) && !this.seen.has(pid) && pid !== process.pid) {
          this.seen.set(pid, entry.started);
          grew = true;
        }
    }
  }

  /** Pids that are still running, sampled again on every call. */
  private running(): number[] {
    this.capture();
    if (process.platform === "win32") return [];
    const table = processTable();
    if (process.platform === "linux") {
      for (const [pid, entry] of table) {
        if (this.seen.has(pid) || pid === process.pid) continue;
        try {
          const environ = readFileSync(`/proc/${pid}/environ`, "latin1");
          if (environ.includes(`${PROBE_MARKER}=${this.id}`)) this.seen.set(pid, entry.started);
        } catch {
          // another user's process, or it ended
        }
      }
    }
    this.extend(table);
    return [...this.seen.keys()];
  }

  private signal(pids: number[], signal: NodeJS.Signals): void {
    for (const pid of pids) {
      try {
        process.kill(pid, signal);
      } catch {
        // already gone
      }
    }
  }

  private taskkill(): void {
    // Only while the transport says that the server runs: afterwards its pid
    // may belong to another program.
    const pid = this.currentPid();
    if (pid === null) return;
    const exe = path.join(process.env["SystemRoot"] ?? "C:\\Windows", "System32", "taskkill.exe");
    spawnSync(exe, ["/PID", String(pid), "/T", "/F"], { stdio: "ignore", timeout: 5000 });
  }

  /**
   * End everything: SIGTERM, up to 300 ms to comply, then SIGKILL. The list is
   * rebuilt each time, so processes started during the cleanup are included.
   */
  async terminate(): Promise<void> {
    if (process.platform === "win32") {
      this.taskkill();
      return;
    }
    this.signal(this.running(), "SIGTERM");
    for (let i = 0; i < 12 && this.running().length > 0; i++) await sleep(25);
    for (let i = 0; i < 12; i++) {
      const left = this.running();
      if (left.length === 0) return;
      this.signal(left, "SIGKILL");
      await sleep(25);
    }
  }

  /** Same, without waiting: for a user who asks again to stop. */
  terminateNow(): void {
    if (process.platform === "win32") return this.taskkill();
    for (let i = 0; i < 3; i++) this.signal(this.running(), "SIGKILL");
  }

  /** Whether the server or anything it started is still running (POSIX). */
  hasSurvivors(): boolean {
    return this.running().length > 0;
  }

  dispose(): void {
    clearInterval(this.sampler);
    active.delete(this);
  }
}

/** Kill every server being probed right now, synchronously. */
export function terminateActiveServers(): void {
  for (const server of active) server.terminateNow();
}
