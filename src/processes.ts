import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";

/** Environment variable that marks a probed server and all it starts (Linux). */
export const PROBE_MARKER = "MCP_WIRING_PROBE_ID";

const active = new Set<ServerProcesses>();

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Parent of every running process; zombies are left out, nothing runs in them. */
function processTable(): Map<number, number> {
  const parentOf = new Map<number, number>();
  if (process.platform === "linux") {
    for (const entry of readdirSync("/proc")) {
      if (!/^\d+$/.test(entry)) continue;
      try {
        const text = readFileSync(`/proc/${entry}/stat`, "utf8");
        // The name may contain spaces and parentheses; after the last ") "
        // come the state and the parent pid.
        const [state, ppid] = text.slice(text.lastIndexOf(") ") + 2).split(" ");
        if (state !== "Z" && state !== "X") parentOf.set(Number(entry), Number(ppid));
      } catch {
        // the process ended during the scan
      }
    }
    return parentOf;
  }
  const ps = spawnSync("ps", ["-axo", "pid=,ppid=,stat="], {
    encoding: "utf8",
    timeout: 2000,
    maxBuffer: 16 * 1024 * 1024,
  });
  for (const line of (ps.stdout ?? "").split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\S+)/.exec(line);
    if (m && !(m[3] as string).startsWith("Z")) parentOf.set(Number(m[1]), Number(m[2]));
  }
  return parentOf;
}

/**
 * The process of one probed server and everything it starts.
 *
 * A process that dies hands its children to init, so the tree cannot be
 * walked afterwards. On Linux every process that inherited the marker
 * variable is found, whoever its parent is now. On other POSIX systems the
 * tree is sampled while the server runs. On Windows `taskkill /T` walks the
 * tree itself, which needs the server to be alive.
 */
export class ServerProcesses {
  readonly id = randomUUID();
  private root: number | null = null;
  private readonly seen = new Set<number>();
  private readonly sampler: NodeJS.Timeout;

  /** `currentPid` returns the server's pid while its transport knows it. */
  constructor(private readonly currentPid: () => number | null) {
    let ticks = 0;
    this.sampler = setInterval(() => {
      this.root ??= this.currentPid();
      if (process.platform !== "linux" && process.platform !== "win32" && ticks++ % 8 === 0)
        this.running();
    }, 25);
    this.sampler.unref();
    active.add(this);
  }

  /** Record the pid now; the SDK forgets it as soon as it starts closing. */
  capture(): void {
    this.root ??= this.currentPid();
  }

  /** Pids that are still running, sampled again on every call. */
  private running(): number[] {
    this.capture();
    if (process.platform === "win32") return [];
    const parentOf = processTable();
    if (this.root !== null) this.seen.add(this.root);
    if (process.platform === "linux") {
      for (const pid of parentOf.keys()) {
        if (this.seen.has(pid) || pid === process.pid) continue;
        try {
          const environ = readFileSync(`/proc/${pid}/environ`, "latin1");
          if (environ.includes(`${PROBE_MARKER}=${this.id}`)) this.seen.add(pid);
        } catch {
          // another user's process, or it ended
        }
      }
    }
    // Children of anything already known, for programs that clear the environment.
    let grew = true;
    while (grew) {
      grew = false;
      for (const [pid, ppid] of parentOf)
        if (this.seen.has(ppid) && !this.seen.has(pid) && pid !== process.pid) {
          this.seen.add(pid);
          grew = true;
        }
    }
    const alive = [...this.seen].filter((pid) => parentOf.has(pid));
    // Forget dead pids: the system may give the number to another process.
    this.seen.clear();
    for (const pid of alive) this.seen.add(pid);
    return alive;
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
    if (this.root === null) return;
    const exe = path.join(process.env["SystemRoot"] ?? "C:\\Windows", "System32", "taskkill.exe");
    spawnSync(exe, ["/PID", String(this.root), "/T", "/F"], { stdio: "ignore", timeout: 5000 });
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
