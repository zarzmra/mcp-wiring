#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Command, CommanderError } from "commander";
import { terminateActiveServers } from "./processes.js";
import { TOOL_NAME, VERSION, checkConfig, exitCodeFor, explain, formatTerminal } from "./index.js";

export function createProgram(): Command {
  const program = new Command();
  program
    .name(TOOL_NAME)
    .description(
      "Diagnose MCP server configuration, startup, and protocol connectivity issues from your terminal.",
    )
    .version(VERSION);
  program
    .command("check")
    .description(
      "Check an MCP configuration file and probe each enabled server (initialize + tools/list only).",
    )
    .addHelpText(
      "after",
      `
Probing a stdio server STARTS the command written in the configuration file.
An auto-discovered configuration (no --config) is never started or contacted
unless you pass --connect. On projects you do not trust, use --no-connect.`,
    )
    .option("--config <path>", "path to the MCP configuration file")
    .option("--format <format>", "output format: terminal or json", "terminal")
    .option("--strict", "treat warnings as errors")
    .option("--timeout <ms>", "per-server timeout in milliseconds", "10000")
    .option("--allow-local", "allow probing private/local HTTP destinations")
    .option(
      "--connect",
      "start/contact the configured servers even when the configuration was auto-discovered",
    )
    .option("--no-connect", "only validate configuration, do not start or connect to servers")
    .option("--verbose", "include the (sanitized, redacted) remote HTTP error body in MCP009")
    .action(
      async (opts: {
        config?: string;
        format: string;
        strict?: boolean;
        timeout: string;
        allowLocal?: boolean;
        connect?: boolean;
        verbose?: boolean;
      }) => {
        if (opts.format !== "terminal" && opts.format !== "json") {
          console.error(`Invalid --format "${opts.format}". Use terminal or json.`);
          process.exitCode = 2;
          return;
        }
        const timeoutMs = Number(opts.timeout);
        if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
          console.error("Invalid --timeout. Use a positive number of milliseconds.");
          process.exitCode = 2;
          return;
        }
        // Without this, a signal ends the CLI and leaves the server it started
        // running. The first signal cleans up; a second one kills at once.
        const controller = new AbortController();
        let interrupted = 0;
        const handlers = (
          [
            ["SIGINT", 130],
            ["SIGTERM", 143],
            ["SIGHUP", 129],
            ["SIGQUIT", 131],
          ] as const
        )
          .filter(([signal]) => signal !== "SIGQUIT" || process.platform !== "win32")
          .map(([signal, code]) => {
            const handler = () => {
              if (interrupted) {
                terminateActiveServers();
                process.exit(interrupted);
              }
              interrupted = code;
              controller.abort();
            };
            process.on(signal, handler);
            return () => process.removeListener(signal, handler);
          });
        const result = await checkConfig({
          signal: controller.signal,
          ...(opts.config ? { configPath: opts.config } : {}),
          timeoutMs,
          strict: opts.strict ?? false,
          allowLocal: opts.allowLocal ?? false,
          ...(opts.connect !== undefined ? { connect: opts.connect } : {}),
          verbose: opts.verbose ?? false,
        }).finally(() => handlers.forEach((remove) => remove()));
        if (interrupted) {
          console.error("Interrupted: the server being probed was stopped.");
          process.exitCode = interrupted;
          return;
        }
        if (opts.format === "json") console.log(JSON.stringify(result, null, 2));
        else
          console.log(
            formatTerminal(result, process.stdout.isTTY === true && !process.env["NO_COLOR"]),
          );
        process.exitCode = exitCodeFor(result, opts.strict ?? false);
      },
    );
  program
    .command("explain")
    .description("Explain a diagnostic code, for example MCP005.")
    .argument("<code>", "diagnostic code")
    .action((code: string) => {
      const info = explain(code);
      if (!info) {
        console.error(`Unknown diagnostic code "${code}". Codes run from MCP001 to MCP012.`);
        process.exitCode = 2;
        return;
      }
      console.log(
        `${info.code}  ${info.title}\n\n${info.description}\n\nSuggested fix:\n${info.remediation}`,
      );
    });
  return program;
}

/**
 * Run the CLI and return its exit code: 0 success/help/version, 1 diagnostic
 * errors, 2 invalid usage, 128+N when interrupted by signal N. Commander reports usage errors (unknown
 * option/command, missing argument) with exit code 1 by default; they are
 * remapped to 2 here so CI can tell "you called it wrong" from "your MCP
 * configuration is broken".
 */
export async function main(argv: string[] = process.argv): Promise<number> {
  const program = createProgram();
  program.exitOverride();
  for (const sub of program.commands) sub.exitOverride();
  const previousExitCode = process.exitCode;
  process.exitCode = undefined;
  try {
    if (argv.length <= 2) {
      console.error(program.helpInformation());
      return 2;
    }
    await program.parseAsync(argv);
    return typeof process.exitCode === "number" ? process.exitCode : 0;
  } catch (err) {
    if (err instanceof CommanderError) return err.exitCode === 0 ? 0 : 2;
    throw err;
  } finally {
    process.exitCode = previousExitCode;
  }
}

/**
 * True when this file is the process entry point, including when npm/pnpm
 * invoke it through the installed bin symlink (argv[1] is then the symlink
 * path, e.g. .../node_modules/.bin/mcp-wiring, not .../dist/cli.js).
 * Comparing real paths handles both, and keeps imports (tests, library
 * use) from running the CLI.
 */
export function isEntryPoint(argv1: string | undefined = process.argv[1]): boolean {
  if (!argv1) return false;
  try {
    return realpathSync(argv1) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

/**
 * Set the exit code and leave once the output is flushed. A DNS lookup that
 * was given up on cannot be cancelled and would keep the process waiting.
 */
export function exitWith(code: number): void {
  process.exitCode = code;
  process.stdout.write("", () => process.stderr.write("", () => process.exit(code)));
}

if (isEntryPoint()) exitWith(await main());
