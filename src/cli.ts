#!/usr/bin/env node
import { Command } from "commander";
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
    .option("--config <path>", "path to the MCP configuration file")
    .option("--format <format>", "output format: terminal or json", "terminal")
    .option("--strict", "treat warnings as errors")
    .option("--timeout <ms>", "per-server timeout in milliseconds", "10000")
    .option("--allow-local", "allow probing private/local HTTP destinations")
    .option("--no-connect", "only validate configuration, do not start or connect to servers")
    .action(
      async (opts: {
        config?: string;
        format: string;
        strict?: boolean;
        timeout: string;
        allowLocal?: boolean;
        connect: boolean;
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
        const result = await checkConfig({
          ...(opts.config ? { configPath: opts.config } : {}),
          timeoutMs,
          strict: opts.strict ?? false,
          allowLocal: opts.allowLocal ?? false,
          connect: opts.connect,
        });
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

const entry = process.argv[1] ?? "";
if (entry.endsWith("cli.js") || entry.endsWith("cli.ts")) {
  await createProgram().parseAsync(process.argv);
}
