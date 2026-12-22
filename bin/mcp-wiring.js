#!/usr/bin/env node
/**
 * Stable npm executable entry point.
 *
 * npm/npx create platform-specific shims around the file declared in
 * package.json#bin. Calling the exported main() explicitly avoids relying on
 * argv[1] resolving to dist/cli.js through that shim or symlink.
 */
import { exitWith, main } from "../dist/cli.js";

exitWith(await main());
