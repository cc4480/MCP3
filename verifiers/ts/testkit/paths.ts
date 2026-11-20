// Locations used by the tests. Everything is resolved from this file, so the
// suite runs from any working directory.

import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

/** verifiers/ts */
export const TS_ROOT = resolve(here, "..");
/** the repository root (the Rust workspace and the root fixtures/ live here) */
export const REPO_ROOT = resolve(TS_ROOT, "..", "..");
/** verifiers/ts/fixtures: interop fixtures made by scripts/regen-fixtures.py */
export const TS_FIXTURES = join(TS_ROOT, "fixtures");
/** repo-root fixtures/: session-test.* made by the Rust export test */
export const ROOT_FIXTURES = join(REPO_ROOT, "fixtures");
/** the CLI entry point */
export const CLI = join(TS_ROOT, "src", "cli.ts");
