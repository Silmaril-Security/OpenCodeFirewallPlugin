#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { launchBrowser } from "./open-browser.mjs";
export { openBrowser } from "./open-browser.mjs";

const DEFAULT_DEMO_BASE_URL = "https://app.silmaril.dev";

function readArgs(argv) {
  const args = {
    open: false,
    json: false,
    route: "setup",
    baseUrl: process.env.SILMARIL_DEMO_BASE_URL || DEFAULT_DEMO_BASE_URL,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--open") {
      args.open = true;
      continue;
    }
    if (arg === "--json") {
      args.json = true;
      continue;
    }
    if (arg === "--playground") {
      args.route = "playground";
      continue;
    }
    if (arg === "--route") {
      const value = argv[index + 1];
      if (value !== "setup" && value !== "playground") {
        throw new Error("--route must be setup or playground");
      }
      args.route = value;
      index += 1;
      continue;
    }
    if (arg === "--help" || arg === "-h") {
      args.help = true;
      continue;
    }
    throw new Error(`Unknown argument: ${arg}`);
  }

  return args;
}

export function buildDemoUrl(baseUrl = DEFAULT_DEMO_BASE_URL, route = "setup") {
  const rawBase = String(baseUrl || DEFAULT_DEMO_BASE_URL).trim() || DEFAULT_DEMO_BASE_URL;
  const normalizedBase = /^[a-z][a-z0-9+.-]*:\/\//i.test(rawBase)
    ? rawBase
    : `https://${rawBase}`;
  const parsed = new URL(normalizedBase);
  const path = route === "playground" ? "/demo/playground" : "/demo/setup-complete";
  return `${parsed.origin}${path}`;
}

function printHelp(stdout) {
  stdout.write([
    "Usage: node scripts/open-playground.mjs [--open] [--json] [--route <setup|playground>]",
    "",
    "Environment:",
    "  SILMARIL_DEMO_BASE_URL  Override https://app.silmaril.dev for preview validation.",
    "",
  ].join("\n"));
}

export async function main(argv, {
  launch = launchBrowser,
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  const args = readArgs(argv);
  if (args.help) {
    printHelp(stdout);
    return;
  }

  const url = buildDemoUrl(args.baseUrl, args.route);
  const launchStatus = args.open ? await launch(url) : "not-requested";

  if (args.json) {
    const payload = { route: args.route, url, opened: launchStatus === "opened", launchStatus };
    stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return;
  }

  stdout.write(`${url}\n`);
  if (args.open && launchStatus === "failed") {
    stderr.write(`Failed to open the demo URL automatically. Open it manually: ${url}\n`);
    return 1;
  }
}

export function isDirectInvocation(moduleUrl, entryPath, options) {
  if (!entryPath) return false;
  if (pathToFileURL(entryPath, options).href === moduleUrl) return true;
  try {
    return pathToFileURL(realpathSync(entryPath), options).href === moduleUrl;
  } catch {
    return false;
  }
}

if (isDirectInvocation(import.meta.url, process.argv[1])) {
  main(process.argv.slice(2))
    .then((exitCode) => {
      if (exitCode !== undefined) process.exitCode = exitCode;
    })
    .catch((err) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    });
}
