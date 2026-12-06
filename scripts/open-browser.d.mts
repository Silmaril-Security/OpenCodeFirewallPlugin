import type { spawn } from "node:child_process";

type BrowserLaunchOptions = {
  spawnImpl?: typeof spawn;
  platformName?: NodeJS.Platform;
  timeoutMs?: number;
};

export function launchBrowser(url: string, options?: BrowserLaunchOptions):
  Promise<"opened" | "launched" | "failed" | "unconfirmed">;

export function openBrowser(url: string, options?: BrowserLaunchOptions): Promise<boolean>;
