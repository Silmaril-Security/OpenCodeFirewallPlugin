import { spawn } from "node:child_process";
import { platform } from "node:os";

/** Observe the detached opener for up to five seconds without terminating it. */
export function launchBrowser(url, {
  spawnImpl = spawn,
  platformName = platform(),
  timeoutMs = 5000,
} = {}) {
  const command = platformName === "darwin"
    ? "open"
    : platformName === "win32"
      ? "cmd"
      : "xdg-open";
  const args = platformName === "win32"
    ? ["/c", "start", "", url]
    : [url];

  return new Promise((resolve) => {
    let child;
    let spawned = false;
    let settled = false;
    const finish = (status) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child?.off("spawn", onSpawn);
      resolve(status);
    };
    const onSpawn = () => { spawned = true; };
    const onError = () => finish("failed");
    const onClose = (code) => {
      child.off("error", onError);
      finish(code === 0 ? "opened" : "failed");
    };
    const timer = setTimeout(() => {
      if (platformName !== "linux" || !spawned) return finish("unconfirmed");
      // An exit may already be known even when the close event is still pending.
      if (child.signalCode != null) return finish("failed");
      if (child.exitCode != null) return finish(child.exitCode === 0 ? "opened" : "failed");
      // xdg-open can stay in the foreground for the lifetime of the browser.
      finish("launched");
    }, timeoutMs);
    try {
      child = spawnImpl(command, args, {
        detached: true,
        stdio: "ignore",
      });
      child.once("spawn", onSpawn);
      // Absorb late errors until close, then release the remaining listeners.
      child.on("error", onError);
      child.once("close", onClose);
      child.unref();
    } catch {
      finish("failed");
    }
  });
}

/** Preserve the boolean contract for plugin tools: only confirmed success is true. */
export async function openBrowser(url, options) {
  return (await launchBrowser(url, options)) === "opened";
}
