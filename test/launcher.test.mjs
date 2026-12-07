import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { launchBrowser, openBrowser } from "../scripts/open-browser.mjs";
import { isDirectInvocation, main } from "../scripts/open-playground.mjs";

const demoUrl = "https://demo.example/demo/playground";

function stubOpener(platformName = "linux") {
  const child = new EventEmitter();
  const calls = [];
  child.exitCode = null;
  child.signalCode = null;
  child.unref = () => calls.push(["unref"]);
  child.kill = () => calls.push(["kill"]);
  const options = {
    platformName,
    spawnImpl(...args) {
      calls.push(args);
      return child;
    },
  };
  return { child, calls, options };
}

function assertListenersCleanedUp(child) {
  assert.deepEqual(child.eventNames(), []);
}

test("the launcher waits for a successful close on all supported platforms", async () => {
  for (const [platformName, command, args] of [
    ["darwin", "open", [demoUrl]],
    ["linux", "xdg-open", [demoUrl]],
    ["win32", "cmd", ["/c", "start", "", demoUrl]],
  ]) {
    const { child, calls, options } = stubOpener(platformName);
    let settled = false;
    const pending = launchBrowser(demoUrl, options).then((status) => {
      settled = true;
      return status;
    });
    child.emit("spawn");
    await Promise.resolve();
    assert.equal(settled, false);
    child.emit("close", 0, null);
    assert.equal(await pending, "opened");
    assert.deepEqual(calls, [
      [command, args, { detached: true, stdio: "ignore" }],
      ["unref"],
    ]);
    assertListenersCleanedUp(child);
  }
});

test("a fast opener error, nonzero exit, or signal wins over a Linux start", async () => {
  for (const event of ["missing", "error", "nonzero", "signal"]) {
    const { child, options } = stubOpener();
    const pending = launchBrowser(demoUrl, options);
    if (event !== "missing") child.emit("spawn");
    if (event === "missing" || event === "error") {
      child.emit("error", new Error("stub launch failure"));
      assert.equal(await pending, "failed");
      child.emit("close", -2, null);
    } else {
      child.emit("close", event === "nonzero" ? 1 : null, event === "signal" ? "SIGTERM" : null);
      assert.equal(await pending, "failed");
    }
    assertListenersCleanedUp(child);
  }
  assert.equal(await launchBrowser(demoUrl, {
    spawnImpl() { throw new Error("stub synchronous failure"); },
  }), "failed");
});

test("a Linux opener still running at the deadline is launched, not killed or confirmed", async () => {
  const { child, calls, options } = stubOpener();
  const pending = launchBrowser(demoUrl, { ...options, timeoutMs: 5 });
  child.emit("spawn");
  assert.equal(await pending, "launched");
  child.emit("error", new Error("stub late failure"));
  child.emit("error", new Error("another stub late failure"));
  child.emit("close", 1, null);
  assertListenersCleanedUp(child);
  assert.deepEqual(calls.map(([call]) => call), ["xdg-open", "unref"]);
});

test("the Linux deadline honors a known exit while close is pending", async () => {
  for (const [code, signal, expected] of [[0, null, "opened"], [1, null, "failed"], [null, "SIGTERM", "failed"]]) {
    const { child, options } = stubOpener();
    const pending = launchBrowser(demoUrl, { ...options, timeoutMs: 5 });
    child.emit("spawn");
    child.exitCode = code;
    child.signalCode = signal;
    assert.equal(await pending, expected);
    child.emit("close", code, signal);
    assertListenersCleanedUp(child);
  }
});

test("the deadline cannot confirm a missing spawn or a pending macOS or Windows opener", async () => {
  for (const platformName of ["linux", "darwin", "win32"]) {
    const { child, options } = stubOpener(platformName);
    const pending = launchBrowser(demoUrl, { ...options, timeoutMs: 5 });
    if (platformName !== "linux") child.emit("spawn");
    assert.equal(await pending, "unconfirmed");
    assert.equal(child.listenerCount("spawn"), 0);
    child.emit("error", new Error("stub late failure"));
    child.emit("close", 0, null);
    assertListenersCleanedUp(child);
  }
});

test("the shared boolean API still requires a successful opener exit", async () => {
  for (const [code, expected] of [[0, true], [1, false], [undefined, false]]) {
    const { child, options } = stubOpener();
    const pending = openBrowser(demoUrl, { ...options, timeoutMs: 5 });
    child.emit("spawn");
    if (code !== undefined) child.emit("close", code, null);
    assert.equal(await pending, expected);
    if (code === undefined) child.emit("close", 0, null);
    assertListenersCleanedUp(child);
  }
});

test("the entrypoint guard matches exact native and Windows drive paths", () => {
  const moduleUrl = new URL("../scripts/open-playground.mjs", import.meta.url);
  assert.equal(isDirectInvocation(moduleUrl.href, fileURLToPath(moduleUrl)), true);
  assert.equal(isDirectInvocation(moduleUrl.href, undefined), false);
  assert.equal(isDirectInvocation(moduleUrl.href, ""), false);

  const windowsUrl = "file:///C:/Program%20Files/OpenCode/scripts/open-playground.mjs";
  const windowsPath = "C:\\Program Files\\OpenCode\\scripts\\open-playground.mjs";
  assert.equal(isDirectInvocation(windowsUrl, windowsPath, { windows: true }), true);
  assert.equal(isDirectInvocation(windowsUrl, `D${windowsPath.slice(1)}`, { windows: true }), false);
});

test("CLI JSON distinguishes a running Linux launch from a failed or successful exit", async () => {
  for (const [code, expected] of [[undefined, "launched"], [1, "failed"], [0, "opened"]]) {
    const { child, options } = stubOpener();
    let output = "";
    const pending = main(["--route", "playground", "--json", "--open"], {
      launch: (url) => launchBrowser(url, { ...options, timeoutMs: 5 }),
      stdout: { write: (text) => { output += text; } },
    });
    child.emit("spawn");
    if (code !== undefined) child.emit("close", code, null);
    await pending;
    const payload = JSON.parse(output);
    assert.equal(payload.route, "playground");
    assert.equal(new URL(payload.url).pathname, "/demo/playground");
    assert.equal(payload.launchStatus, expected);
    assert.equal(payload.opened, code === 0);
    if (code === undefined) child.emit("close", 0, null);
    assertListenersCleanedUp(child);
  }
});

test("plain --open reports a confirmed launch failure and returns a nonzero status", async () => {
  let output = "";
  let errorOutput = "";
  let launchedUrl;
  const exitCode = await main(["--route", "playground", "--open"], {
    launch: async (url) => {
      launchedUrl = url;
      return "failed";
    },
    stdout: { write: (text) => { output += text; } },
    stderr: { write: (text) => { errorOutput += text; } },
  });

  assert.equal(output, `${launchedUrl}\n`);
  assert.equal(
    errorOutput,
    `Failed to open the demo URL automatically. Open it manually: ${launchedUrl}\n`,
  );
  assert.equal(exitCode, 1);
});

test("plain --open exits with status 1 when the system opener is unavailable", {
  skip: process.platform === "win32",
}, async (t) => {
  const emptyPath = await mkdtemp(join(tmpdir(), "opencode-missing-opener-"));
  t.after(() => rm(emptyPath, { recursive: true, force: true }));
  const launcher = fileURLToPath(new URL("../scripts/open-playground.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [launcher, "--route", "playground", "--open"], {
    env: { ...process.env, PATH: emptyPath, SILMARIL_DEMO_BASE_URL: "https://demo.example" },
    encoding: "utf8",
    timeout: 10000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, `${demoUrl}\n`);
  assert.equal(result.stderr, `Failed to open the demo URL automatically. Open it manually: ${demoUrl}\n`);
});

test("the CLI does not launch without --open and preserves URL-only text", async () => {
  let output = "";
  const options = {
    launch: () => assert.fail("unexpected launch"),
    stdout: { write: (text) => { output += text; } },
  };
  await main(["--json"], options);
  const payload = JSON.parse(output);
  assert.equal(payload.launchStatus, "not-requested");
  assert.equal(payload.opened, false);
  output = "";
  await main([], options);
  assert.equal(output, `${payload.url}\n`);
});
