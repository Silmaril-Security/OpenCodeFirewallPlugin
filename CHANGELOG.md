# Release notes

## 0.5.9

- Patch HTML and selector parsing dependencies in the development and qualification toolchain.

## 0.5.8

- Release OpenCode 2 child session correlation entries when the host deletes a session.

## 0.5.7

- Run the playground launcher through symlinked checkouts.

## 0.5.6

- Install the TypeScript build tools for local builds even when npm omits development dependencies by default.

## 0.5.5

- Document how to install the build dependencies before compiling a tagged source checkout.

## 0.5.4

- Patch dependencies used by the OpenCode development and qualification toolchain.

## 0.5.3

- Report confirmed browser launch failures in plain `--open` mode while printing the demo URL.

## 0.5.2

- Document and test the Node.js versions supported by the release archive.
- Fix Windows launcher entrypoint detection and report a still-running Linux browser opener separately from launch failure.

## 0.5.1

Document the locked dependency installation required by the compiled GitHub
release archive before registering its local package directory in OpenCode.

## 0.5.0

The package moves to `@silmaril-security/sdk` 1.0.0, which calls
`/v2/classify`, returns the Firewall decision instead of a score, and falls
back to `/classify` on deployments without the new route. Plugin configuration
is unchanged.

Both adapters now decide on the SDK result's `action`: anything other than
`allow` is a policy candidate. The OpenCode 1 adapter previously read
`prediction` from an untyped result, which SDK 1.0.0 no longer returns. It now
uses the SDK's `BlockResult` type so a removed field cannot be read. A block
whose `source` is `governance` keeps its governance-policy copy and its benign
recorded prediction.

Local evidence records the decision's `confidence` and `severity` when the
Firewall reports a value the receipt schema knows, and no longer writes
`modelScore` or `modelThreshold`. The event schema version and every other
field are unchanged. `provenance.modelVersion` now carries the decision's
model identifier and `provenance.policyVersion` the governance decision's
policy version, keeping `opencode-plugin-policy-v1` for decisions without
governance. Both are stripped of control and format characters and cut to 128
UTF-8 bytes. Debug diagnostics report `action`, `source`,
`confidence`, `severity`, and `outcome` in place of `prediction`, `score`,
`threshold`, and `primaryOutcome`.

The native acceptance classifier serves `/v2/classify` with a version 2 body
and `/classify` with a version 1 body, and the live relay forwards each route
to the matching customer route.

## 0.4.13

- Install optional OpenCode assets into the configured XDG location when applicable.

## 0.4.12

Each OpenCode 1 and OpenCode 2 logical classification now has one aggregate,
clearable deadline. The plugin passes that deadline's
signal to the pinned SDK 0.8.2 call, preserves the configured SDK per-attempt
timeout, and continues to fail open on cancellation or classifier failure.

## 0.4.10

The package version, lockfile, OpenCode 1 classification metadata, OpenCode 2
classification metadata, and local evidence share the same runtime version.
Unit coverage checks both adapters against the package and lock metadata.
The qualified GitHub release asset includes compiled runtime files for both
host generations. The package remains private and npm publication is blocked.

## 0.4.9 (2026-11-09)

The immutable [v0.4.9 GitHub source release](https://github.com/Silmaril-Security/OpenCodeFirewallPlugin/releases/tag/v0.4.9)
points to `3a8b2810f8300dd28e0ff1adffc7de81a0c14b30`. Its adapters report
`0.4.8` at runtime.

OpenCode 2.2.6 assigns an omitted keymap-layer mode to `base`, while slash
completion and the command palette use `autocomplete` and `modal`
respectively and list only reachable commands. The existing
`silmaril.firewall.status` layer now explicitly uses the public `global` mode,
making `Silmaril Firewall` reachable from both discovery surfaces without
changing its ID, title, group, slash name, or native toast.

Deterministic host qualification now asserts that global mode in addition to
its existing callback contract. A separate opt-in real-PTY harness rebuilds
the current package, configures the complete package directory in a fresh
`/private/tmp` workspace, and drives two fresh `@opencode/cli` 2.2.6
`--standalone` sessions. It retains external raw, terminal-stripped, and JSON
evidence for slash and palette selection, the exact rendered toast, owned
SIGINT termination, and owned-process cleanup. It uses private HOME/XDG trees
and an allowlisted child environment without credentials, accounts, model
configuration, prompts, hooks, or protection changes.

The public 2.2.6 TUI API documents host-owned layer removal but provides no
native observation of plugin deactivation. The harness does not manually
clear registrations, so that lifecycle remains an explicit evidence gap.
Version 0.4.8, its tag, archives, and receipts remain immutable. The package
remains private and `UNLICENSED`, and npm publication remains blocked.

## 0.4.8

[`v0.4.8`](https://github.com/Silmaril-Security/OpenCodeFirewallPlugin/releases/tag/v0.4.8)
is an immutable GitHub source release. Its immutable Git ref
`refs/tags/v0.4.8` resolves to source commit
`568b5dc2d256cf9c14bc7acf1f6eac325523580d`.

The OpenCode 2 TUI now uses the official pinned 2.2.6 `@opencode/plugin/tui`
`id`/`setup` contract. Its existing `silmaril.firewall.status` command is
registered in the native palette and as `/silmaril-firewall` through
`keymap.layer`, and invokes `ui.toast.show`. The official pinned types specify
host-owned layer removal on plugin deactivation; local qualification does not
execute that lifecycle.

Host qualification now resolves and loads both packed server and TUI exports
through OpenCode 2.2.6's published host loader. It inspects the complete packed
server/TUI/asset payload, exercises the TUI command and toast contract, and
preserves the existing prompt withholding, before-tool denial, and after-tool
replacement checks. This deterministic qualification does not claim an
interactive terminal render: command and toast callbacks use a synthetic
context after the actual pinned host resolves and loads the TUI module.

OpenCode 2 installation guidance now points to the complete package directory,
not `dist/server.js`. Retained OpenCode 1 support now declares a minimum host
version of 1.18.22, while its pinned loader qualification remains 1.19.5.
OpenCode 2.2.6 still has no final-assistant-text Promise hook. The package
remains private and `UNLICENSED`; the GitHub release is source-only and 0.4.8
is not published to npm.

## 0.4.7

[`v0.4.7`](https://github.com/Silmaril-Security/OpenCodeFirewallPlugin/releases/tag/v0.4.7)
ships package and runtime provenance with SDK 0.8.2, OpenCode 2.2.6 native
Promise contracts, and the legacy OpenCode 1.19.5 adapter and pinned-loader
qualification scope. OpenCode 2 prompt blocking replaces the prompt text,
files, agents, and skills; the host exposes no final-assistant-text Promise
hook.

The package remains a private, `UNLICENSED` Git/local-source distribution with
npm publication blocked. The release does not expand host qualification.

## 0.4.6 (unreleased)

The package now exposes a lazy dual-generation `./server` entry. It retains
the OpenCode 1.19.5 async plugin and adds native OpenCode 2.2.6 Promise hooks
for prompt replacement, before-tool rejection, completed tool-result
replacement, and child-session correlation. OpenCode 2.2.6 does not expose a
final-output Promise hook, so final assistant output protection remains an
OpenCode 1 capability.

Host qualification now runs the original OpenCode 1.19.5 entrypoint,
validator, and consumer functions extracted unchanged from SHA-verified
official source at pinned revision
`810c0eba1a7348036f8bdf61e6632d0c36c6876c` against the packed package. Its
scope is the retained loader contract, not a full old CLI turn or dispatcher.

The Silmaril SDK is pinned to 0.8.2. Tool classifications send the native
effective tool ID as a typed `tool` governance resource. Generic OpenCode
namespaces are not treated as proof of an MCP server parent, while OpenCode
agent identity remains metadata attribution only.

OpenCode 2 now registers `silmaril_demo` through the native tool transform API,
using the same public URL builder and guarded browser opener as OpenCode 1.
Host qualification verifies the tool in the real 2.2.6 registry and executes
it without launching a browser or exposing configuration secrets.

Debug mode now reports bounded, content-free OpenCode 2 diagnostics for
missing configuration, SDK and client load failures, classifier failures, and
classification outcomes. The official 2.2.6 Promise app context has metadata
but no logging method, so diagnostics use synchronous stderr only and never
await an optional host extension. Fail-open behavior is unchanged.

The demo browser launcher returns `opened: false` when an opener is missing, exits unsuccessfully, or does not confirm success within five seconds. It handles asynchronous spawn errors, including errors after the deadline, without terminating the host. The corrected helper is already on main but is absent from GitHub release v0.4.5.

The package and runtime provenance identify version 0.4.6. Publishing requires a separate authorized GitHub release. The package remains private and unlicensed; npm publishing remains blocked.
