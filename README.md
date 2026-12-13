# OpenCode Firewall Plugin

Silmaril Firewall native visibility hooks with an OpenCode 1 minimum of
1.18.22, a retained V1 loader qualification at 1.19.5, and current V2
qualification at 2.2.6.

This plugin classifies OpenCode lifecycle events with Silmaril Firewall. The
package exposes one lazy `./server` entry: OpenCode 1 uses its `id/server`
definition, while OpenCode 2 uses its `id/setup` Promise API definition.
Loading either generation does not eagerly load the other generation's API.

Silmaril is an AI application firewall that protects agent execution. It evaluates intent, application context, tool calls, and accumulated execution state together before harmful outcomes materialize.

## Source Availability

This repository is intended to be public, but it is not OSI-licensed yet. Until a license is selected, the package is marked `UNLICENSED`, `private=true`, and npm publishing is blocked by `prepublishOnly`.

## Releases

Locked installs from release archives or source require Node.js
`^22.22.2 || ^24.15.0 || >=26.0.0` (22.22.2+ on 22.x, 24.15.0+ on 24.x, or
26.0.0 and newer).

Choose a version from [GitHub Releases](https://github.com/Silmaril-Security/OpenCodeFirewallPlugin/releases).
For releases with a named `OpenCodeFirewallPlugin-<version>.tar.gz` asset,
extract it and install the locked dependencies from its `source/` directory
before pointing your host at that directory.

```sh
cd source
npm ci --ignore-scripts --include=dev
```

The asset contains the compiled runtime qualified on both supported host
generations. The host loads local packages without installing their
dependencies. Keep the installed `node_modules` with the extracted package.
GitHub's automatic source archives contain tracked files only and require
a local build.

Version 0.4.10 binds both adapters' runtime attribution to the package
version. The source-only [v0.4.9 release](https://github.com/Silmaril-Security/OpenCodeFirewallPlugin/releases/tag/v0.4.9)
reports 0.4.8 at runtime. Its tag remains pinned to
`3a8b2810f8300dd28e0ff1adffc7de81a0c14b30`.

To build from an immutable source tag, replace `<version>` with the exact
published version you selected:

```sh
git clone https://github.com/Silmaril-Security/OpenCodeFirewallPlugin.git
cd OpenCodeFirewallPlugin
git checkout --detach 'refs/tags/v<version>'
npm ci --ignore-scripts --include=dev
npm run build
```

## Install

For OpenCode 2.2.6 local development, build the complete package directory:

```sh
npm ci --include=dev
npm run build
```

Then add that directory to `opencode.json`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugin": [
    [
      "file:///absolute/path/to/OpenCodeFirewallPlugin",
      {
        "silmaril_api_url": "https://...",
        "silmaril_api_key": "...",
        "endpoint_id": "2b64e603-f82a-4aec-9524-9736472dc80a",
        "timeout_ms": 2500,
        "mode": "warn",
        "debug": false
      }
    ]
  ]
}
```

OpenCode 2 local paths are package directories, not individual distribution
files. From the directory's `package.json`, the 2.2.6 host resolves both the
`./server` and `./tui` exports. A managed or locally installed copy must
therefore retain the complete package payload, including `package.json`,
`dist/`, `opencode/`, and the packaged asset installer. Pointing configuration
at `dist/server.js` loads only one file and does not provide the TUI or assets.

For retained OpenCode 1, use the complete package as a package/directory
plugin so its loader selects the `./server` export; the `dist/index.js` root
remains the V1 async plugin API for existing programmatic consumers. The
supported V1 floor is 1.18.22 because earlier hosts include the affected
server-upgrade line. The pinned legacy loader qualification runs at 1.19.5;
it does not claim full-turn qualification for every version in that range.
OpenCode hosts below 1.18.22 must be rejected rather than admitted in
standalone or managed compatibility metadata.

Install the OpenCode-visible skill and slash command into your global OpenCode config:

```sh
npm run install:opencode-assets
```

This installs:

- `<config dir>/skills/silmaril-demo/SKILL.md`
- `<config dir>/commands/silmaril-demo.md`

The config directory is `OPENCODE_CONFIG_DIR` when set, otherwise
`$XDG_CONFIG_HOME/opencode` when `XDG_CONFIG_HOME` is an absolute path, otherwise
`~/.config/opencode`. Empty or relative `XDG_CONFIG_HOME` values are ignored, per the
XDG Base Directory specification.

Use environment variables instead of committed config values when possible:

```sh
export SILMARIL_API_URL="https://..."
export SILMARIL_API_KEY="..."
export SILMARIL_ENDPOINT_ID="2b64e603-f82a-4aec-9524-9736472dc80a"
export SILMARIL_TIMEOUT_MS="2500"
export SILMARIL_MODE="warn"
export SILMARIL_DEBUG="false"
```

## Configure

For each setting, the opencode plugin tuple option wins over the matching environment variable:

1. Plugin options: `silmaril_api_key`, `silmaril_api_url`, `endpoint_id`, `timeout_ms`, `mode`, `block_malicious`, and `debug`.
2. Environment variables: `SILMARIL_API_KEY`, `SILMARIL_API_URL`, `SILMARIL_ENDPOINT_ID`, `SILMARIL_TIMEOUT_MS`, `SILMARIL_MODE`, `SILMARIL_BLOCK_MALICIOUS`, and `SILMARIL_DEBUG`.

If either API key or API URL is missing, hooks return without classifying or changing content. `timeout_ms` defaults to `2500`. Values are truncated to integers and kept only from `250` through `10000`; any other value uses that default.

Set `mode` or `SILMARIL_MODE` to `shadow`, `warn`, or `block`. Any other string is ignored. A recognized mode wins over legacy `block_malicious` / `SILMARIL_BLOCK_MALICIOUS`. When mode is omitted, boolean `true` or the case-insensitive strings `true`, `yes`, `on`, and `1` select `block`. Boolean `false` or the strings `false`, `no`, `off`, and `0` select `shadow`. Any other legacy value is treated as unset. Legacy `false` does not defer to the backend. Omit both to use the classifier response mode, or `shadow` when the response has no mode. An unrecognized plugin `mode` does not fall through to `SILMARIL_MODE`; legacy `block_malicious` is still considered, and if that is also unset the same classifier-or-shadow rule applies. `endpoint_id` is kept only when it is a canonical lowercase UUID v4; otherwise provenance omits it and still sends harness `opencode`.

Classifier failures, SDK import failures, malformed payloads, empty extracted text, and timeouts fail open without adding context.

Every classifier request carries plugin-owned `metadata.silmaril.provenance` with harness `opencode`. A missing or invalid `endpoint_id` is omitted from that object.

Set `debug=true` or `SILMARIL_DEBUG=true` to write compact diagnostic summaries. OpenCode 1 uses `client.app.log()`. OpenCode 2.2.6 exposes only app name, version, and channel on its Promise context, so v2 writes bounded JSON diagnostics synchronously to stderr and does not call an invented host logging extension. Diagnostics identify missing configuration, SDK loading, client initialization, classification failures, and compact classification outcomes. They omit API keys, API URLs, exception messages, raw prompts, tool inputs, tool outputs, metadata payloads, and assistant text.

The package also exposes a TUI entrypoint through its `./tui` package export.
It registers the `silmaril.firewall.status` palette command and
`/silmaril-firewall`, which show a native toast explaining that blocked
decisions appear inline in the current session transcript. OpenCode 2.2.6
translates a keymap layer with no mode to `base`, while the command palette uses
`modal`, slash completion uses `autocomplete`, and both discovery surfaces ask
for reachable commands. The plugin therefore declares its layer `global`, the
official public opt-out from mode restriction. The command identity and toast
contract are otherwise unchanged. The pinned types specify that the host
removes keymap layers when a plugin deactivates, but expose no native
observation for that cleanup; qualification does not manually clear
registrations or claim the unobserved lifecycle. Enforcement stays in the
server plugin.

## Demo

The plugin exposes a `silmaril_demo` tool that returns the public Firewall demo URL and can optionally open it with the system browser. It never places API keys in URLs, logs, or tool output.

OpenCode does not discover skills from plugin package directories. The packaged OpenCode assets install a visible `silmaril-demo` skill and `/silmaril-demo` command into the OpenCode config directory. After running `npm run install:opencode-assets`, start a new OpenCode session and use:

```text
/silmaril-demo
/silmaril-demo playground
```

You can also run the launcher directly:

```sh
node scripts/open-playground.mjs
node scripts/open-playground.mjs --open
node scripts/open-playground.mjs --route playground --json
```

With `--open`, the launcher waits up to five seconds without stopping the
opener. JSON output reports `launchStatus`: `opened` for a successful opener
exit, `failed` for a launch error or unsuccessful exit, `launched` when a Linux
opener started and is still running at the deadline, or `unconfirmed` if the
deadline passed without a result or a confirmed Linux start. Without `--open`,
the status is `not-requested`. The existing `opened` boolean is true only
when the opener reports success.

For preview validation, set `SILMARIL_DEMO_BASE_URL`:

```sh
SILMARIL_DEMO_BASE_URL="http://localhost:3001" node scripts/open-playground.mjs
```

## Event Mapping

With no local `mode` and no legacy `block_malicious`, the classifier response mode selects the column below. If that response mode is missing or unrecognized, behavior matches Shadow. Warn and Block apply when the Firewall decision's `action` is anything other than `allow`.

| OpenCode generation and hook | Classified text | Firewall hook | Shadow | Warn | Block |
| --- | --- | --- | --- | --- | --- |
| 1.19.5 `chat.message` | concatenated user text parts | `user_input` | silent | append one bounded warning | reject before the turn continues |
| 2.2.6 `session.prompt` | native prompt text | `user_input` | silent | append one bounded warning | replace text, files, agents, and skills with an inert notice |
| 1.19.5/2.2.6 tool before | stable-serialized native input | `tool_call` | silent | unchanged | reject before execution; OpenCode 2 converts the fixed rejection to native `Tool.Error` |
| 1.19.5 tool after | output string | `tool_response` | exact pass-through | append one bounded warning | replace output before model reuse |
| 2.2.6 tool after (completed only) | content and structured output | `tool_response` | exact pass-through | append one bounded content warning | replace both content and structured output before model reuse |
| 1.19.5 `experimental.text.complete` | assistant text | `llm_output` | exact pass-through | unchanged | replace output before delivery |
| child `session.created` with a title | child-session title | `user_input` | observe-only | observe-only | observe-only |

OpenCode 2.2.6 has no Promise API equivalent of
`experimental.text.complete`, so v2 final assistant output is not classified or
blocked. The OpenCode 1 final-output path remains supported; this is an
explicit capability gap, not parity.

Child sessions use normal prompt and tool hooks under their own `sessionID`.
OpenCode 2 records `session.created` parent correlation even when its optional
title is absent, and closes the event iterator when the plugin unloads. Neither
adapter reconstructs child history at idle.
Every native event produces at most one classification, while the Firewall
sequence cache owns conversation state from the incremental hook stream.

The policy candidate is `action !== "allow"` on the SDK result. `source`,
`confidence`, `severity`, `outcome`, and an attached governance decision are
diagnostic and never create or cancel a candidate. A block whose `source` is
`governance` uses governance-policy copy and is recorded in local evidence
with a benign model prediction. Each OpenCode
`sessionID` is sent as the exact conversation identity, so child sessions retain
independent sequences. Stable message, part, and call identifiers produce
content-sensitive request IDs for retry idempotency; events without one use the
SDK-generated ID.

Tool requests use SDK typed governance resources. OpenCode 2 maps the
native effective tool ID to `{ kind: "tool", id }`. Its public Promise context
does not expose independent MCP registry authority, and tool namespaces are
generic and normalized, so the plugin never invents an `mcp_tool` parent from
a namespace. OpenCode agent names remain metadata attribution only and are not
sent as an authenticated governance principal.

## Local Evidence

Every successful classification emits one bounded `LocalProtectionEventV1`
file under `~/Library/Application Support/Silmaril/Evidence/incoming`. Files
are written privately through an atomic temporary rename. They contain opaque
request and session fingerprints, the policy decision, native host action, and
version provenance. When the Firewall reports them, the decision's
`confidence` (`very_low`, `low`, `medium`, `high`, `very_high`) and `severity`
(`minimal`, `low`, `moderate`, `high`, `critical`) are recorded. `modelScore`
and `modelThreshold` are no longer written. `provenance.modelVersion` records
the decision's model identifier when the Firewall reports one, and
`provenance.policyVersion` records the governance decision's policy version,
or `opencode-plugin-policy-v1` when the decision carries no governance. Both
are stripped of control and format characters and cut to 128 UTF-8 bytes.
Events never contain the prompt, tool arguments, tool output, assistant text,
API key, or classifier URL.

Set `SILMARIL_LOCAL_EVENT_DIR` to override the incoming directory. If that is unset or blank and `SILMARIL_EVIDENCE_ROOT` is set, the directory is `<root>/incoming`.
Evidence failures are fail-open and never alter OpenCode enforcement. Plugins
report native block responses, but only the Silmaril app can independently
verify that a consequence was prevented.

## Development

Use the Node.js range documented under [Releases](#releases).

```sh
npm ci --include=dev
npm run typecheck
npm test
npm run build
npm pack --dry-run
```

The native OpenCode 2.2.6 TUI qualification is an explicit, macOS PTY run and
is not part of ordinary unit or host tests:

```sh
npm run qualify:native -- --output /absolute/external/receipt-directory
```

It rebuilds current `dist`, runs the exact installed
`node_modules/@opencode/cli/bin/opencode.exe` with `--standalone`, and starts
fresh slash-completion and command-palette sessions. The harness creates its
workspace below `/private/tmp`, gives each session a private HOME and XDG
tree, passes only an allowlisted child environment, and configures this
complete package directory through the supported project plugin tuple. It
refuses to overwrite receipts and retains raw PTY bytes, terminal-stripped
text, per-session JSON, and one summary in the requested external directory.
A pass comes from the exact rendered toast in both captures, command text in
the captures, an owned SIGINT exit, and explicit evidence that no observed
owned process remains.

The package pins `@silmaril-security/sdk` to `1.0.0`, requires retained
`@opencode-ai/plugin` hosts to be at least 1.18.22, develops against
`opencode-ai` and `@opencode-ai/plugin` 1.19.5, and qualifies the actual
`@opencode/cli`, `@opencode/plugin`, `@opencode/core`, and `@opencode/util`
2.2.6 packages. `effect` is a peer dependency and a development dependency.
As required by OpenCode's plugin packaging contract, bundlers must keep
`effect`, `effect/*`, and `@opencode/plugin` entry points external so the
plugin receives the host runtime instance.

Tests call the real SDK against a local fetch capture, inspect the complete
packed payload, and load both the package's server and TUI exports through
OpenCode 2.2.6's published `Host.resolve`/`Host.load`. They run the official
Promise adapter, verify `silmaril_demo` in the native tool registry, execute
both that tool and a local counter tool through the real OpenCode 2 tool
service, and invoke the TUI's palette/slash command against the pinned
keymap/toast contract. The TUI qualification is deterministic and
non-interactive: the actual pinned host resolves and loads the module, while a
synthetic callback context verifies the layer factory, command registration,
and toast invocation. It does not exercise host deactivation or claim an
interactive terminal render. The separate opt-in native PTY qualification is
the evidence for real 2.2.6 slash completion, palette selection, and toast
rendering; callback invocation remains supplemental. Neither qualification can
observe host deactivation through the public native API. For OpenCode 1.19.5,
the test fetches five official source files and the MIT license at pinned revision
`810c0eba1a7348036f8bdf61e6632d0c36c6876c`, verifies their SHA-256 hashes,
AST-extracts the original entrypoint, validator, and consumer functions
unchanged, erases only TypeScript syntax, and runs them against the current
packed artifact. This proves the retained loader function contract, not a full
1.19.5 CLI turn or dispatcher. Tests use no model or paid inference.

## References

- [Silmaril docs](https://www.silmaril.dev/docs)
- [opencode plugin docs](https://opencode.ai/docs/plugins/)
- [opencode config docs](https://opencode.ai/docs/config/)

Current classify responses omit mode. Without an explicit or legacy local
setting, this plugin falls back to Shadow. Set Warn or Block explicitly; the
SDK pin does not establish backend-selected enforcement.
