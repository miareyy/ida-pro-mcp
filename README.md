# IDA Pro MCP

A fork of [mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) covering core analysis, decompiler helpers, FLIRT/Lumina, Unicorn, D-810 and an IDB-resident knowledge base. It adds local multi-instance routing and also includes an `idalib` entry point for opening one binary without the GUI.

It consists of two processes:

- `mcp-plugin.py` runs inside IDA Pro and serves a token-protected JSON-RPC endpoint on `127.0.0.1`.
- `server.py` runs outside IDA, translates MCP tool calls to that endpoint, and routes each call to the selected IDA instance.

An `idalib` runner (`idalib_server.py`) is also included for opening one binary without the IDA GUI.

## What this fork is, and is not

Upstream has moved to a different architecture based on an `idalib` supervisor, worker processes and `idb_open` sessions. This fork still uses the original `mcp-plugin.py` + `server.py` design.

Do not follow upstream's current `pip`, marketplace, `uvx`, `idb_open` or plugin-migration instructions against this repository. In particular, installing the PyPI package named `ida-pro-mcp` installs upstream's package, not this fork.

This fork exposes **80 MCP tools**: **77 RPC methods** plus `check_connection`, `list_instances` and `set_default_instance`.

Not affiliated with Hex-Rays SA or the upstream maintainers.

## Contents

- [Requirements](#requirements)
- [Project layout](#project-layout)
- [Installation](#installation)
- [Running a server](#running-a-server)
- [Command-line and environment reference](#command-line-and-environment-reference)
- [Headless mode with idalib](#headless-mode-with-idalib)
- [Multi-instance routing](#multi-instance-routing)
- [Input and schema conventions](#input-and-schema-conventions)
- [Security model](#security-model)
- [Optional components](#optional-components)
- [Example workflows](#example-workflows)
- [Tool reference](#tool-reference)
- [Knowledge base](#knowledge-base)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Known limitations](#known-limitations)
- [License and credits](#license-and-credits)

## Requirements

| Component | Requirement | Notes |
| --- | --- | --- |
| IDA | IDA Pro 8.3 or newer | IDA Free is not supported. Requires Hex-Rays for decompilation tools. |
| IDAPython | Python 3.11 or newer | `mcp-plugin.py` refuses to load on older Python versions. |
| External Python | Python 3.11 or newer | Runs `server.py`; does not have to be the same installation as IDAPython. |
| MCP Python SDK | `mcp>=1.16,<2` | Required. This code imports `mcp.server.fastmcp.FastMCP`, which is not compatible with `mcp` 2.x. |
| Client | Any MCP client supporting stdio, or SSE | Automatic configuration covers a fixed list of clients listed below. |

Locally verified configuration: Windows 11, IDA Pro 8.3, IDAPython 3.11.7 and `mcp 1.30.0`. The same code loaded successfully with `mcp 2.4.1` installed and failed immediately on `from mcp.server.fastmcp import FastMCP`. Keep the `<2` constraint.

Other operating systems have code paths in the plugin and installer, but this checkout has only been tested on Windows.

### Where dependencies go

The dependency installation locations are different and often confused:

- **External MCP Python environment:** install `mcp>=1.16,<2`.
- **IDA's own Python environment:** Python 3.11+ and the optional packages used by tools running inside IDA, such as `unicorn` for `emulate_range` and `z3-solver` for some D-810 rules.
- **Unicorn and Z3 are not required for ordinary static decompilation.** They only affect the tools that use them.

If IDAPython uses an older Python, use IDA's `idapyswitch` tool and the [Hex-Rays documentation](https://docs.hex-rays.com/) to select a Python 3.11+ interpreter.

## Project layout

```text
.
├── .gitignore
├── LICENSE
├── README.md
├── __init__.py
├── __main__.py
├── idalib_server.py       # headless idalib server and local JSON-RPC bridge
├── mcp-plugin.py          # the only file that belongs in IDA's plugins directory
├── server.py              # external MCP server, installer and AST wrapper generator
└── server_generated.py    # created on import, ignored by Git; do not edit
```

`server_generated.py` is regenerated when `server.py` is imported and is ignored by Git. Its presence on disk is a debugging artifact; the server executes the newly generated code in memory.

Do not copy the whole repository into IDA's `plugins` directory. IDA would try to import `server.py` and other non-plugin modules as plugins. Keep the repository elsewhere and install only `mcp-plugin.py` into `plugins`.

## Installation

This checkout does not contain `pyproject.toml`, so installation is source-based. Use absolute paths in client configuration.

### 1. Create an external Python environment

From the directory containing `server.py`:

Windows PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install "mcp>=1.16,<2"
```

macOS or Linux:

```bash
python3.11 -m venv .venv
./.venv/bin/python -m pip install "mcp>=1.16,<2"
```

### 2. Install the plugin and client entries

Using the same external Python interpreter:

```powershell
# Windows PowerShell
.\.venv\Scripts\python.exe server.py --install
```

```bash
# macOS / Linux
./.venv/bin/python server.py --install
```

The installer does three things:

1. Places `mcp-plugin.py` at one of these locations:
   - Windows: `%APPDATA%\Hex-Rays\IDA Pro\plugins\mcp-plugin.py`
   - macOS/Linux: `~/.idapro/plugins/mcp-plugin.py`
2. Attempts to create a symbolic link and falls back to a file copy if symlinks are unavailable.
3. Adds or updates an `ida-pro-mcp` entry in client configuration files whose config directories already exist.

The installed server command points directly to `server.py` and uses the Python executable that ran the installer. It also sets `timeout` to `1800` and `disabled` to `false`. Existing configuration JSON is written atomically where possible and a `.ida-pro-mcp.bak` backup is made.

Existing `env` values belonging to an older `ida-pro-mcp` entry are preserved. The old name `github.com/mrexodia/ida-pro-mcp` is migrated to `ida-pro-mcp`. Unrelated MCP servers and other top-level settings are left alone.

Clients checked by the installer:

| Client | Configuration file |
| --- | --- |
| Cline | `cline_mcp_settings.json` under VS Code's Cline global storage |
| Roo Code | `mcp_settings.json` under VS Code's Roo global storage |
| Kilo Code | `mcp_settings.json` under VS Code's Kilo global storage |
| Claude Desktop | `claude_desktop_config.json` (not configured on Linux) |
| Cursor | `~/.cursor/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Claude Code | `~/.claude.json` |
| LM Studio | `~/.lmstudio/mcp.json` |

A client is skipped if its expected configuration directory does not exist. Clients not in the table must be configured manually.

**Read the security section before using `--install` for unattended clients.** The installer writes `autoApprove` and `alwaysAllow` entries for the RPC tools. Clients that honor these settings may run IDB writes, `execute_python`, patching and emulation without a separate confirmation prompt. `--unsafe` does not reduce this behavior in `server.py`.

### 3. Restart both programs

Fully restart IDA and the MCP client after installation. Background processes and tray processes of the client can keep using the old configuration until restarted.

In IDA, open **Edit -> Plugins -> MCP**, or press:

- Windows/Linux: `Ctrl+Alt+M`
- macOS: `Ctrl+Option+M`

This toggles the local HTTP plugin on or off. The plugin loads with IDA but its HTTP server does not start until toggled on. In IDA's output window you should see a line similar to:

```text
[MCP - DC: themiarey] abc12 listening on http://127.0.0.1:<port> (<module>)
```

The port is allocated by the operating system and changes between server starts. It is stored in the instance registry.

Check the connection with `check_connection`. If only one instance is running, calls route to it without extra parameters.

### Manual client configuration

Generate a configuration snippet for the current checkout:

```bash
python server.py --config
```

Or write it yourself:

```json
{
  "mcpServers": {
    "ida-pro-mcp": {
      "command": "C:\\path\\to\\.venv\\Scripts\\python.exe",
      "args": [
        "C:\\path\\to\\repository\\server.py"
      ],
      "timeout": 1800,
      "disabled": false
    }
  }
}
```

Use `python3` or another interpreter path on macOS/Linux. JSON escaping of Windows backslashes is required, as shown above. Do not point `args` at `mcp-plugin.py`; that file runs inside IDA.

`python -m ida_pro_mcp` also works when the parent directory of the `ida_pro_mcp` package is on `PYTHONPATH`. Using the absolute path to `server.py`, as above, avoids that requirement.

### Updating and uninstalling

- **Server changes:** restart the MCP client so it reloads `server.py` and regenerates wrappers.
- **Plugin changes:** if installation used symlinks, restarting IDA is normally enough. If installation fell back to a copy, run `python server.py --install` again before restarting IDA.
- **Uninstall:**

  ```bash
  python server.py --uninstall
  ```

  This removes the installed `mcp-plugin.py` link/copy and removes `ida-pro-mcp` entries from existing client configs. It does not delete the repository or uninstall Python packages.

## Running a server

### stdio (default)

```bash
python server.py
```

A stdio MCP server waits on standard input. Running it in a terminal and seeing no further output is normal; connect through an MCP client.

### SSE on a loopback address

```bash
python server.py --transport http://127.0.0.1:8744
```

This runs FastMCP's legacy **SSE** transport at:

```text
http://127.0.0.1:8744/sse
```

It is not a Streamable HTTP endpoint. The external SSE server has no authentication of its own. Keep it bound to loopback. Non-loopback binds are permitted by the program with a warning, but anyone who can reach the port can call every exposed tool, including `execute_python`.

## Command-line and environment reference

### `server.py` options

| Option | Behavior |
| --- | --- |
| `--install` | Install the IDA plugin and write client configurations, then exit. |
| `--uninstall` | Remove the IDA plugin link/copy and client entries, then exit. Cannot be combined with `--install`. |
| `--config` | Print a client JSON configuration for this checkout and exit. |
| `--transport URL` | `stdio` by default. Any non-`stdio` URL with host and port starts SSE on that host and port. |
| `--instance-id ID` | Default IDA instance ID for calls that omit `instance_id`. |
| `--registry-path PATH` | Override the instance registry file for this server process. |
| `--ida-rpc URL` | Deprecated single-instance fallback. Bypasses the registry. Set `IDA_PRO_MCP_TOKEN` to the plugin's session token. |
| `--unsafe` | **No effect in `server.py`.** Every tool is already exposed. Kept only to print an explanatory message. |
| `--install-plugin` | Internal flag: install the IDA plugin quietly, then continue running the MCP server. |
| `--generate-docs` | Internal flag: print a plain-text tool list and an old upstream-style sample configuration. Not used to build this README. |

`__main__.py` calls `server.main()`. It is a package entry point, not an installer by itself.

### Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `IDA_PRO_MCP_REGISTRY` | plugin and `server.py` | Full path to the shared instance registry JSON file. |
| `IDA_PRO_MCP_TOKEN` | `server.py` | Token used only with the `--ida-rpc` fallback. Normal registry routing reads tokens from the registry. |
| `IDA_PRO_MCP_HTTP_TIMEOUT` | `server.py` | Read timeout in seconds for requests to IDA. Default `600`; non-integer values fall back to `600`. Connect timeout is `5` seconds. |

Python environment variables such as `PYTHONHOME`, `PYTHONPATH` and `PYTHONUSERBASE` are copied into generated client configurations when present, to avoid changing Python's module resolution unexpectedly.

## Headless mode with idalib

`idalib_server.py` opens one input binary in a process without the IDA GUI and serves its tools directly over SSE. It also starts the plugin's local JSON-RPC bridge so a normal `server.py` process can discover and route to it through the same instance registry.

### Additional setup

`idapro` is IDA's `idalib` binding, not a normal PyPI package. Follow your IDA installation's `py-activate-idalib.py` procedure to activate it, using the documented Python environment for your IDA version. Then install the external/headless Python dependencies:

```bash
python -m pip install "mcp>=1.16,<2" "typing-inspection>=0.4"
```

You need a valid IDA/Hex-Rays license and an `idalib`-capable installation. `idapro` must be importable before `idalib_server.py` runs.

### Running it

Because this checkout is not pip-installed, put the parent directory of the `ida_pro_mcp` package on `PYTHONPATH`.

Windows PowerShell, when your current directory is the directory containing `server.py`:

```powershell
$env:PYTHONPATH = (Split-Path (Get-Location))
python -m ida_pro_mcp.idalib_server --host 127.0.0.1 --port 8745 "C:\samples\program.exe"
```

macOS/Linux:

```bash
PYTHONPATH="$(dirname "$PWD")" python3 -m ida_pro_mcp.idalib_server \
  --host 127.0.0.1 --port 8745 ./program
```

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `input_path` | required positional argument | Binary or database path passed to `idapro.open_database(..., run_auto_analysis=True)`. Must exist. |
| `--host` | `127.0.0.1` | Bind address of the headless FastMCP SSE server. |
| `--port` | `8745` | Port of the headless FastMCP SSE server. |
| `--verbose` / `-v` | off | Enable verbose logging and IDA console messages. |
| `--unsafe` | off | Register the `@unsafe` methods on the headless FastMCP SSE server as well. |

The headless SSE endpoint is `http://<host>:<port>/sse`. Like the GUI SSE server, it has no built-in authentication. Keep `--host` on loopback.

### What `--unsafe` means in headless mode

The headless mode differs from `server.py` in an important way:

- Direct headless SSE tools come from `rpc_registry.methods`.
- Without `--unsafe`, methods in `rpc_registry.unsafe` are skipped for that direct SSE surface. With the current 5 unsafe methods, that is **72 direct SSE tools** rather than 77.
- `idalib_server.py` also starts `plugin.Server()`, which serves the plugin's full JSON-RPC registry on loopback with its per-session token. The plugin's JSON-RPC dispatcher does not filter by `rpc_registry.unsafe`. Consequently, routing through `server.py` to that bridge still reaches all **77 RPC methods**, even when the direct headless SSE server only exposes the non-unsafe subset.

Treat `--unsafe` in `idalib_server.py` as a filter for its direct SSE tool list, not as a process-wide capability boundary.

The headless process blocks in `mcp.run`. On shutdown it stops the local JSON-RPC bridge; closing it normally is preferable to killing the process abruptly.

## Multi-instance routing

Each running plugin registers in a JSON file with a heartbeat. Defaults:

- Windows: `%APPDATA%\ida-pro-mcp\instances.json`
- POSIX: `~/.ida-pro-mcp/instances.json`

Override it with `IDA_PRO_MCP_REGISTRY` or `server.py --registry-path`. The plugin and external server must read the same file. Use an absolute override path when the processes have different working directories.

Routing rules:

1. `instance_id` passed to a tool call.
2. `default_instance_id` set by `set_default_instance` or `--instance-id`.
3. The sole live instance, if there is exactly one.
4. Otherwise the call fails with a list of available instances.

`set_default_instance` is stored in memory in `server.py` and lasts only for that MCP server process. Passing an empty string clears it.

Registry entries include instance ID, PID, host, port, database paths, module name, input MD5, timestamps, IDA version and a per-session `auth_token`. `list_instances` and `get_instance_info` replace `auth_token` with `"<redacted>"` before returning data to the model.

To inspect all open instances and target one explicitly:

```text
check_connection()
list_instances()
decompile_function(address="0x140001000", instance_id="<id from list_instances>")
```

If you toggle the plugin off in IDA, its HTTP server stops and its registry entry is removed. A hard-killed IDA process may leave a stale entry until heartbeat age or process checks prune it; the current stale timeout is 120 seconds.

## Input and schema conventions

### Addresses

`parse_address` treats bare digit strings as **hexadecimal**, not decimal:

```text
"0x401000"  -> 0x401000
"401000"    -> 0x401000
"0x40100a"  -> 0x40100a
```

Always using `0x` makes examples unambiguous.

Some tools, notably `apply_prototypes_bulk` and `lumina_pull` targets, normalize numeric targets through `str(...)` before address resolution. In this version, pass function addresses to them as **strings with a `0x` prefix**, not JSON integers.

### Pagination and filters

`list_functions`, `list_globals`, `list_globals_filter`, `list_imports` and `list_strings*` return pages of the form:

```json
{
  "data": [],
  "next_offset": null
}
```

Use `offset=0` and a reasonable `count`, such as `100`. `count <= 0` returns all remaining items after `offset`. Follow `next_offset` while it is not `null`.

Filter parameters accept case-insensitive substrings. Wrapping a filter in slashes, such as `"/CreateFile.*W/"`, enables case-insensitive regular expressions for the filters that use `pattern_filter`.

### `Optional` parameters and generated schemas

The generator adds a Python default only for its own `instance_id` parameter. A source parameter annotated `Optional[...]` without an explicit `= None` default still appears in the generated function without a Python default and can appear as required in the MCP input schema.

If a client validates strictly against `inputSchema`, pass `null` for unused optional parameters rather than omitting them. Examples below pass unused values explicitly where needed.

Every generated RPC wrapper accepts an optional `instance_id`. Management tools do not get an automatically appended parameter.

## Security model

Read this section before enabling auto-approval or exposing an HTTP port.

### What the token protects

The IDA plugin's JSON-RPC listener:

- binds only to `127.0.0.1` and an OS-assigned port;
- accepts only `POST` requests to `/mcp`;
- requires `Content-Type: application/json`;
- checks `Host` and requires a non-empty `X-IDA-MCP-Token` header matching the current server session;
- rejects cross-origin simple-request patterns by requiring both JSON content type and the token;
- does not answer CORS preflight with permissive headers;
- disables address reuse and requests exclusive address use on Windows to reduce local port-squatting attacks.

The token is generated with `secrets.token_hex(32)` whenever the plugin server starts and is stored in plaintext in the instance registry so local `server.py` processes can use it.

This protects against other users/processes that cannot read the registry and against cross-site browser requests. It does **not** distinguish between two MCP clients running under your account. A process able to read the registry can also read the token and call the endpoint.

`ping` is still a plugin RPC method and goes through the token check; it bypasses IDA's UI-thread sync wrapper once dispatched.

### What it does not protect

- **Client-side auto-approval:** `server.py` disables its own safe/unsafe split. All 80 tools are exposed regardless of `@unsafe`, and `--unsafe` is a no-op. The installer writes auto-approval lists for supported clients.
- **Model behavior:** IDA strings, pseudocode, comments and other target content can be untrusted input. A prompt injection in an analyzed binary should not be able to turn into an automatic `execute_python` call. Prefer manual confirmation for write and execution tools.
- **`execute_python`:** executes inside IDA with IDA's privileges. Its AST checks are hardening, not a sandbox. Its timeout uses `sys.settrace` and is best-effort; it cannot reliably interrupt native calls and can be bypassed. Long code can block IDA's main thread.
- **HTTP SSE from `server.py`:** unauthenticated. Bind to `127.0.0.1`. A non-loopback SSE URL makes every tool reachable to anyone who can connect.
- **Direct SSE from `idalib_server.py`:** also unauthenticated. Keep `--host 127.0.0.1`.
- **File path tools:** `kb_export` and `parse_c_header(file_path=...)` use paths on the **machine running IDA**, not a hypothetical machine running only the external MCP proxy.

### Practical precautions

- Work on a copy of the database and save backups before bulk prototypes, FLIRT runs, Lumina pulls or repair tools.
- Configure client tool approval manually instead of copying the generated auto-approval list blindly. If your client supports a per-server tool allowlist, allow only the read-oriented tools you need.
- Do not bind either SSE server to a LAN/public interface or forward its port.
- Do not run untrusted binary analysis and untrusted generated Python in the same highly privileged environment without isolation.
- Lumina and PDB loading can perform network access. Use `load_pdb=false` where appropriate and follow the sample-handling rules for sensitive targets.

### Tools marked `@unsafe` in this fork

| Tool | Main reason for the label |
| --- | --- |
| `patch_address_assembles` | Modifies bytes in the IDB. |
| `execute_python` | Arbitrary Python inside the IDA process. |
| `decompile_repair` | Can create/reanalyze function boundaries and rewrite analysis state in the IDB. |
| `emulate_range` | Executes code semantics in an emulated environment, with configurable memory and call behavior. |
| `d810_run` | Installs global decompiler hooks, changes cache/configuration state and can leave D-810 enabled. |

In `server.py`, these five tools are exposed by default along with everything else. In direct headless SSE mode, they are omitted unless `idalib_server.py --unsafe` is passed; see the bridge caveat above.

## Optional components

### Unicorn Engine (`emulate_range`)

`emulate_range` uses [Unicorn Engine](https://www.unicorn-engine.org/) through Python `unicorn` imported inside IDA. Install it into **IDA's Python**, not only the external MCP venv:

```bash
"<path-to-IDA-python>" -m pip install unicorn
```

Current scope and behavior:

- x86 and x86-64 only.
- Does not execute code in a live debugged process and does not patch IDB bytes.
- Reads initial code from IDB into emulator memory, supports initial registers and `memory_writes`, and can map extra regions.
- `skip_calls` defaults to true and substitutes `skip_call_retval` (default `0`) in the return register.
- Has instruction and microsecond timeout limits, optional fake TEB/PEB setup and optional auto-mapping of invalid pages.
- Returns final registers, captured memory, instruction count, call sites and stop/fault information.

Its CALL decoding uses the database's instruction view; self-modifying code written during emulation can therefore decode differently from what is in memory. Calling-convention cleanup for skipped 32-bit calls also has known limitations; see Known limitations.

### FLIRT and `.til` files

- `list_signature_files` lists signatures visible to IDA and applied states.
- `apply_signature` applies one `.sig` file and reports how many auto-named functions received names.
- `auto_resolve_library_code` fingerprints the runtime, applies candidate signatures and by default also attempts PDB loading (`load_pdb` defaults to `true`).
- `load_type_library` loads an IDA `.til` type library, or lists libraries when called with no name (pass `til_name: null` under strict schema validation).

These operations modify the IDB. A nonzero number of renamed functions does not prove every signature was appropriate. Inspect `newly_named_sample` or a few renamed functions before relying on a large batch.

Automatic candidate selection in this checkout adds MSVC candidates to any PE file even when another compiler/runtime hint is present. For non-MSVC PE targets, pass an explicit `signature_names` list or verify candidates first.

### Lumina

`lumina_pull` requires IDA's `ida_lumina` support and an enabled Lumina service/license path. It pulls names, prototypes and comments for all functions or a list of function targets and reports before/after changes.

It mutates the IDB and requires network access. Crowdsourced names and prototypes can be wrong; review them as hints, not ground truth. Its current change accounting compares names and prototypes, so a pull that changes only comments may be reported as unchanged.

### D-810

[D-810](https://gitlab.com/eshard/d810) is an external Hex-Rays microcode deobfuscation plugin. It is **not bundled** in this repository and has its own license (the upstream project states LGPL v3).

Install D-810 according to its documentation (`d810/` plus `D810.py` in an IDA plugins directory) and restart IDA. Z3 is recommended by D-810 and required by its Z3-based instruction rules:

```bash
"<path-to-IDA-python>" -m pip install z3-solver
```

Use `d810_status` first. It reports whether the package is found, whether a live state exists, whether optimizers are active, current rules/configuration and Python/Hex-Rays environment details.

`d810_run` differs from ordinary decompilation:

- loads a named/partial-name/indexed project configuration or the current one;
- decompiles before and after D-810 processing and returns both texts and rule-usage data;
- installs global decompiler hooks and clears decompiler cache;
- applies a per-function whitelist by default (`restrict_to_function=True`);
- leaves D-810 enabled by default (`keep_enabled=True`), affecting subsequent decompilations until stopped;
- can update D-810's selected configuration in `~/.d810/options.json` and uses D-810's configured log directory.

For a less persistent run:

```text
d810_run(
  address="0x140001000",
  configuration="default_instruction_only.json",
  restrict_to_function=True,
  keep_enabled=False
)
```

Restoration with `keep_enabled=False` is not perfect: if D-810 was already active before the call, current cleanup can still stop it. Prefer an explicit state check with `d810_status` when working alongside a D-810 session you configured manually.

## Example workflows

### Static function triage

A small manual loop with `load_pdb=False` avoids network symbol loading (replace the example addresses with ones from your database):

```text
check_connection()
function_profile(address="0x140001000")
get_xrefs_to(address="0x140001000")
resolve_dynamic_call(function_address="0x140001000")
```

`function_profile` combines decompilation, disassembly, callers/callees, stack variables, comments and basic structure metrics, so it is convenient once a function is identified. Use `ping` rather than repeated `get_metadata` calls when you only need liveness while IDA is analyzing.

### Resolve library code before reading pseudocode

`auto_resolve_library_code` accepts an explicit `signature_names` list of candidates reported by `list_signature_files`. Replace `vc64rtf` below with a signature that matches your target, or omit `signature_names` (pass `null` under strict schema validation) to use automatic selection:

```text
auto_resolve_library_code(
  include_extras=False,
  load_pdb=False,
  signature_names=["vc64rtf"]
)
```

### Inspect a decryptor with Unicorn

After installing `unicorn` into IDAPython:

```text
emulate_range(
  start_address="0x140001000",
  end_address="0x140001080",
  registers={"rcx": "0x200000"},
  memory_writes=[{"address": "0x200000", "bytes_hex": "..."}],
  capture_addresses=["0x200000"],
  capture_size=256,
  max_instructions=5000,
  timeout_us=2000000,
  skip_calls=True,
  capture_call_registers=False,
  extra_map=[{"address": "0x200000", "size": "0x1000", "permission": "rwx"}],
  auto_teb=False,
  auto_map_on_invalid=False,
  skip_call_retval=0
)
```

Replace `bytes_hex` with valid even-length hex. Passing `None` for optional arguments you do not need is also accepted by the RPC layer; strict clients may require the keys shown.

### Record and retrieve analysis notes

```text
kb_note(
  target="0x140001000",
  summary="Builds the request buffer in a stack struct before the network call",
  confidence="inferred",
  evidence="Decompiled loop writes four little-endian fields into [rbp-0x40]",
  detail="Length field is populated after the header fields; not confirmed at runtime.",
  tags=["network", "serialization"]
)

kb_query(
  target="0x140001000",
  tag=null,
  min_confidence=null,
  text=null,
  include_binary_notes=true,
  limit=20
)
```

`confidence` should be one of `guess`, `inferred`, `strong` or `verified`. Use `verified` only for conclusions supported by runtime observation or another equally direct check.

## Tool reference

All 77 RPC tools below also accept optional `instance_id`.

### Management and instance health

| Tool | Purpose | Notes |
| --- | --- | --- |
| `check_connection` | Probes the plugin registry and running IDA instances. | Use `instance_id` for one instance; default probe timeouts are bounded to avoid long UI-thread hangs. |
| `list_instances` | Lists live registered IDA instances. | `auth_token` values are redacted. |
| `set_default_instance` | Sets or clears the session-local default instance ID. | Affects only the current `server.py` process. |

### Core IDA inspection

| Tool | Purpose | Notes |
| --- | --- | --- |
| `ping` | Fast liveness check without entering the UI-thread sync wrapper. | Returns queue/UI state information where available. |
| `get_metadata` | Returns path, module, image base/size and hashes for the open IDB. | Waits on the IDA sync path. |
| `get_function_by_name` | Looks up a function by name. | Also checks demangled names where available. |
| `get_function_by_address` | Looks up the function containing an address. | Address string or numeric input. |
| `get_current_address` | Returns the address selected in the IDA UI. | Requires an active UI cursor. |
| `get_current_function` | Intended to return the function at the current cursor. | See Known limitations for empty-cursor behavior. |
| `convert_number` | Formats a numeric value in decimal, hex, bytes, ASCII and binary. | `size` is byte width and is required. |
| `list_functions` | Paginates functions in the IDB. | Returns `{data, next_offset}`. |
| `list_globals` | Paginates global names. | Use `list_globals_filter` to search. |
| `list_globals_filter` | Lists globals matching a substring or `/regex/`. | Requires `filter`; pass `""` for no filter. |
| `list_imports` | Paginates imported symbols with module names. | Returns `{data, next_offset}`. |
| `list_strings` | Paginates IDA string list entries. | Returns `{data, next_offset}`. |
| `list_strings_filter` | Lists strings matching a substring or `/regex/`. | Requires `filter`. |
| `list_local_types` | Lists local type names in the IDB. | Type metadata only. |
| `decompile_function` | Decompiles a function with Hex-Rays. | Uses write-level IDA sync because decompilation updates caches/types. |
| `disassemble_function` | Returns structured disassembly for a function. | Includes instructions and frame/argument metadata. |
| `get_xrefs_to` | Lists cross-references to an address. | Includes source function information where available. |
| `get_xrefs_to_field` | Lists cross-references to a named structure field. | Useful for tracking member accesses. |
| `get_callees` | Lists functions called by a function. | Call-graph traversal helper. |
| `get_callers` | Lists callers of a function. | Based on IDA code xrefs. |
| `get_entry_points` | Lists database entry points. | Uses IDA entry-point records. |

### IDB names, types and stack frames

| Tool | Purpose | Notes |
| --- | --- | --- |
| `set_comment` | Sets a comment at an address. | Updates disassembly/decompiler display and refreshes pseudocode view. |
| `rename_local_variable` | Renames a local variable in pseudocode. | Empty `new_name` requests a default name. |
| `rename_global_variable` | Renames a global variable. | Refreshes decompiler text. |
| `set_global_variable_type` | Applies a type to a global. | Modifies IDB type info. |
| `patch_address_assembles` | Assembles text instructions and patches IDB bytes. | `@unsafe`; attempts rollback of original bytes on write failure. |
| `get_global_variable_value_by_name` | Reads a typed global value by name. | Uses type/size information; preferred over raw scalar helpers. |
| `get_global_variable_value_at_address` | Reads a typed global value by address. | Falls back to item size/raw bytes in some cases. |
| `rename_function` | Renames a function. | Refreshes decompiler cache/view. |
| `set_function_prototype` | Parses and applies a C function prototype. | Failure reporting currently groups apply errors under a parse-error message. |
| `declare_c_type` | Creates or updates a local C type. | Parses C declarations into local types. |
| `set_local_variable_type` | Sets a local variable's type in pseudocode. | Uses the Hex-Rays user-lvar modifier path. |
| `get_stack_frame_variables` | Lists stack frame variables and offsets. | Includes size and type strings. |
| `get_defined_structures` | Lists defined structures. | Read-only summary. |
| `analyze_struct_detailed` | Returns detailed layout and fields for a structure. | Reports structure size, UDT status, member offsets/types and related type metadata. |
| `get_struct_at_address` | Interprets data at an address as a named structure. | Reads scalar values and member layout. |
| `get_struct_info_simple` | Returns basic structure layout. | Compact alternative to detailed analysis. |
| `search_structures` | Searches structure names by pattern. | Filter input is matched against type names. |
| `rename_stack_frame_variable` | Renames a stack frame member. | Modifies the function frame. |
| `create_stack_frame_variable` | Creates a typed stack variable at a frame offset. | Requires `function_address`, `offset`, `variable_name`, `type_name`. |
| `set_stack_frame_variable_type` | Changes a stack frame variable's type. | Modifies the frame layout type. |
| `delete_stack_frame_variable` | Deletes a named stack frame member. | Refuses special frame and argument members. |

### Reading database bytes and values

These read the IDB/database view, not a running process's memory.

| Tool | Purpose | Notes |
| --- | --- | --- |
| `read_memory_bytes` | Reads a range as spaced hex bytes. | Checks mapping at the range endpoints; see Known limitations for holes. |
| `data_read_byte` | Reads a 1-byte value at an address. | Low-level fallback when typed global helpers are not suitable. |
| `data_read_word` | Reads a 2-byte value. | Uses IDA wide-word access. |
| `data_read_dword` | Reads a 4-byte value. | Uses IDA wide-dword access. |
| `data_read_qword` | Reads an 8-byte value. | Uses IDA wide-qword access. |
| `data_read_string` | Reads a string at an address. | Returns an `"Error: ..."` string on some read failures instead of raising. |

### Function analysis, emulation and execution

| Tool | Purpose | Notes |
| --- | --- | --- |
| `function_profile` | Returns one combined function briefing. | Pseudocode, disassembly, xrefs, callers/callees, frame, comments and counts. |
| `execute_python` | Executes Python source inside IDA and captures stdout/stderr. | `@unsafe`; not a sandbox, best-effort timeout, supports `code` or `code_b64`. |
| `decompile_repair` | Attempts function-boundary repair and relaxed re-decompilation. | `@unsafe`; can create functions and reanalyze ranges in the IDB. |
| `resolve_dynamic_call` | Traces string arguments to dynamic loader/API resolution calls. | Surfaces `LoadLibrary`/`GetProcAddress`-style calls and hints hash-resolver patterns. |
| `emulate_range` | Runs an x86/x64 instruction range in Unicorn. | `@unsafe`; requires IDAPython `unicorn`; returns registers, memory captures and call sites. |
| `get_instance_info` | Returns the active plugin's registry entry. | `auth_token` is redacted. |

### Byte, immediate and string search

| Tool | Purpose | Notes |
| --- | --- | --- |
| `bin_search` | Searches byte patterns with `?` wildcards or literal text. | Enriches hits with segment/function/disassembly; supports `executable_only`. |
| `search_immediate` | Finds instructions carrying an immediate value. | `match_addresses` can restrict hits to selected addresses. |
| `list_segments` | Lists segments, permissions, bitness and address ranges. | Useful on mapped dumps before address-specific calls. |
| `get_bytes_at` | Returns raw hex, ASCII and UTF-16LE renderings for a range. | Reports mapping status for the requested range. |
| `strings_in_function` | Finds string literals referenced by a function. | Follows data references and address operands; supports minimum length and result cap. |
| `find_pattern_functions` | Finds functions containing a byte/text pattern. | Deduplicates matches by function. |

### FLIRT, Lumina and type input

| Tool | Purpose | Notes |
| --- | --- | --- |
| `list_signature_files` | Lists FLIRT `.sig` files visible to IDA and applied states. | Read-only; use before applying a specific signature. |
| `apply_signature` | Applies one FLIRT signature and waits for analysis. | Writes IDB names/types; inspect newly named samples. |
| `auto_resolve_library_code` | Applies toolchain-selected FLIRT sets and optionally loads PDB. | Writes IDB names/types; `load_pdb` defaults to `true`. |
| `lumina_pull` | Pulls names, prototypes and comments from Lumina. | Writes IDB metadata and uses network; needs Lumina support. |
| `load_type_library` | Loads an IDA `.til` type library. | With no name (pass `null` under strict schema), lists available libraries. |
| `parse_c_header` | Parses C declarations into local types. | Accepts `source`, `source_b64` or `file_path`; `source_b64` wins. Partial results persist on partial failure. |
| `apply_prototypes_bulk` | Applies a list of function prototypes and reports per-entry outcomes. | Writes IDB types; pass target addresses as `"0x..."` strings. |

### Persistent knowledge base

| Tool | Purpose | Notes |
| --- | --- | --- |
| `kb_note` | Adds or updates a fact with confidence and evidence. | Stored inside the IDB; matched by target and summary. |
| `kb_query` | Queries stored facts by target, tag, confidence and text. | Use before re-analyzing a previously documented function. |
| `kb_context` | Builds a briefing for a function and neighboring callers/callees. | Combines notes from surrounding call graph. |
| `kb_export` | Writes Markdown and a JSON sidecar for round-trip import. | Writes on the IDA host; can overwrite paths. |
| `kb_import` | Imports exported JSON via text or base64. | Writes KB entries; `json_b64` is recommended for larger documents. |
| `kb_stats` | Reports documentation coverage and a work queue. | Useful for prioritizing undocumented functions. |
| `kb_promote` | Changes an entry's confidence and records supporting evidence. | Keeps a history of previous levels/evidence in the entry. |

### Environment and D-810

| Tool | Purpose | Notes |
| --- | --- | --- |
| `env_check` | Diagnoses IDAPython, Hex-Rays, optional Python packages, plugins, `idapro` and Lumina. | Performs real package imports where safe; does not import `idapro` inside a live GUI process. |
| `d810_status` | Reports D-810 installation, state, active optimizers, project and rule details. | Read-only; use before `d810_run`. |
| `d810_run` | Runs D-810 on one function and returns before/after pseudocode. | `@unsafe`; changes global decompiler hooks/cache and defaults to leaving D-810 enabled. |

## Knowledge base

The knowledge base is deliberately stored in an IDB netnode rather than a separate global database. Notes therefore belong to the database they describe, and normal IDB save keeps them with the database.

### Confidence levels

| Level | Intended meaning |
| --- | --- |
| `guess` | Unproven hypothesis. |
| `inferred` | Reasoned from decompilation or call context, not confirmed dynamically. |
| `strong` | Supported by a hard signal such as library symbols, distinctive strings/constants or reliable arguments. |
| `verified` | Confirmed by execution, emulation or another direct observation. |

Local `verified` entries are protected from being replaced by weaker imported entries. `kb_promote` changes confidence while recording old levels and the new evidence.

### Rebase, export and import behavior

Local KB loads reconcile stored function addresses against the current image base. Imports use address first and recorded function name second.

Markdown is written to the exact `path` you pass (it does not append `.md` itself). The JSON sidecar is written beside it as `<stem>.json` when `path` ends in `.md`, otherwise as `<path>.json`.

The JSON includes module, SHA-256, image base and entries. Markdown is also returned inline when it fits `inline_limit`.

Important details:

- `kb_export` creates parent directories and opens target files with `w`. It can overwrite existing files and does not write atomically. Pass an intentional output path.
- The two files are written separately; an error on the second can leave a mismatched pair.
- `kb_import` accepts either the full export object or a bare list of entries.
- Import currently does **not** verify the payload's SHA-256 or apply its `imagebase` delta to imported addresses. Import into an IDB of the same binary, preferably at the same base, and verify target names. Do not import into an unrelated binary solely because addresses happen to resolve.
- `overwrite_policy` is `confidence` by default or `always`. Even with `always`, a local `verified` entry is not replaced by weaker evidence.

## Troubleshooting

### `No running IDA MCP instances found`

1. Confirm IDA Pro is open with a database loaded.
2. Toggle **Edit -> Plugins -> MCP** (or `Ctrl+Alt+M`). An enabled menu item/plugin load alone is not proof that the HTTP server is running.
3. Check IDA's output window for the listening port line.
4. Confirm the plugin and `server.py` use the same registry path, including any `IDA_PRO_MCP_REGISTRY` or `--registry-path` override.
5. Run `python server.py --install` and restart IDA if `mcp-plugin.py` was never installed there.

### `Instance id '...' not found`

An IDA process closed, restarted or a different registry is in use. Call `list_instances()` for current IDs. Instance IDs are derived from IDB paths (with collision suffixes where needed) and do not reliably stay the same for a newly opened unsaved/different database.

### Authentication error `-32097` or `No authentication token available`

An old plugin that predates per-session tokens may still be installed in IDA. Re-run `python server.py --install` using this checkout, then restart IDA. Toggling the plugin off and on generates a fresh token; `server.py` reads the registry again for requests.

For `--ida-rpc`, the registry is bypassed and there is no token lookup. Set `IDA_PRO_MCP_TOKEN` to the token published by that plugin instance, or use normal registry routing instead.

### Multiple IDA instances open

Calls without `instance_id` intentionally fail when several instances are live and no default is set. Use `list_instances`, pass `instance_id`, or call `set_default_instance` for the current MCP session.

### Plugin failed to load or `server.py` raised `ImportError` about running inside IDA

The whole package was placed inside an IDA `plugins` directory. IDA tried to import the client-side module inside its own process. Move the package outside `plugins` and leave only `mcp-plugin.py` there (a symlink or copy, as created by `--install`).

### `TOOL GENERATION FAILED` or many `SKIPPING tool` messages

`server.py` prints generator errors and skipped tools to **stderr**, not stdout. In stdio mode this is expected log behavior and avoids corrupting the MCP protocol stream.

Check:

- `mcp-plugin.py` is present next to `server.py`;
- `@jsonrpc` tools follow the contract in Development below;
- the external environment has `mcp>=1.16,<2`;
- `server_generated.py` errors were not caused by editing it manually.

Even if wrapper generation fails, `server.py` tries to keep the process alive for `--install`, `--uninstall` and `--config` repair commands. In that state only management tools work.

### `Unicorn engine not installed` or D-810/Z3 errors

You installed the package into the wrong Python. Tools inside `mcp-plugin.py` use **IDA's Python**, shown by `env_check` under `python.resolved_interpreter`. Run pip using that exact interpreter, then retry. Restarting IDA is recommended after changing native/extension packages.

### Calls hang or time out during heavy analysis

- `ping` avoids the UI thread; `get_metadata` and many analysis tools do not.
- `server.py` defaults to a 600-second HTTP read timeout. Set `IDA_PRO_MCP_HTTP_TIMEOUT` only if you need a shorter or longer budget.
- Large microcode, whole-database searches and decompilation of heavily virtualized functions can run synchronously for a long time. Prefer narrow address ranges, explicit result caps and smaller prototype/header batches.

### Static writes look wrong or unexpected

- `apply_signature`, `auto_resolve_library_code`, `lumina_pull` and `parse_c_header` mutate the IDB even if the result looks partial. Keep database backups.
- `get_current_function` calls `get_function` with its default error behavior when the cursor is not in a function, so it can raise instead of returning `None`.

## Development

### Regenerating wrappers

No separate build command is needed. Importing or running `server.py` reads `mcp-plugin.py`, builds an AST wrapper for every top-level `@jsonrpc` function, validates and executes the result, and writes `server_generated.py` if bytes changed.

Do not edit `server_generated.py` directly.

### Adding a plugin tool

A tool that works with the generator follows these rules:

- Define it at module top level as a synchronous `def`, not `async def`.
- Decorate it with `@jsonrpc` (normally also `@idaread` or `@idawrite` directly underneath).
- Add a description entry for the tool to `TOOL_DESCRIPTIONS` in `mcp-plugin.py`. If an entry is absent, the generator falls back to the tool name with underscores replaced by spaces.
- Annotate parameters either with a bare type name or with `Annotated[T, "description"]` using a literal description string.
- Give defaults only as literals (`None`, numbers, strings, booleans, etc.) that exist in the generated module.
- Do not use positional-only (`/`), keyword-only (`*`) parameters, `*args` or `**kwargs`.
- Do not use parameter names reserved by the wrapper generator, especially `instance_id`, `mcp`, `Field`, `make_jsonrpc_request`, `Annotated`, `Optional`, `T` and `self`.
- Custom structured return annotations should be `TypedDict` classes defined in `mcp-plugin.py` (inheritance and `typing.TypedDict` are recognized). Keep referenced type names within the generated module's prologue namespace.

Tools that violate a rule are skipped individually with a reason printed to stderr rather than aborting the entire tool list.

### Synchronization decorators

- `@idaread` runs through IDA's read sync mode.
- `@idawrite` runs through IDA's write sync mode and is required for persistent metadata changes and operations that mutate decompiler caches/types.
- `ping` intentionally uses neither so liveness checks still work while the UI thread is busy.

The threaded HTTP server can receive overlapping requests; keep slow pure-Python loops off unbounded paths and use the right IDA lock mode.

### `RPCRegistry` dispatch

The plugin's JSON-RPC layer converts parameters from their `get_type_hints` annotations, rejects unknown dict keys (apart from a small internal envelope set), fills `Optional[...]` values with `None` when omitted, and also accepts list positional params or JSON-encoded string params.

One consequence of `bool(value)` coercion: a string such as `"false"` passed for a `bool` parameter becomes `True` if it reaches Python `bool(...)`. Send real JSON booleans from clients.

### `@unsafe` and idalib

`@unsafe` adds the function name to `rpc_registry.unsafe`; it does not prevent `RPCRegistry.dispatch` from running the function. Only `idalib_server.py`'s direct SSE registration filters on that set. `server.py` and the JSON-RPC bridge expose methods regardless.

If you change safety policy, change both tool registration and the plugin's server-side dispatch policy. A decorator alone is metadata, not enforcement.

### Basic checks without touching live client configs

From the repository directory with the external dependencies installed:

```bash
python -m py_compile __init__.py __main__.py server.py idalib_server.py mcp-plugin.py
python server.py --config
```

Check stderr for skipped tools or generation failures. Do **not** run `--install` against a production MCP client merely as a smoke test; it edits real user configuration files.

There is currently no committed automated test suite or CI configuration in this checkout.

## Known limitations

These are current behaviors of this checkout. Where a practical workaround exists, it is included alongside the behavior.

| Area | Current limitation and practical workaround |
| --- | --- |
| Safety controls | GUI `server.py` exposes everything; `@unsafe` is not an approval boundary and `--unsafe` has no effect there. Use client-side approvals/allowlists. |
| `execute_python` | Not a sandbox. Trace timeouts can be bypassed or miss native calls; `BaseException` types such as `SystemExit` escape its inner handler, and global output/tracing hooks affect the process. |
| Address and immediate parsing | Pass `"0x..."` strings to `apply_prototypes_bulk` and `lumina_pull` (integer `4198400` is stringified and read as hex). Out-of-range `search_immediate` values can wrap to variant `0`. |
| Registry concurrency | `proc_start` is checked when present but never written, so PID-reuse checks are inert. Registry locks fall back to unlocked read-modify-write after a timeout. |
| Optional parameters | Some `Optional[...]` parameters still lack Python defaults and appear required in the MCP schema. Pass explicit `null` where the client schema requires a value. |
| Empty UI selection / ranges | `get_current_function` raises when the cursor is not in a function. `parse_address` does not reject negative values up front. |
| Raw byte reads | `data_read_*` does not call `is_loaded`; unmapped reads can return IDA filler. `read_memory_bytes` checks only endpoints, and `data_read_string` returns some failures as strings. |
| Decompiler locking | `function_profile` calls decompilation while marked `@idaread`. Avoid running heavy concurrent analysis beside it. |
| Prototype error text | A failure after parsing in `set_function_prototype` can still be reported as a parse failure. Inspect `get_function`/prototype state before blindly retrying. |
| C header diagnostics | Probe chunks are parsed separately from preceding non-prelude declarations and can report false dependency errors. `per_declaration` includes up to ~300 characters of input chunks; do not pass private non-header files. Successful parts are already written to the IDB. |
| Unicorn fidelity | CALL decode reads IDB instructions rather than modified emulator bytes; skipped 32-bit calls do not apply stdcall callee stack cleanup. Keep ranges and assumptions explicit. |
| D-810 behavior | `keep_enabled=False` cleanup can stop a session that was already active, and `d810_status` uses file presence as its primary installed signal. |
| `env_check` output | On-disk decompiler inventory checks `.dll` names, so Linux/macOS `decompilers_on_disk` can be empty even when `active_for_current_database` is true. Raw Lumina config/registry values appear in `evidence`; redact them before sharing logs. |
| KB export/import | Exports overwrite non-atomically and can leave mismatched pairs on partial failure. Imports do not check SHA-256 or image base. Export to dedicated paths and import into the same binary. |
| JSON and bool coercion | Invalid UTF-8 in an authenticated request body can close the connection without a JSON-RPC parse error. String booleans at the plugin dispatcher use Python `bool(value)` (`bool("false") == True`); send JSON booleans. |

## License and credits

This project derives from [mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp), created by Duncan Ogilvie. Upstream-derived code is distributed under the MIT license. See `LICENSE` for the repository license and copyright notices; the upstream notice is also reproduced below.

Credits:

- [Duncan Ogilvie (mrexodia)](https://github.com/mrexodia) and upstream contributors: original project and architecture.
- Willi Ballenthin: original IDAPython synchronization-decorator pattern referenced by the project, and idalib contributions upstream.
- [Model Context Protocol Python SDK](https://github.com/modelcontextprotocol/python-sdk): MCP server framework.
- External tools/services used optionally, under their own licenses: IDA Pro/Hex-Rays, Unicorn Engine, D-810 (upstream states LGPL v3), FLIRT and Lumina. None of those third-party programs are relicensed by this fork.

### Upstream MIT notice

<details>
<summary>MIT License and copyright notice for upstream-derived code</summary>

MIT License

Copyright (c) 2025 Duncan Ogilvie

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

</details>
