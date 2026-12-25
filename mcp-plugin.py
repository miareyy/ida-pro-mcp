import os
import sys

if sys.version_info < (3, 11):
    raise RuntimeError("Python 3.11 or higher is required for the MCP plugin")

import ast
import re
import json
import math
import time
import hmac
import struct
import secrets
import hashlib
import tempfile
import threading
import contextlib
import http.server
from urllib.parse import urlparse
from typing import (
    Any,
    Callable,
    get_type_hints,
    get_origin,
    get_args,
    TypedDict,
    Optional,
    Annotated,
    TypeVar,
    Generic,
    NotRequired,
    Union,
    overload,
    Literal,
)

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

TOOL_DESCRIPTIONS = {
    'ping': "Fast liveness check. Does NOT go through @idaread/@idawrite so it returns\n    instantly even when IDA's UI thread is busy with auto-analysis / decompilation.\n    Use this instead of get_metadata() to detect a hung UI thread vs a dead plugin.",
    'get_metadata': 'Get metadata about the current IDB',
    'get_function_by_name': 'Get a function by its name',
    'get_function_by_address': 'Get a function by its address',
    'get_current_address': 'Get the address currently selected by the user',
    'get_current_function': 'Get the function currently selected by the user',
    'convert_number': 'Convert a number (decimal, hexadecimal) to different representations',
    'list_functions': 'List all functions in the database (paginated)',
    'list_globals_filter': 'List matching globals in the database (paginated, filtered)',
    'list_globals': 'List all globals in the database (paginated)',
    'list_imports': ' List all imported symbols with their name and module (paginated) ',
    'list_strings_filter': 'List matching strings in the database (paginated, filtered)',
    'list_strings': 'List all strings in the database (paginated)',
    'list_local_types': 'List all Local types in the database',
    'decompile_function': 'Decompile a function at the given address',
    'disassemble_function': 'Get assembly code for a function (API-compatible with older IDA builds)',
    'get_xrefs_to': 'Get all cross references to the given address',
    'get_xrefs_to_field': 'Get all cross references to a named struct field (member)',
    'get_callees': 'Get all the functions called (callees) by the function at function_address',
    'get_callers': 'Get all callers of the given address',
    'get_entry_points': 'Get all entry points in the database',
    'set_comment': 'Set a comment for a given address in the function disassembly and pseudocode',
    'rename_local_variable': 'Rename a local variable in a function',
    'rename_global_variable': 'Rename a global variable',
    'set_global_variable_type': "Set a global variable's type",
    'patch_address_assembles': 'Assemble instructions and patch them over the bytes at the given address. All instructions are assembled first and the original bytes are restored if any write fails, so the database is never left half-patched. Modifies the IDB.',
    'get_global_variable_value_by_name': "\n    Read a global variable's value (if known at compile-time)\n\n    Prefer this function over the `data_read_*` functions.\n    ",
    'get_global_variable_value_at_address': "\n    Read a global variable's value by its address (if known at compile-time)\n\n    Prefer this function over the `data_read_*` functions.\n    ",
    'rename_function': 'Rename a function',
    'set_function_prototype': "Set a function's prototype",
    'declare_c_type': 'Create or update a local type from a C declaration',
    'set_local_variable_type': "Set a local variable's type",
    'get_stack_frame_variables': ' Retrieve the stack frame variables for a given function ',
    'get_defined_structures': ' Returns a list of all defined structures ',
    'analyze_struct_detailed': 'Detailed analysis of a structure with all fields',
    'get_struct_at_address': 'Get structure field values at a specific address',
    'get_struct_info_simple': 'Simple function to get basic structure information',
    'search_structures': 'Search for structures by name pattern',
    'rename_stack_frame_variable': ' Change the name of a stack variable for an IDA function ',
    'create_stack_frame_variable': ' For a given function, create a stack variable at an offset and with a specific type ',
    'set_stack_frame_variable_type': ' For a given disassembled function, set the type of a stack variable ',
    'delete_stack_frame_variable': ' Delete the named stack variable for a given function ',
    'read_memory_bytes': '\n    Read bytes at a given address.\n\n    Only use this function if `get_global_variable_at` and `get_global_variable_by_name`\n    both failed.\n    ',
    'data_read_byte': '\n    Read the 1 byte value at the specified address.\n\n    Only use this function if `get_global_variable_at` failed.\n    ',
    'data_read_word': '\n    Read the 2 byte value at the specified address as a WORD.\n\n    Only use this function if `get_global_variable_at` failed.\n    ',
    'data_read_dword': '\n    Read the 4 byte value at the specified address as a DWORD.\n\n    Only use this function if `get_global_variable_at` failed.\n    ',
    'data_read_qword': '\n    Read the 8 byte value at the specified address as a QWORD.\n\n    Only use this function if `get_global_variable_at` failed.\n    ',
    'data_read_string': '\n    Read the string at the specified address.\n\n    Only use this function if `get_global_variable_at` failed.\n    ',
    'function_profile': 'All-in-one function summary: decompile + disassembly + xrefs-in + callers + callees + stack frame + comments + entropy + loop/block count. Replaces ~7 separate calls.',
    'execute_python': 'Execute arbitrary Python code inside IDA. Captures stdout/stderr, soft-timeouts long runs. NOT A SANDBOX: the source checks block common escape vectors but are not a security boundary, and the timeout is best-effort (it cannot interrupt a long native IDA call). Treat this as running with full IDA privileges. TIP: for any code containing newlines, quotes, or backslashes, send it via `code_b64` (base64) — the plain `code` param is fragile in some MCP clients that double-escape JSON strings.',
    'decompile_repair': 'Attempt to repair a function whose decompilation fails: detect prologue, redefine boundaries, retry decompilation with relaxed flags. Modifies the IDB.',
    'resolve_dynamic_call': 'Trace LoadLibrary/GetProcAddress/GetModuleHandle call sites in a function and resolve their string arguments via backward def-use scanning. Surfaces hidden imports and flags hash-resolver patterns (ROR/CRC32 style).',
    'emulate_range': "Emulate a code range with Unicorn engine — string decryptors, packer stubs, VM handlers, anti-debug branches, anything you don't want to actually execute. Returns final register state + captured memory + executed instruction count + call sites encountered. x86/x64 only for now. Pass capture_call_registers=True to harvest string arguments at every call site (great for catching cout/printf/MessageBox arguments without running the program).",
    'get_instance_info': 'Return identifying info about this IDA instance (id, port, module, idb_path).',
    'bin_search': "Search the whole database (or a sub-range) for a byte pattern and return every hit already enriched with its segment, containing function, surrounding bytes and disassembly line — so no follow-up lookups are needed. Use this to hunt crypto constants, VM handler signatures, known function prologues or embedded magic values. Supports '?'/'??' wildcards, an optional literal-text mode, and an executable-segments-only filter. Returns {matches, total_matches, truncated, ...}; when truncated is true, total_matches tells you how many hits exist beyond the returned window.",
    'search_immediate': "Find every instruction whose operand carries a given immediate value, the equivalent of IDA's 'search for immediate'. Returns address, containing function and full disassembly for each hit, so magic constants (crypto round constants, VM opcode keys, hash seeds, sentinel values) can be located and attributed to functions in one call. The value is matched at 8/16/32/64-bit widths including two's-complement forms of negative inputs. Returns {matches, total_matches, truncated, ...}.",
    'list_segments': 'Enumerate every segment/section in the database with its name, class, start/end EA, size, r/w/x permissions, bitness and IDA segment type. Use this first on dumped, unpacked or manually mapped binaries to learn the real memory layout before searching, reading bytes or emulating — it reveals extra RWX regions, missing headers and unusual section names that indicate packing.',
    'get_bytes_at': 'Read raw bytes at an address and return them as spaced hex plus ASCII and UTF-16LE renderings, together with whether the range is actually mapped/loaded. Use this to inspect data blobs, embedded keys, tables, headers or shellcode without decompiling, and to verify an address is backed by real content before emulating or patching. If only part of the range is loaded the readable prefix is returned with mapped=false and readable_size set.',
    'strings_in_function': 'List every string literal referenced from inside a function, resolved by following data cross-references and address operands from each instruction. Returns each string with its data address, the instruction EAs that reference it, and the reference count. This is one of the highest-signal ways to understand an unknown function: error messages, format strings, registry paths, API names and file paths usually reveal its purpose without decompiling it.',
    'find_pattern_functions': 'Search for a byte pattern and return the deduplicated set of FUNCTIONS containing a match, instead of raw hit addresses. Use this to enumerate every VM handler sharing a common stub, every function built by the same obfuscator, or all call sites of an inlined routine — one row per function with its name, EA, size, hit count and the matching addresses inside it. Hits that fall outside any defined function are reported separately under unattributed_hits so nothing is silently lost.',
    'list_signature_files': 'List every FLIRT signature (.sig) file IDA can reach on this machine, and which\n    ones are already applied to the current database.\n\n    Use this before apply_signature to learn valid signature names. `state` is one of\n    not_applied / planned / being_applied / applied. `name` is the value to pass to\n    apply_signature. If a signature appears with path=null it is recorded in the IDB\n    but its file is no longer on disk.',
    'apply_signature': 'Apply one FLIRT signature file to the database, wait for auto-analysis to finish,\n    and report exactly how many functions were newly named as a result.\n\n    MUTATES THE IDB. Applying a signature cannot be undone from this tool. A signature\n    that matches nothing is not an error: the result will say newly_named_count=0, which\n    means the signature simply does not describe this binary — pick another one.\n\n    Read newly_named_sample to sanity-check that the resolved names look plausible for\n    this target before you trust the rest of the decompilation.',
    'auto_resolve_library_code': 'One-call preprocessing step: fingerprint the compiler/runtime, apply the matching\n    FLIRT signature sets, optionally pull PDB symbols, and report how many functions went\n    from an unnamed sub_XXXX to a real library name.\n\n    RUN THIS BEFORE READING ANY DECOMPILATION. Untangling CRT/STL/SDK code by hand from\n    decompiler output is the single largest source of wrong conclusions; resolving it up\n    front removes that failure mode.\n\n    MUTATES THE IDB (renames functions, may add types, may create functions). It reports\n    honestly: `signatures_failed` lists signatures IDA rejected, `pdb` reports whether\n    symbols were actually loaded, and per-signature `newly_named_count` is measured, not\n    assumed. If total_newly_named is 0 the tool achieved nothing and says so.',
    'lumina_pull': 'Pull function names, prototypes and comments from the Lumina server for the whole\n    database or for a specific set of functions, then report how many functions actually\n    changed.\n\n    MUTATES THE IDB. Requires a licensed IDA with Lumina enabled and network access to the\n    Lumina server; if Lumina is unavailable this raises an IDAError telling you so rather\n    than silently doing nothing.\n\n    Note: Lumina metadata is crowd-sourced and can be wrong or attacker-supplied for\n    obscure samples. Treat pulled names as strong hints, not ground truth.',
    'load_type_library': 'Load an IDA type library (.til) into the current database, or list type libraries\n    when called with no name.\n\n    Loading the right .til makes the decompiler print real Windows/POSIX SDK structures\n    and API prototypes instead of anonymous integers, so do this before analysing code\n    that calls platform APIs.\n\n    MUTATES THE IDB when til_name is given (attaches the library to the database). Listing\n    is read-only. Raises IDAError with the available names if the requested library does\n    not exist or IDA refuses it.',
    'parse_c_header': "Parse a blob of C declarations (structs, unions, enums, typedefs, function\n    prototypes) or a .h file into this database's local types.\n\n    This is how you inject a third-party SDK's headers so the decompiler shows real\n    argument types instead of a1/a2/a3. MUTATES THE IDB: every declaration that parses is\n    committed to the local type library immediately, so a partially-failing blob leaves\n    the successfully-parsed types in place — the result tells you exactly which ones.\n\n    Reporting: `errors` is IDA's own error count for the whole blob, `messages` are the\n    verbatim parser messages, and when there are errors a second per-declaration pass runs\n    to pinpoint which declarations failed. `types_added` lists local type names that did\n    not exist before this call.\n\n    Note: #include lines are resolved against IDA's configured include path, not against\n    the header's own directory. Flatten your headers, or predeclare the missing types.",
    'apply_prototypes_bulk': 'Apply many function prototypes in one call, reporting success or failure per entry.\n\n    Use this to commit a whole batch of recovered signatures at once instead of N separate\n    set_function_prototype calls. MUTATES THE IDB. Entries are applied independently: a bad\n    prototype in the middle does not abort the rest, and the result lists exactly which\n    entries were applied and which were not, with the reason.\n\n    Each prototype must be a complete C function declaration, e.g.\n    "void __fastcall Foo(struct Bar *ctx, unsigned int flags)". Types referenced by the\n    prototype must already exist — load them first with parse_c_header, declare_c_type or\n    load_type_library.',
    'kb_note': "Record a durable fact about a function (or about the binary as a whole) into the IDB-resident knowledge base.\n\n    Use this the moment you conclude anything about a function, so a later analysis session does not have to\n    re-derive it. Every fact is stored with an explicit confidence level and its supporting evidence - that\n    pairing is the entire point: it lets a future reader tell a proven claim from a hypothesis.\n\n    Upserts on (target + summary): re-noting the same summary for the same target updates the existing entry\n    rather than duplicating it. If the update lowers the confidence of an existing entry, the result carries a\n    loud 'warning' field - read it, because you have just replaced a stronger claim with a weaker one.\n\n    Use target='binary' for facts with no address, such as packer identification, unpack base, compiler,\n    calling convention conventions, or an overall architecture note.\n    ",
    'kb_query': "Retrieve what is already known before you start analyzing something.\n\n    Call this FIRST when you open a function - it is what stops you re-deriving knowledge that a previous\n    session already established, and it shows you which of the existing claims are proven versus guessed.\n    Every returned entry carries its confidence level and the evidence behind it; weigh them accordingly and\n    never promote a 'guess' to a fact in your own reasoning without re-checking it.\n\n    All filters are optional and combine with AND. With no filters at all this dumps the whole knowledge base\n    (subject to 'limit'). Entries whose function has since been renamed come back with a 'renamed' field\n    showing both the recorded and the current name.\n    ",
    'kb_context': "Assemble a full context briefing for one function in a single call: what is known about it, what is\n    known about every function that calls it, what is known about every function it calls, and every\n    binary-scope note.\n\n    This is the highest-value knowledge-base call. Analyzing a function in isolation is exactly how a\n    plausible-sounding guess gets invented; the neighborhood is where the constraints live - a caller that\n    passes a known key buffer, a callee already proven to be a CRC32. Call this before decompiling, then\n    record what you conclude with kb_note.\n\n    The 'unknown_neighbors' field lists adjacent functions with no knowledge entries at all - those are the\n    gaps that will force you to guess, so consider analyzing them first.\n    ",
    'kb_export': "Export the whole knowledge base as a FUNCTIONS.md style dictionary plus a JSON sidecar.\n\n    The markdown is for humans and for pasting into a fresh session; the JSON sidecar is the round-trip\n    format consumed by kb_import, so keep them together. Entries are sorted strongest confidence first, then\n    by address, and the header carries the binary metadata (module, SHA256, image base) so a reader can tell\n    which binary the dictionary describes.\n\n    If the markdown is small enough it is returned inline in 'markdown' so you can read it without a second\n    file-read round trip.\n    ",
    'kb_import': "Import knowledge-base entries from a previously exported JSON payload (see kb_export).\n\n    Use this to carry knowledge from another IDB of the same binary, from a teammate, or from an earlier\n    session whose findings were exported. Entries are matched to local functions by address first and by\n    recorded name second, so a rebased or renamed database still lands them correctly.\n\n    Safety rules that are always enforced: a locally 'verified' entry is never replaced by a weaker imported\n    one, and a malformed entry is rejected individually with a reason rather than aborting or corrupting the\n    store. The result reports every entry as accepted, merged, or rejected so you can see exactly what landed.\n    ",
    'kb_stats': "Coverage report that doubles as a work queue.\n\n    Tells you how much of the binary is actually documented: how many functions carry knowledge entries,\n    broken down by their strongest confidence level, how many are still completely unknown, and - the useful\n    part - which unknown functions are referenced by the most callers. A function called from thirty places\n    is worth understanding before one called from nowhere, because every caller you analyze afterwards will\n    otherwise force you to guess about it.\n\n    Work through 'top_unknown_functions' in order: kb_context it, analyze it, kb_note the result.\n    ",
    'kb_promote': "Change the confidence level of an existing entry, recording the previous level and the new evidence.\n\n    This is the closing move of the verification loop: you noted a hypothesis as 'guess', then emulated the\n    function or found the signature that confirms it, and now you raise it to 'verified' or 'strong'. Doing\n    it through this tool rather than re-noting keeps the audit trail - the entry's history shows what it used\n    to be and what changed your mind.\n\n    Demotion is allowed too, and is the right response when new information contradicts a stored claim; the\n    result flags it as a downgrade so the change is not silent.\n    ",
    'env_check': 'Self-diagnose this IDA + IDAPython environment BEFORE using tools that may not work.\n    Reports: IDA version/build, the exact Python interpreter IDAPython runs on, Hex-Rays\n    availability (verified by a real init_hexrays_plugin() call) plus which decompiler modules\n    exist on disk, whether unicorn / capstone / triton / z3 / pefile are importable (each is\n    genuinely imported - never assumed), whether idalib (`idapro`) is available for headless\n    use, which optional native plugins are present on disk, and whether Lumina is configured.\n    For every missing dependency it returns the exact pip command for THIS interpreter and\n    names the MCP tools that are currently non-functional because of the gap. Read-only.',
    'd810_status': 'Report the state of the D-810 Hex-Rays microcode deobfuscation plugin: whether its\n    package is installed, whether a D810State exists in this IDA session, whether its\n    instruction/block optimizers and Hex-Rays hook are actually installed (i.e. whether rules\n    will fire on the next decompilation), the loaded project configuration, every available\n    configuration, and the instruction/block rule sets that are currently active. Also reports\n    rule-hit statistics from the last decompilation. Read-only: does NOT enable D-810 -\n    use d810_run for that.',
    'd810_run': "Enable D-810 microcode deobfuscation with a chosen configuration and force a\n    re-decompilation of one function, returning the pseudocode BEFORE and AFTER so the\n    improvement is visible and verifiable, together with the rules that actually fired.\n\n    WARNING - THIS MUTATES DECOMPILER BEHAVIOUR GLOBALLY. It installs D-810's instruction\n    and block optimizers plus a Hex-Rays decompilation hook, and clears the cfunc cache, so\n    every subsequent decompilation in this IDA session (including other MCP tools such as\n    decompile_function) is affected until D-810 is stopped. It also writes the selected\n    configuration index to D-810's options.json (in ~/.d810). Pass keep_enabled=false to\n    revert afterwards.\n\n    If D-810 is not installed or cannot start, this raises a clear error naming the missing\n    piece - it never silently returns unchanged pseudocode as if it were deobfuscated.",
}

LOG_PREFIX = "[MCP - DC: themiarey]"

class JSONRPCError(Exception):
    def __init__(self, code: int, message: str, data: Any = None):
        self.code = code
        self.message = message
        self.data = data

def _is_optional_type(expected_type) -> bool:
    if expected_type is Any:
        return True
    origin = get_origin(expected_type)
    if origin is Union:
        return type(None) in get_args(expected_type)
    return False



_DISPATCH_ENVELOPE_KEYS = {"raw", "debug", "_meta", "jsonrpc", "instance_id"}

class RPCRegistry:
    def __init__(self):
        self.methods: dict[str, Callable] = {}
        self.unsafe: set[str] = set()

    def register(self, func: Callable) -> Callable:
        self.methods[func.__name__] = func
        return func

    def mark_unsafe(self, func: Callable) -> Callable:
        self.unsafe.add(func.__name__)
        return func

    @staticmethod
    def _coerce(value, expected_type, param_name):
        
        origin = get_origin(expected_type)
        if origin is Union:
            args = [a for a in get_args(expected_type) if a is not type(None)]
            if value is None:
                return None
            if len(args) == 1:
                expected_type = args[0]
            else:
                
                for variant in args:
                    try:
                        return RPCRegistry._coerce(value, variant, param_name)
                    except Exception:
                        continue
                raise JSONRPCError(-32602, f"Invalid type for parameter '{param_name}'")
            origin = get_origin(expected_type)
        
        if origin is not None:
            return value
        try:
            if not isinstance(value, expected_type):
                value = expected_type(value)
            return value
        except (ValueError, TypeError):
            type_name = getattr(expected_type, "__name__", str(expected_type))
            raise JSONRPCError(-32602, f"Invalid type for parameter '{param_name}': expected {type_name}")

    def dispatch(self, method: str, params: Any) -> Any:
        if method not in self.methods:
            raise JSONRPCError(-32601, f"Method '{method}' not found")

        func = self.methods[method]
        hints = get_type_hints(func)
        hints.pop("return", None)

        
        if isinstance(params, str):
            try:
                params = json.loads(params)
            except Exception:
                raise JSONRPCError(-32602, "Invalid params: string is not valid JSON")
        if isinstance(params, dict) and set(params.keys()) == {"raw"} and isinstance(params["raw"], str):
            try:
                params = json.loads(params["raw"])
            except Exception:
                raise JSONRPCError(-32602, "Invalid params: 'raw' envelope is not valid JSON")

        if isinstance(params, list):
            if len(params) > len(hints):
                raise JSONRPCError(-32602, f"Invalid params: expected at most {len(hints)} positional arguments, got {len(params)}")
            hint_items = list(hints.items())
            converted_params = []
            for i, (param_name, expected_type) in enumerate(hint_items):
                if i < len(params):
                    converted_params.append(self._coerce(params[i], expected_type, param_name))
                else:
                    
                    if _is_optional_type(expected_type):
                        converted_params.append(None)
                    else:
                        raise JSONRPCError(-32602, f"Invalid params: missing required argument '{param_name}'")
            return func(*converted_params)
        elif isinstance(params, dict):
            unknown = set(params.keys()) - set(hints.keys())
            
            
            
            
            extra = unknown - _DISPATCH_ENVELOPE_KEYS
            if extra:
                raise JSONRPCError(
                    -32602,
                    f"Invalid params: unknown parameter(s) {sorted(extra)} for '{method}'; "
                    f"expected {sorted(hints.keys())}",
                )
            for k in list(unknown):
                params.pop(k, None)
            converted_params = {}
            for param_name, expected_type in hints.items():
                if param_name in params:
                    converted_params[param_name] = self._coerce(params[param_name], expected_type, param_name)
                elif _is_optional_type(expected_type):
                    converted_params[param_name] = None
                else:
                    raise JSONRPCError(-32602, f"Invalid params: missing required argument '{param_name}'")
            return func(**converted_params)
        elif params is None:
            
            converted_params = {}
            for param_name, expected_type in hints.items():
                if not _is_optional_type(expected_type):
                    raise JSONRPCError(-32602, f"Invalid params: missing required argument '{param_name}'")
                converted_params[param_name] = None
            return func(**converted_params)
        else:
            raise JSONRPCError(-32600, "Invalid Request: params must be array, object, or JSON-string")

rpc_registry = RPCRegistry()

def jsonrpc(func: Callable) -> Callable:
    global rpc_registry
    return rpc_registry.register(func)

def unsafe(func: Callable) -> Callable:
    return rpc_registry.mark_unsafe(func)

_SURROGATE_RE = re.compile("[\ud800-\udfff]")

def _scrub_surrogates(obj):
    if isinstance(obj, str):
        return _SURROGATE_RE.sub("�", obj) if _SURROGATE_RE.search(obj) else obj
    if isinstance(obj, dict):
        return {_scrub_surrogates(k): _scrub_surrogates(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_surrogates(v) for v in obj]
    if isinstance(obj, tuple):
        return [_scrub_surrogates(v) for v in obj]
    return obj

def _token_matches(supplied: Any, expected: Any) -> bool:
    if not isinstance(expected, str) or not expected:
        return False
    if not isinstance(supplied, str):
        return False
    try:
        a = supplied.encode("utf-8", "surrogateescape")
        b = expected.encode("utf-8", "surrogateescape")
    except Exception:
        return False
    return hmac.compare_digest(a, b)

def _redact_entry(entry: dict) -> dict:
    out = dict(entry)
    if "auth_token" in out:
        out["auth_token"] = "<redacted>" if out["auth_token"] else None
    return out

class JSONRPCRequestHandler(http.server.BaseHTTPRequestHandler):
    def send_jsonrpc_error(self, code: int, message: str, id: Any = None):
        response = {
            "jsonrpc": "2.0",
            "error": {
                "code": code,
                "message": message
            }
        }
        if id is not None:
            response["id"] = id
        response_body = json.dumps(_scrub_surrogates(response)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_body)))
        self.end_headers()
        self.wfile.write(response_body)

    MAX_BODY = 64 * 1024 * 1024

    def _reject_method(self):
        body = b'{"jsonrpc": "2.0", "error": {"code": -32097, "message": "Only POST /mcp is supported"}}'
        self.send_response(405)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Allow", "POST")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    do_GET = _reject_method
    do_HEAD = _reject_method
    do_PUT = _reject_method
    do_DELETE = _reject_method
    do_PATCH = _reject_method
    do_OPTIONS = _reject_method

    def _deny(self, code: int, message: str):
        self.close_connection = True
        self.send_jsonrpc_error(code, message, None)

    def do_POST(self):
        global rpc_registry

        parsed_path = urlparse(self.path)
        if parsed_path.path != "/mcp":
            self.send_jsonrpc_error(-32098, "Invalid endpoint", None)
            return

        
        
        
        
        
        
        
        host_hdr = (self.headers.get("Host") or "").split(":")[0].strip("[]")
        if host_hdr not in ("127.0.0.1", "localhost", "::1", ""):
            self.send_jsonrpc_error(-32097, "Invalid Host header", None)
            return

        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self.send_jsonrpc_error(-32097, "Content-Type must be application/json", None)
            return

        
        
        
        
        
        
        expected_token = getattr(self.server, "auth_token", None) or getattr(
            rpc_registry, "auth_token", None)
        if not _token_matches(self.headers.get("X-IDA-MCP-Token") or "", expected_token):
            self.send_jsonrpc_error(-32097, "Unauthorized: bad or missing X-IDA-MCP-Token", None)
            return

        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            self._deny(-32700, "Parse error: invalid Content-Length")
            return
        if content_length <= 0:
            self._deny(-32700, "Parse error: missing request body")
            return
        if content_length > self.MAX_BODY:
            self._deny(-32700, f"Request body too large ({content_length} > {self.MAX_BODY})")
            return

        
        
        request_body = self.rfile.read(content_length)
        if len(request_body) != content_length:
            self._deny(-32700, "Parse error: truncated request body")
            return
        try:
            request = json.loads(request_body)
        except json.JSONDecodeError:
            self.send_jsonrpc_error(-32700, "Parse error: invalid JSON", None)
            return

        
        
        
        if not isinstance(request, dict):
            self.send_jsonrpc_error(-32600, "Invalid Request: expected a JSON object", None)
            return

        
        response: dict[str, Any] = {
            "jsonrpc": "2.0"
        }
        if request.get("id") is not None:
            response["id"] = request.get("id")

        try:
            
            if not isinstance(request, dict):
                raise JSONRPCError(-32600, "Invalid Request")
            if request.get("jsonrpc") != "2.0":
                raise JSONRPCError(-32600, "Invalid JSON-RPC version")
            if "method" not in request:
                raise JSONRPCError(-32600, "Method not specified")

            
            result = rpc_registry.dispatch(request["method"], request.get("params", []))
            response["result"] = result

        except JSONRPCError as e:
            response["error"] = {
                "code": e.code,
                "message": e.message
            }
            if e.data is not None:
                response["error"]["data"] = e.data
        except IDAError as e:
            response["error"] = {
                "code": -32000,
                "message": e.message,
            }
        except Exception as e:
            traceback.print_exc()
            response["error"] = {
                "code": -32603,
                "message": "Internal error (please report a bug)",
                "data": traceback.format_exc(),
            }

        try:
            response_body = json.dumps(_scrub_surrogates(response)).encode("utf-8")
        except Exception as e:
            traceback.print_exc()
            
            
            fallback: dict[str, Any] = {"jsonrpc": "2.0"}
            if "id" in response:
                fallback["id"] = response["id"]
            fallback["error"] = {
                "code": -32603,
                "message": "Internal error (please report a bug)",
                "data": traceback.format_exc(),
            }
            try:
                response_body = json.dumps(_scrub_surrogates(fallback)).encode("utf-8")
            except Exception:
                response_body = b'{"jsonrpc":"2.0","error":{"code":-32603,"message":"Internal error (unserializable response)"}}'

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_body)))
        self.end_headers()
        self.wfile.write(response_body)

    def log_message(self, format, *args):
        
        pass

class MCPHTTPServer(http.server.ThreadingHTTPServer):

    
    
    
    
    
    
    
    
    
    allow_reuse_address = False
    daemon_threads = True

    
    
    auth_token: Optional[str] = None

    def server_bind(self):
        if sys.platform == "win32":
            try:
                import socket as _socket
                self.socket.setsockopt(_socket.SOL_SOCKET, _socket.SO_EXCLUSIVEADDRUSE, 1)
            except (OSError, AttributeError):
                pass
        super().server_bind()






HEARTBEAT_INTERVAL = 30
STALE_TIMEOUT = 120

def _registry_dir() -> str:
    if sys.platform == "win32":
        base = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "ida-pro-mcp")
    else:
        base = os.path.join(os.path.expanduser("~"), ".ida-pro-mcp")
    os.makedirs(base, exist_ok=True)
    
    
    
    if sys.platform != "win32":
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
    return base

def _registry_path() -> str:
    
    
    
    
    
    override = os.environ.get("IDA_PRO_MCP_REGISTRY")
    if override:
        directory = os.path.dirname(override)
        if directory:
            try:
                os.makedirs(directory, exist_ok=True)
            except OSError:
                pass
        return override
    return os.path.join(_registry_dir(), "instances.json")

def _make_instance_id(idb_path: str, pid: int) -> str:
    seed = idb_path or f"pid:{pid}"
    digest = hashlib.sha256(seed.encode("utf-8", "surrogateescape")).digest()
    n = int.from_bytes(digest[:4], "big")
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    for _ in range(4):
        out = alphabet[n % 36] + out
        n //= 36
    return out

def _unique_instance_id(base: str, pid: int) -> str:
    try:
        path = _registry_path()
        with _registry_lock(path):
            taken = {e.get("id") for e in _prune_registry(_load_registry_raw(path))
                     if e.get("pid") != pid}
    except Exception:
        taken = set()
    if base not in taken:
        return base
    for suffix in "23456789abcdefghijklmnopqrstuvwxyz":
        cand = base[:3] + suffix
        if cand not in taken:
            return cand
    return base

def _process_start_time(pid: int) -> Optional[int]:
    if pid <= 0:
        return None
    try:
        if sys.platform == "win32":
            import ctypes
            import ctypes.wintypes
            k = ctypes.windll.kernel32
            h = k.OpenProcess(0x1000, False, pid)
            if not h:
                return None
            try:
                ft = (ctypes.wintypes.FILETIME * 4)()
                if not k.GetProcessTimes(h, ctypes.byref(ft[0]), ctypes.byref(ft[1]),
                                         ctypes.byref(ft[2]), ctypes.byref(ft[3])):
                    return None
                return (ft[0].dwHighDateTime << 32) | ft[0].dwLowDateTime
            finally:
                k.CloseHandle(h)
        else:
            with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
                fields = f.read().rsplit(")", 1)[-1].split()
            return int(fields[19])
    except Exception:
        return None

def _process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        if sys.platform == "win32":
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            ERROR_ACCESS_DENIED = 5
            h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not h:
                
                
                
                
                return ctypes.windll.kernel32.GetLastError() == ERROR_ACCESS_DENIED
            try:
                code = ctypes.c_ulong()
                ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
                return code.value == STILL_ACTIVE
            finally:
                ctypes.windll.kernel32.CloseHandle(h)
        else:
            os.kill(pid, 0)
            return True
    except (OSError, ProcessLookupError, PermissionError):
        return False

@contextlib.contextmanager
def _registry_lock(path: str):
    lock_path = path + ".lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if sys.platform == "win32":
            
            
            
            
            
            
            deadline = time.time() + 5.0
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.time() > deadline:
                        print(f"{LOG_PREFIX} registry lock timed out; proceeding without it")
                        break
                    time.sleep(0.05)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            if sys.platform == "win32":
                try:
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

def _load_registry_raw(path: str) -> list:
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []

def _save_registry_atomic(path: str, entries: list) -> None:
    directory = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".instances.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(entries, f, indent=2)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

def _prune_registry(entries: list) -> list:
    now = int(time.time())
    out = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        hb = e.get("last_heartbeat", 0)
        if not isinstance(hb, (int, float)):
            continue
        
        
        
        if int(hb) - now > STALE_TIMEOUT:
            continue
        if now - int(hb) > STALE_TIMEOUT:
            continue
        try:
            pid = int(e.get("pid", 0))
        except (TypeError, ValueError):
            continue
        if not _process_alive(pid):
            continue
        
        want = e.get("proc_start")
        if isinstance(want, int):
            have = _process_start_time(pid)
            if have is not None and have != want:
                continue
        out.append(e)
    return out

def registry_upsert(entry: dict) -> None:
    path = _registry_path()
    with _registry_lock(path):
        entries = _load_registry_raw(path)
        entries = [e for e in entries if e.get("id") != entry.get("id")]
        entries.append(entry)
        entries = _prune_registry(entries)
        _save_registry_atomic(path, entries)

def registry_remove(instance_id: str) -> None:
    path = _registry_path()
    with _registry_lock(path):
        entries = _load_registry_raw(path)
        entries = [e for e in entries if e.get("id") != instance_id]
        _save_registry_atomic(path, entries)

def registry_list() -> list:
    path = _registry_path()
    with _registry_lock(path):
        entries = _prune_registry(_load_registry_raw(path))
        _save_registry_atomic(path, entries)
        return entries


class Server:
    HOST = "127.0.0.1"
    PORT = 0  

    def __init__(self):
        self.server: Optional[MCPHTTPServer] = None
        self.server_thread: Optional[threading.Thread] = None
        self.heartbeat_thread: Optional[threading.Thread] = None
        self.heartbeat_stop = threading.Event()
        self.running = False
        self.instance_id: Optional[str] = None
        self.actual_port: Optional[int] = None
        self.started_at: Optional[int] = None
        self.auth_token: Optional[str] = None
        
        
        
        
        
        self._serving = threading.Event()
        
        
        self._state_lock = threading.Lock()
        
        
        self._cached: dict = {}

    def _capture_ida_metadata(self) -> dict:
        try:
            md5 = ida_nalt.retrieve_input_file_md5()
            md5_str = md5.hex() if md5 else ""
        except Exception:
            md5_str = ""
        return {
            "pid": os.getpid(),
            "idb_path": idaapi.get_input_file_path() or "",
            "module": idaapi.get_root_filename() or "",
            "md5": md5_str,
            "ida_version": idaapi.get_kernel_version(),
        }

    def _build_entry(self) -> dict:
        c = self._cached
        return {
            "id": self.instance_id,
            "pid": c.get("pid", os.getpid()),
            "host": Server.HOST,
            "port": self.actual_port,
            "idb_path": c.get("idb_path", ""),
            "module": c.get("module", ""),
            "md5": c.get("md5", ""),
            "started_at": self.started_at or int(time.time()),
            "last_heartbeat": int(time.time()),
            "ida_version": c.get("ida_version", ""),
            "auth_token": getattr(self, "auth_token", None),
        }

    def _heartbeat_loop(self):
        while not self.heartbeat_stop.is_set():
            try:
                
                
                
                
                if self.heartbeat_stop.is_set():
                    break
                registry_upsert(self._build_entry())
            except Exception as e:
                print(f"{LOG_PREFIX} heartbeat error: {e}")
            if self.heartbeat_stop.wait(HEARTBEAT_INTERVAL):
                break

    def start(self):
        if self.running:
            print(f"{LOG_PREFIX} Server is already running")
            return
        
        try:
            self._cached = self._capture_ida_metadata()
        except Exception as e:
            print(f"{LOG_PREFIX} failed to capture IDA metadata: {e}")
            self._cached = {"pid": os.getpid(), "idb_path": "", "module": "", "md5": "", "ida_version": ""}
        self.started_at = int(time.time())
        
        
        
        self.auth_token = secrets.token_hex(32)
        rpc_registry.auth_token = self.auth_token
        self.heartbeat_stop.clear()
        self.server_thread = threading.Thread(target=self._run_server, daemon=True)
        self.running = True
        self.server_thread.start()

    def stop(self):
        if not self.running:
            return
        self.running = False
        self.heartbeat_stop.set()
        
        
        
        if self.heartbeat_thread:
            self.heartbeat_thread.join(timeout=5)
        if self.instance_id:
            try:
                registry_remove(self.instance_id)
            except Exception as e:
                print(f"{LOG_PREFIX} registry remove error: {e}")
        if self.server:
            
            
            
            
            
            
            srv = self.server
            try:
                if self._serving.is_set():
                    t = threading.Thread(target=srv.shutdown, daemon=True)
                    t.start()
                    t.join(timeout=5)
                    if t.is_alive():
                        print(f"{LOG_PREFIX} shutdown() did not return within 5s; closing socket anyway")
            except Exception as e:
                print(f"{LOG_PREFIX} shutdown error: {e}")
            try:
                srv.server_close()
            except Exception:
                pass
        if self.server_thread:
            self.server_thread.join(timeout=5)
        self.server = None
        self.server_thread = None
        self.heartbeat_thread = None
        self.instance_id = None
        self.actual_port = None
        self._cached = {}
        print(f"{LOG_PREFIX} Server stopped")

    def _run_server(self):
        try:
            
            
            
            
            srv = MCPHTTPServer((Server.HOST, Server.PORT), JSONRPCRequestHandler)
            
            
            
            srv.auth_token = self.auth_token
            if not self.running:
                srv.server_close()
                return
            self.server = srv
            self.actual_port = self.server.server_address[1]
            _pid = self._cached.get("pid", os.getpid())
            
            
            
            
            self.instance_id = _unique_instance_id(
                _make_instance_id(self._cached.get("idb_path", ""), _pid),
                _pid,
            )
            try:
                registry_upsert(self._build_entry())
            except Exception as e:
                print(f"{LOG_PREFIX} initial registry write failed: {e}")
            self.heartbeat_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
            self.heartbeat_thread.start()
            module = self._cached.get("module") or "?"
            print(f"{LOG_PREFIX} {self.instance_id} listening on http://{Server.HOST}:{self.actual_port} ({module})")
            self._serving.set()
            try:
                self.server.serve_forever()
            finally:
                self._serving.clear()
        except OSError as e:
            if e.errno == 98 or e.errno == 10048:
                print(f"{LOG_PREFIX} Error: bind failed (address in use): {e}")
            else:
                print(f"{LOG_PREFIX} Server error: {e}")
            self.running = False
        except Exception as e:
            print(f"{LOG_PREFIX} Server error: {e}")
        finally:
            self.running = False




import logging
import queue
import traceback
import functools
from enum import IntEnum, IntFlag

import ida_hexrays
import ida_kernwin
import ida_funcs
import ida_gdl
import ida_lines
import ida_idaapi
import idc
import idaapi
import idautils
import ida_nalt
import ida_bytes
import ida_typeinf
import ida_xref
import ida_entry
import idautils
import ida_idd
import ida_dbg
import ida_name
import ida_ida
import ida_frame
import ida_range
import ida_auto
import ida_segment
import ida_diskio
import ida_loader

ida_major, ida_minor = map(int, idaapi.get_kernel_version().split("."))

class IDAError(Exception):
    def __init__(self, message: str):
        super().__init__(message)

    @property
    def message(self) -> str:
        return self.args[0]

class IDASyncError(Exception):
    pass




















logger = logging.getLogger(__name__)


class IDASafety(IntEnum):
    SAFE_NONE = ida_kernwin.MFF_FAST
    SAFE_READ = ida_kernwin.MFF_READ
    SAFE_WRITE = ida_kernwin.MFF_WRITE





_call_stack_tls = threading.local()

def _call_stack_get() -> list:
    stk = getattr(_call_stack_tls, "stack", None)
    if stk is None:
        stk = []
        _call_stack_tls.stack = stk
    return stk

def sync_wrapper(ff, safety_mode: IDASafety):
    if safety_mode not in [IDASafety.SAFE_READ, IDASafety.SAFE_WRITE]:
        error_str = 'Invalid safety mode {} over function {}'\
                .format(safety_mode, ff.__name__)
        logger.error(error_str)
        raise IDASyncError(error_str)

    res_container = queue.Queue()
    stk = _call_stack_get()
    if stk:
        
        raise IDASyncError(
            f"Call stack is not empty while calling the function {ff.__name__} from {stk[-1]}"
        )

    def runned():
        
        
        
        
        
        
        
        
        
        try:
            prev_batch = idc.batch(1)
        except Exception:
            prev_batch = None
        try:
            res_container.put(ff())
        except Exception as x:
            res_container.put(x)
        finally:
            if prev_batch is not None:
                try:
                    idc.batch(prev_batch)
                except Exception:
                    pass

    stk.append(ff.__name__)
    try:
        rc = idaapi.execute_sync(runned, safety_mode)
        
        
        
        try:
            res = res_container.get_nowait()
        except queue.Empty:
            raise IDAError(
                f"execute_sync did not run {ff.__name__} (rc={rc}); "
                "IDA is busy or shutting down"
            )
    finally:
        stk.pop()
    if isinstance(res, Exception):
        raise res
    return res

def idawrite(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        ff = functools.partial(f, *args, **kwargs)
        ff.__name__ = f.__name__ 
        return sync_wrapper(ff, idaapi.MFF_WRITE)
    return wrapper

def idaread(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        ff = functools.partial(f, *args, **kwargs)
        ff.__name__ = f.__name__ 
        return sync_wrapper(ff, idaapi.MFF_READ)
    return wrapper

@jsonrpc
def ping() -> dict:
    import os as _os
    return {
        "ok": True,
        "pid": _os.getpid(),
        "unix_time": int(time.time()),
        "ui_thread_busy": not _ui_thread_is_idle(),
    }

_ui_probe_lock = threading.Lock()
_ui_probe_pending = [False]
_ui_probe_flag = [False]

def _ui_probe_mark():
    _ui_probe_flag[0] = True
    _ui_probe_pending[0] = False
    return 0

def _ui_thread_is_idle() -> bool:
    with _ui_probe_lock:
        if _ui_probe_pending[0]:
            
            return False
        _ui_probe_flag[0] = False
        _ui_probe_pending[0] = True
        try:
            rc = idaapi.execute_sync(_ui_probe_mark, idaapi.MFF_NOWAIT)
        except Exception:
            _ui_probe_pending[0] = False
            return False
        if rc == -1:
            
            _ui_probe_pending[0] = False
            return False
    deadline = time.time() + 0.05
    while time.time() < deadline:
        if _ui_probe_flag[0]:
            return True
        time.sleep(0.005)
    return False

def _queue_ui_jumpto(ea: int) -> None:
    def _req():
        try:
            ida_kernwin.jumpto(ea)
        except Exception:
            pass
        return False  
    try:
        ida_kernwin.execute_ui_requests([_req])
    except Exception:
        pass

def is_window_active():
    
    
    
    
    
    try:
        from PyQt5.QtWidgets import QApplication
        app = QApplication.instance()
        if app is None:
            return False
        for widget in app.topLevelWidgets():
            if widget.isActiveWindow():
                return True
    except Exception:
        return False
    return False

class Metadata(TypedDict):
    path: str
    module: str
    base: str
    size: str
    md5: str
    sha256: str
    crc32: str
    filesize: str

def get_image_size() -> int:
    try:
        
        info = idaapi.get_inf_structure() 
        omin_ea = info.omin_ea
        omax_ea = info.omax_ea
    except AttributeError:
        import ida_ida
        omin_ea = ida_ida.inf_get_omin_ea()
        omax_ea = ida_ida.inf_get_omax_ea()
    
    image_size = omax_ea - omin_ea
    
    header = idautils.peutils_t().header()
    if header and header[:4] == b"PE\0\0":
        image_size = struct.unpack("<I", header[0x50:0x54])[0]
    return image_size

@jsonrpc
@idaread
def get_metadata() -> Metadata:
    
    
    def hash(f):
        try:
            return f().hex()
        except:
            return ""

    return Metadata(path=idaapi.get_input_file_path(),
                    module=idaapi.get_root_filename(),
                    base=hex(idaapi.get_imagebase()),
                    size=hex(get_image_size()),
                    md5=hash(ida_nalt.retrieve_input_file_md5),
                    sha256=hash(ida_nalt.retrieve_input_file_sha256),
                    crc32=hex(ida_nalt.retrieve_input_file_crc32()),
                    filesize=hex(ida_nalt.retrieve_input_file_size()))

def get_prototype(fn: ida_funcs.func_t) -> Optional[str]:
    try:
        prototype: ida_typeinf.tinfo_t = fn.get_prototype()
        if prototype is not None:
            return str(prototype)
        else:
            return None
    except AttributeError:
        try:
            return idc.get_type(fn.start_ea)
        except:
            tif = ida_typeinf.tinfo_t()
            if ida_nalt.get_tinfo(tif, fn.start_ea):
                return str(tif)
            return None
    except Exception as e:
        print(f"Error getting function prototype: {e}")
        return None

class Function(TypedDict):
    address: str
    name: str
    size: str

def parse_address(address: str | int) -> int:
    if isinstance(address, int):
        return address
    if not isinstance(address, str):
        raise IDAError(f"Failed to parse address: {address!r}")
    s = address.strip()
    if not s:
        raise IDAError("Failed to parse address: empty string")
    neg = s.startswith("-")
    body = s[1:] if neg else s
    try:
        if body[:2].lower() in ("0x", "0o", "0b"):
            ea = int(body, 0)
        else:
            ea = int(body, 16)
    except (ValueError, IndexError):
        raise IDAError(f"Failed to parse address: {address}")
    if neg:
        ea = -ea
    if ea == idaapi.BADADDR:
        raise IDAError(f"Invalid address: {address}")
    return ea

def _parse_signed_offset(text: str | int) -> int:
    if isinstance(text, int):
        return text
    s = str(text).strip()
    try:
        return int(s, 0)
    except ValueError:
        pass
    try:
        return int(s, 16)
    except ValueError:
        raise IDAError(f"Failed to parse offset: {text}")

@overload
def get_function(address: int, *, raise_error: Literal[True]) -> Function: ...

@overload
def get_function(address: int) -> Function: ...

@overload
def get_function(address: int, *, raise_error: Literal[False]) -> Optional[Function]: ...

def get_function(address, *, raise_error=True):
    fn = idaapi.get_func(address)
    if fn is None:
        if raise_error:
            raise IDAError(f"No function found at address {hex(address)}")
        return None

    try:
        name = fn.get_name()
    except AttributeError:
        name = ida_funcs.get_func_name(fn.start_ea)

    
    
    
    return Function(address=hex(fn.start_ea), name=name, size=hex(fn.end_ea - fn.start_ea))

DEMANGLED_TO_EA = {}




DEMANGLED_MAP_BUILT = [False]

def invalidate_demangled_map():
    DEMANGLED_TO_EA.clear()
    DEMANGLED_MAP_BUILT[0] = False

def create_demangled_to_ea_map():
    DEMANGLED_TO_EA.clear()
    DEMANGLED_MAP_BUILT[0] = True
    for ea in idautils.Functions():
        
        
        
        
        demangled = idaapi.demangle_name(
            idc.get_name(ea, 0), idaapi.MNG_NODEFINIT)
        if demangled:
            DEMANGLED_TO_EA[demangled] = ea

def get_type_by_name(type_name: str) -> ida_typeinf.tinfo_t:
    
    if type_name in ('int8', '__int8', 'int8_t', 'char', 'signed char'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT8)
    elif type_name in ('uint8', '__uint8', 'uint8_t', 'unsigned char', 'byte', 'BYTE'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT8)

    
    elif type_name in ('int16', '__int16', 'int16_t', 'short', 'short int', 'signed short', 'signed short int'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT16)
    elif type_name in ('uint16', '__uint16', 'uint16_t', 'unsigned short', 'unsigned short int', 'word', 'WORD'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT16)

    
    elif type_name in ('int32', '__int32', 'int32_t', 'int', 'signed int', 'long', 'long int', 'signed long', 'signed long int'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT32)
    elif type_name in ('uint32', '__uint32', 'uint32_t', 'unsigned int', 'unsigned long', 'unsigned long int', 'dword', 'DWORD'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32)

    
    elif type_name in ('int64', '__int64', 'int64_t', 'long long', 'long long int', 'signed long long', 'signed long long int'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT64)
    elif type_name in ('uint64', '__uint64', 'uint64_t', 'unsigned int64', 'unsigned long long', 'unsigned long long int', 'qword', 'QWORD'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT64)

    
    elif type_name in ('int128', '__int128', 'int128_t', '__int128_t'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_INT128)
    elif type_name in ('uint128', '__uint128', 'uint128_t', '__uint128_t', 'unsigned int128'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT128)

    
    elif type_name in ('float', ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_FLOAT)
    elif type_name in ('double', ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_DOUBLE)
    elif type_name in ('long double', 'ldouble'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_LDOUBLE)

    
    elif type_name in ('bool', '_Bool', 'boolean'):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_BOOL)

    
    elif type_name in ('void', ):
        return ida_typeinf.tinfo_t(ida_typeinf.BTF_VOID)

    
    tif = ida_typeinf.tinfo_t()
    if tif.get_named_type(None, type_name, ida_typeinf.BTF_STRUCT):
        return tif

    if tif.get_named_type(None, type_name, ida_typeinf.BTF_TYPEDEF):
        return tif

    if tif.get_named_type(None, type_name, ida_typeinf.BTF_ENUM):
        return tif

    if tif.get_named_type(None, type_name, ida_typeinf.BTF_UNION):
        return tif

    
    
    
    
    
    parsed = ida_typeinf.tinfo_t()
    try:
        ok = ida_typeinf.parse_decl(parsed, None, f"{type_name} x;", ida_typeinf.PT_SIL)
    except Exception:
        ok = None
    if ok and not parsed.empty():
        return parsed

    raise IDAError(f"Unable to retrieve {type_name} type info object")

@jsonrpc
@idaread
def get_function_by_name(
    name: Annotated[str, "Name of the function to get"]
) -> Function:
    function_address = idaapi.get_name_ea(idaapi.BADADDR, name)
    if function_address == idaapi.BADADDR:
        
        if not DEMANGLED_MAP_BUILT[0]:
            create_demangled_to_ea_map()
        
        if name in DEMANGLED_TO_EA:
            function_address = DEMANGLED_TO_EA[name]
        else:
            raise IDAError(f"No function found with name {name}")
    return get_function(function_address)

@jsonrpc
@idaread
def get_function_by_address(
    address: Annotated[str, "Address of the function to get"],
) -> Function:
    return get_function(parse_address(address))

@jsonrpc
@idaread
def get_current_address() -> str:
    return hex(idaapi.get_screen_ea())

@jsonrpc
@idaread
def get_current_function() -> Optional[Function]:
    return get_function(idaapi.get_screen_ea())

class ConvertedNumber(TypedDict):
    decimal: str
    hexadecimal: str
    bytes: str
    ascii: Optional[str]
    binary: str

@jsonrpc
def convert_number(
    text: Annotated[str, "Textual representation of the number to convert"],
    size: Annotated[Optional[int], "Size of the variable in bytes"],
) -> ConvertedNumber:
    try:
        value = int(text, 0)
    except ValueError:
        raise IDAError(f"Invalid number: {text}")

    
    if not size:
        size = 0
        n = abs(value)
        while n:
            size += 1
            n >>= 1
        size += 7
        size //= 8

    
    
    
    try:
        bytes = value.to_bytes(size, "little", signed=value < 0)
    except OverflowError:
        masked = value & ((1 << (size * 8)) - 1)
        if masked != value:
            raise IDAError(f"Number {text} is too big for {size} bytes")
        bytes = masked.to_bytes(size, "little", signed=False)

    
    ascii = ""
    for byte in bytes.rstrip(b"\x00"):
        if byte >= 32 and byte <= 126:
            ascii += chr(byte)
        else:
            ascii = None
            break

    return ConvertedNumber(
        decimal=str(value),
        hexadecimal=hex(value),
        bytes=bytes.hex(" "),
        ascii=ascii,
        binary=bin(value),
    )

T = TypeVar("T")

class Page(TypedDict, Generic[T]):
    data: list[T]
    next_offset: Optional[int]

def paginate(data: list[T], offset: int, count: int) -> Page[T]:
    
    
    
    
    total = len(data)
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        offset = 0
    try:
        count = int(count)
    except (TypeError, ValueError):
        count = 0
    if offset < 0:
        offset = 0
    if offset > total:
        offset = total
    if count <= 0:
        count = total - offset
    end = min(offset + count, total)
    return {
        "data": data[offset:end],
        "next_offset": end if end < total else None,
    }

def pattern_filter(data: list[T], pattern: str, key: str) -> list[T]:
    if not pattern:
        return data

    
    
    
    if len(pattern) >= 2 and pattern.startswith("/") and pattern.endswith("/"):
        try:
            rx = re.compile(pattern[1:-1], re.IGNORECASE)
        except re.error as e:
            raise IDAError(f"Invalid regex {pattern}: {e}")
        return [i for i in data if rx.search(str(i[key]))]

    def matches(item) -> bool:
        return pattern.lower() in str(item[key]).lower()
    return list(filter(matches, data))

@jsonrpc
@idaread
def list_functions(
    offset: Annotated[int, "Offset to start listing from (start at 0)"],
    count: Annotated[int, "Number of functions to list (100 is a good default, 0 means remainder)"],
) -> Page[Function]:
    functions = [get_function(address) for address in idautils.Functions()]
    return paginate(functions, offset, count)

class Global(TypedDict):
    address: str
    name: str

@jsonrpc
@idaread
def list_globals_filter(
    offset: Annotated[int, "Offset to start listing from (start at 0)"],
    count: Annotated[int, "Number of globals to list (100 is a good default, 0 means remainder)"],
    filter: Annotated[str, "Filter to apply to the list (required parameter, empty string for no filter). Case-insensitive contains or /regex/ syntax"],
) -> Page[Global]:
    globals: list[Global] = []
    for addr, name in idautils.Names():
        
        if not idaapi.get_func(addr):
            globals += [Global(address=hex(addr), name=name)]

    globals = pattern_filter(globals, filter, "name")
    return paginate(globals, offset, count)

@jsonrpc
def list_globals(
    offset: Annotated[int, "Offset to start listing from (start at 0)"],
    count: Annotated[int, "Number of globals to list (100 is a good default, 0 means remainder)"],
) -> Page[Global]:
    return list_globals_filter(offset, count, "")

class Import(TypedDict):
    address: str
    imported_name: str
    module: str

@jsonrpc
@idaread
def list_imports(
        offset: Annotated[int, "Offset to start listing from (start at 0)"],
        count: Annotated[int, "Number of imports to list (100 is a good default, 0 means remainder)"],
) -> Page[Import]:
    nimps = ida_nalt.get_import_module_qty()

    rv = []
    for i in range(nimps):
        module_name = ida_nalt.get_import_module_name(i)
        if not module_name:
            module_name = "<unnamed>"

        def imp_cb(ea, symbol_name, ordinal, acc):
            if not symbol_name:
                symbol_name = f"#{ordinal}"

            acc += [Import(address=hex(ea), imported_name=symbol_name, module=module_name)]

            return True

        def imp_cb_w_context(*args):
            
            
            if len(args) == 3:
                ea, symbol_name, ordinal = args
            elif len(args) == 4:
                _, ea, symbol_name, ordinal = args
            else:
                raise TypeError(f"Unexpected enum_import_names callback args: {len(args)}")
            return imp_cb(ea, symbol_name, ordinal, rv)

        ida_nalt.enum_import_names(i, imp_cb_w_context)

    return paginate(rv, offset, count)

class String(TypedDict):
    address: str
    length: int
    string: str

@jsonrpc
@idaread
def list_strings_filter(
    offset: Annotated[int, "Offset to start listing from (start at 0)"],
    count: Annotated[int, "Number of strings to list (100 is a good default, 0 means remainder)"],
    filter: Annotated[str, "Filter to apply to the list (required parameter, empty string for no filter). Case-insensitive contains or /regex/ syntax"],
) -> Page[String]:
    strings: list[String] = []
    for item in idautils.Strings():
        if item is None:
            continue
        
        
        
        
        string = None
        try:
            raw = ida_bytes.get_strlit_contents(item.ea, item.length, item.strtype)
            if raw is not None:
                string = raw.decode("utf-8", errors="replace")
        except Exception:
            string = None
        if string is None:
            try:
                string = str(item)
            except Exception:
                string = None
        if not string:
            string = "<undecodable>"
        strings += [
            String(address=hex(item.ea), length=item.length, string=string),
        ]
    strings = pattern_filter(strings, filter, "string")
    return paginate(strings, offset, count)

@jsonrpc
def list_strings(
    offset: Annotated[int, "Offset to start listing from (start at 0)"],
    count: Annotated[int, "Number of strings to list (100 is a good default, 0 means remainder)"],
) -> Page[String]:
    return list_strings_filter(offset, count, "")

@jsonrpc
@idaread
def list_local_types():
    locals = []
    idati = ida_typeinf.get_idati()
    type_count = ida_typeinf.get_ordinal_limit(idati)
    for ordinal in range(1, type_count):
        
        
        
        
        tif = ida_typeinf.tinfo_t()
        try:
            got = tif.get_numbered_type(idati, ordinal)
        except Exception as e:
            locals.append(f"\nType #{ordinal}: <failed to retrieve: {type(e).__name__}: {e}>")
            continue
        if not got:
            locals.append(f"\nType #{ordinal}: <failed to retrieve>")
            continue
        try:
            type_name = tif.get_type_name()
            if not type_name:
                type_name = f"<Anonymous Type #{ordinal}>"
            locals.append(f"\nType #{ordinal}: {type_name}")
            if tif.is_udt():
                c_decl_flags = (ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_SEMI | ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_METHODS | ida_typeinf.PRTYPE_OFFSETS)
                c_decl_output = tif._print(None, c_decl_flags)
                if c_decl_output:
                    locals.append(f"  C declaration:\n{c_decl_output}")
            else:
                simple_decl = tif._print(None, ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_SEMI)
                if simple_decl:
                    locals.append(f"  Simple declaration:\n{simple_decl}")
        except Exception as e:
            locals.append(f"  <failed to print: {type(e).__name__}: {e}>")
    return locals

def decompile_checked(address: int) -> ida_hexrays.cfunc_t:
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("Hex-Rays decompiler is not available")
    error = ida_hexrays.hexrays_failure_t()
    
    
    
    
    
    cfunc = ida_hexrays.decompile_func(address, error, ida_hexrays.DECOMP_NO_WAIT)
    if not cfunc:
        if error.code == ida_hexrays.MERR_LICENSE:
            raise IDAError("Decompiler license is not available. Use `disassemble_function` to get the assembly code instead.")

        message = f"Decompilation failed at {hex(address)}"
        if error.str:
            message += f": {error.str}"
        if error.errea != idaapi.BADADDR:
            message += f" (address: {hex(error.errea)})"
        raise IDAError(message)
    return cfunc 

@jsonrpc
@idawrite
def decompile_function(
    address: Annotated[str, "Address of the function to decompile"],
) -> str:
    
    
    
    
    start = parse_address(address)
    cfunc = decompile_checked(start)
    if is_window_active():
        ida_hexrays.open_pseudocode(start, ida_hexrays.OPF_REUSE)
    sv = cfunc.get_pseudocode()
    pseudocode = ""
    for i, sl in enumerate(sv):
        sl: ida_kernwin.simpleline_t
        item = ida_hexrays.ctree_item_t()
        addr = None if i > 0 else cfunc.entry_ea
        if cfunc.get_line_item(sl.line, 0, False, None, item, None): 
            dstr: str | None = item.dstr()
            if dstr:
                ds = dstr.split(": ")
                if len(ds) == 2:
                    try:
                        addr = int(ds[0], 16)
                    except ValueError:
                        pass
        line = ida_lines.tag_remove(sl.line)
        if len(pseudocode) > 0:
            pseudocode += "\n"
        
        
        if addr is None:
            pseudocode += f"/* line: {i} */ {line}"
        else:
            pseudocode += f"/* line: {i}, address: {hex(addr)} */ {line}"

    return pseudocode

class DisassemblyLine(TypedDict):
    segment: NotRequired[str]
    address: str
    label: NotRequired[str]
    instruction: str
    comments: NotRequired[list[str]]

class Argument(TypedDict):
    name: str
    type: str

class StackFrameVariable(TypedDict):
    name: str
    offset: str
    size: str
    type: str

class DisassemblyFunction(TypedDict):
    name: str
    start_ea: str
    return_type: NotRequired[str]
    arguments: NotRequired[list[Argument]]
    stack_frame: list[StackFrameVariable]
    lines: list[DisassemblyLine]

@jsonrpc
@idaread
def disassemble_function(
    start_address: Annotated[str, "Address of the function to disassemble"],
) -> DisassemblyFunction:
    start = parse_address(start_address)
    func = idaapi.get_func(start)
    if not func:
        raise IDAError(f"No function found at address {hex(start)}")
    if is_window_active():
        
        
        _queue_ui_jumpto(start)

    func_name: str = ida_funcs.get_func_name(func.start_ea) or "<unnamed>"

    lines: list[DisassemblyLine] = []
    for ea in idautils.FuncItems(func.start_ea):
        if ea == idaapi.BADADDR:
            continue

        seg = idaapi.getseg(ea)
        segment: str | None = idaapi.get_segm_name(seg) if seg else None

        label: str | None = idc.get_name(ea, 0)
        if not label or (label == func_name and ea == func.start_ea):
            label = None

        comments: list[str] = []
        c: str | None = idaapi.get_cmt(ea, False)
        if c:
            comments.append(c)
        c = idaapi.get_cmt(ea, True)
        if c:
            comments.append(c)

        mnem: str = idc.print_insn_mnem(ea) or ""
        ops: list[str] = []
        for n in range(8):
            if idc.get_operand_type(ea, n) == idaapi.o_void:
                break
            ops.append(idc.print_operand(ea, n) or "")
        instruction = f"{mnem} {', '.join(ops)}".rstrip()

        line: DisassemblyLine = {
            "address": hex(ea),
            "instruction": instruction
        }
        if segment:
            line["segment"] = segment
        if label:
            line["label"] = label
        if comments:
            line["comments"] = comments
        lines.append(line)

    
    rettype = None
    args: Optional[list[Argument]] = None
    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, func.start_ea) and tif.is_func():
        ftd = ida_typeinf.func_type_data_t()
        if tif.get_func_details(ftd):
            rettype = str(ftd.rettype)
            args = [Argument(name=(a.name or f"arg{i}"), type=str(a.type))
                    for i, a in enumerate(ftd)]

    out: DisassemblyFunction = {
        "name": func_name,
        "start_ea": hex(func.start_ea),
        "stack_frame": get_stack_frame_variables_internal(func.start_ea, False),
        "lines": lines,
    }
    if rettype:
        out["return_type"] = rettype
    if args is not None:
        out["arguments"] = args
    return out

class Xref(TypedDict):
    address: str
    type: str
    function: Optional[Function]

@jsonrpc
@idaread
def get_xrefs_to(
    address: Annotated[str, "Address to get cross references to"],
) -> list[Xref]:
    xrefs = []
    xref: ida_xref.xrefblk_t
    for xref in idautils.XrefsTo(parse_address(address)): 
        xrefs += [
            Xref(address=hex(xref.frm),
                 type="code" if xref.iscode else "data",
                 function=get_function(xref.frm, raise_error=False))
        ]
    return xrefs

@jsonrpc
@idaread
def get_xrefs_to_field(
    struct_name: Annotated[str, "Name of the struct (type) containing the field"],
    field_name: Annotated[str, "Name of the field (member) to get xrefs to"],
) -> list[Xref]:

    
    til = ida_typeinf.get_idati()
    if not til:
        raise IDAError("Failed to retrieve type library.")

    
    tif = ida_typeinf.tinfo_t()
    
    
    
    if not tif.get_named_type(til, struct_name, ida_typeinf.BTF_STRUCT, True, False):
        raise IDAError(f"Structure '{struct_name}' not found")

    
    idx = ida_typeinf.get_udm_by_fullname(None, struct_name + '.' + field_name) 
    if idx == -1:
        raise IDAError(f"Field '{field_name}' not found in structure '{struct_name}'")

    
    tid = tif.get_udm_tid(idx)
    if tid == ida_idaapi.BADADDR:
        raise IDAError(f"Unable to get tid for structure '{struct_name}' and field '{field_name}'.")

    
    xrefs = []
    xref: ida_xref.xrefblk_t
    for xref in idautils.XrefsTo(tid): 
        xrefs += [
            Xref(address=hex(xref.frm),
                 type="code" if xref.iscode else "data",
                 function=get_function(xref.frm, raise_error=False))
        ]
    return xrefs

def _insn_is_call(insn) -> bool:
    try:
        return bool(insn.get_canon_feature() & idaapi.CF_CALL)
    except Exception:
        return insn.itype in (idaapi.NN_call, idaapi.NN_callfi, idaapi.NN_callni)

@jsonrpc
@idaread
def get_callees(
    function_address: Annotated[str, "Address of the function to get callee functions"],
) -> list[dict[str, str]]:
    func_start = parse_address(function_address)
    func = idaapi.get_func(func_start)
    if not func:
        raise IDAError(f"No function found containing address {function_address}")
    callees: list[dict[str, str]] = []
    
    
    for current_ea in idautils.FuncItems(func.start_ea):
        insn = idaapi.insn_t()
        idaapi.decode_insn(insn, current_ea)
        if _insn_is_call(insn):
            target = idc.get_operand_value(current_ea, 0)
            target_type = idc.get_operand_type(current_ea, 0)
            
            if target_type in [idaapi.o_mem, idaapi.o_near, idaapi.o_far]:
                
                
                func_type = (
                    "internal" if idaapi.get_func(target) is not None else "external"
                )
                func_name = idc.get_name(target)
                if func_name is not None:
                    callees.append(
                        {"address": hex(target), "name": func_name, "type": func_type}
                    )

    
    unique_callee_tuples = {tuple(callee.items()) for callee in callees}
    unique_callees = [dict(callee) for callee in unique_callee_tuples]
    return unique_callees  

@jsonrpc
@idaread
def get_callers(
    function_address: Annotated[str, "Address of the function to get callers"],
) -> list[Function]:
    callers = {}
    for caller_address in idautils.CodeRefsTo(parse_address(function_address), 0):
        
        func = get_function(caller_address, raise_error=False)
        if not func:
            continue
        
        insn = idaapi.insn_t()
        idaapi.decode_insn(insn, caller_address)
        
        if not _insn_is_call(insn):
            continue
        
        callers[func["address"]] = func

    return list(callers.values())

@jsonrpc
@idaread
def get_entry_points() -> list[Function]:
    result = []
    for i in range(ida_entry.get_entry_qty()):
        ordinal = ida_entry.get_entry_ordinal(i)
        address = ida_entry.get_entry(ordinal)
        if address == idaapi.BADADDR:
            continue
        func = get_function(address, raise_error=False)
        if func is not None:
            result.append(func)
            continue
        
        
        
        try:
            ename = ida_entry.get_entry_name(ordinal)
        except Exception:
            ename = None
        if not ename:
            ename = idc.get_name(address) or f"entry_{ordinal}"
        result.append(Function(address=hex(address), name=ename, size="0x0"))
    return result

@jsonrpc
@idawrite
def set_comment(
    address: Annotated[str, "Address in the function to set the comment for"],
    comment: Annotated[str, "Comment text"],
):
    ea = parse_address(address)

    if not idaapi.set_cmt(ea, comment, False):
        raise IDAError(f"Failed to set disassembly comment at {hex(ea)}")

    if not ida_hexrays.init_hexrays_plugin():
        return

    
    
    try:
        cfunc = decompile_checked(ea)
    except IDAError:
        
        return

    
    if ea == cfunc.entry_ea:
        idc.set_func_cmt(ea, comment, True)
        cfunc.refresh_func_ctext()
        return

    eamap = cfunc.get_eamap()
    if ea not in eamap:
        print(f"Failed to set decompiler comment at {hex(ea)}")
        return
    nearest_ea = eamap[ea][0].ea

    
    if cfunc.has_orphan_cmts():
        cfunc.del_orphan_cmts()
        cfunc.save_user_cmts()

    
    tl = idaapi.treeloc_t()
    tl.ea = nearest_ea
    for itp in range(idaapi.ITP_SEMI, idaapi.ITP_COLON):
        tl.itp = itp
        cfunc.set_user_cmt(tl, comment)
        cfunc.save_user_cmts()
        cfunc.refresh_func_ctext()
        if not cfunc.has_orphan_cmts():
            return
        cfunc.del_orphan_cmts()
        cfunc.save_user_cmts()
    print(f"Failed to set decompiler comment at {hex(ea)}")

def refresh_decompiler_widget():
    widget = ida_kernwin.get_current_widget()
    if widget is not None:
        vu = ida_hexrays.get_widget_vdui(widget)
        if vu is not None:
            vu.refresh_ctext()

def refresh_decompiler_ctext(function_address: int):
    error = ida_hexrays.hexrays_failure_t()
    cfunc: ida_hexrays.cfunc_t = ida_hexrays.decompile_func(function_address, error, ida_hexrays.DECOMP_NO_WAIT)
    if cfunc:
        cfunc.refresh_func_ctext()

@jsonrpc
@idawrite
def rename_local_variable(
    function_address: Annotated[str, "Address of the function containing the variable"],
    old_name: Annotated[str, "Current name of the variable"],
    new_name: Annotated[str, "New name for the variable (empty for a default name)"],
):
    func = idaapi.get_func(parse_address(function_address))
    if not func:
        raise IDAError(f"No function found at address {function_address}")
    if not ida_hexrays.rename_lvar(func.start_ea, old_name, new_name):
        raise IDAError(f"Failed to rename local variable {old_name} in function {hex(func.start_ea)}")
    refresh_decompiler_ctext(func.start_ea)

@jsonrpc
@idawrite
def rename_global_variable(
    old_name: Annotated[str, "Current name of the global variable"],
    new_name: Annotated[str, "New name for the global variable (empty for a default name)"],
):
    ea = idaapi.get_name_ea(idaapi.BADADDR, old_name)
    if not idaapi.set_name(ea, new_name):
        raise IDAError(f"Failed to rename global variable {old_name} to {new_name}")
    invalidate_demangled_map()
    refresh_decompiler_ctext(ea)

@jsonrpc
@idawrite
def set_global_variable_type(
    variable_name: Annotated[str, "Name of the global variable"],
    new_type: Annotated[str, "New type for the variable"],
):
    ea = idaapi.get_name_ea(idaapi.BADADDR, variable_name)
    if ea == idaapi.BADADDR:
        raise IDAError(f"Global variable {variable_name} not found")
    tif = get_type_by_name(new_type)
    if not tif:
        raise IDAError(f"Parsed declaration is not a variable type")
    if not ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.PT_SIL):
        raise IDAError(f"Failed to apply type")

def patch_address_assemble(
    ea: int,
    assemble: str,
) -> int:
    (check_assemble, bytes_to_patch) = idautils.Assemble(ea, assemble)
    if check_assemble == False:
        raise IDAError(f"Failed to assemble instruction: {assemble}")
    try:
        ida_bytes.patch_bytes(ea, bytes_to_patch)
    except:
        raise IDAError(f"Failed to patch bytes at address {hex(ea)}")

    return len(bytes_to_patch)

@jsonrpc
@unsafe
@idawrite
def patch_address_assembles(
    address: Annotated[str, "Starting Address to apply patch"],
    instructions: Annotated[str, "Assembly instructions separated by ';'"],
) -> str:
    ea = parse_address(address)
    
    
    assembles = [a.strip() for a in instructions.split(";") if a.strip()]
    if not assembles:
        raise IDAError("No instructions to assemble")

    
    
    
    plan: list = []
    cur = ea
    for text in assembles:
        try:
            ok, encoded = idautils.Assemble(cur, text)
        except Exception as e:
            raise IDAError(f"Failed to assemble '{text}' at {hex(cur)}: {e}")
        if not ok or not encoded:
            raise IDAError(f"Failed to assemble instruction: {text} (at {hex(cur)})")
        plan.append((cur, bytes(encoded)))
        cur += len(encoded)

    total = cur - ea
    original = ida_bytes.get_bytes(ea, total)
    if original is None or len(original) != total:
        raise IDAError(f"Cannot patch {hex(ea)}..{hex(cur)}: range is not fully loaded")

    
    written = 0
    try:
        for pea, encoded in plan:
            ida_bytes.patch_bytes(pea, encoded)
            written += len(encoded)
    except Exception as e:
        try:
            ida_bytes.patch_bytes(ea, original)
        except Exception as re_:
            raise IDAError(
                f"Patch failed at +{written} ({e}) AND rollback failed ({re_}); "
                f"bytes {hex(ea)}..{hex(cur)} may be inconsistent")
        raise IDAError(f"Failed to patch bytes at address {hex(ea)}: {e} (rolled back)")

    return f"Patched {len(assembles)} instructions ({total} bytes) at {hex(ea)}"

@jsonrpc
@idaread
def get_global_variable_value_by_name(variable_name: Annotated[str, "Name of the global variable"]) -> str:
    ea = idaapi.get_name_ea(idaapi.BADADDR, variable_name)
    if ea == idaapi.BADADDR:
        raise IDAError(f"Global variable {variable_name} not found")

    return get_global_variable_value_internal(ea)

@jsonrpc
@idaread
def get_global_variable_value_at_address(address: Annotated[str, "Address of the global variable"]) -> str:
    ea = parse_address(address)
    return get_global_variable_value_internal(ea)

def get_global_variable_value_internal(ea: int) -> str:
     
     
     
     if not ida_bytes.is_loaded(ea):
         raise IDAError(f"Address {ea:#x} is not mapped in this database")
     
     tif = ida_typeinf.tinfo_t()
     if not ida_nalt.get_tinfo(tif, ea):
         
         if not ida_bytes.has_any_name(ea):
             raise IDAError(f"Failed to get type information for variable at {ea:#x}")

         size = ida_bytes.get_item_size(ea)
         if size == 0:
             raise IDAError(f"Failed to get type information for variable at {ea:#x}")
     else:
         
         size = tif.get_size()

     
     if size == 0 and tif.is_array() and tif.get_array_element().is_decl_char():
         return_string = idaapi.get_strlit_contents(ea, -1, 0).decode("utf-8").strip()
         return f"\"{return_string}\""
     elif size == 1:
         return hex(ida_bytes.get_byte(ea))
     elif size == 2:
         return hex(ida_bytes.get_word(ea))
     elif size == 4:
         return hex(ida_bytes.get_dword(ea))
     elif size == 8:
         return hex(ida_bytes.get_qword(ea))
     else:
         
         raw = ida_bytes.get_bytes(ea, size)
         if raw is None:
             raise IDAError(f"Range {ea:#x}..{ea + size:#x} is not fully mapped")
         return ' '.join(f'{x:#04x}' for x in raw)

@jsonrpc
@idawrite
def rename_function(
    function_address: Annotated[str, "Address of the function to rename"],
    new_name: Annotated[str, "New name for the function (empty for a default name)"],
):
    func = idaapi.get_func(parse_address(function_address))
    if not func:
        raise IDAError(f"No function found at address {function_address}")
    if not idaapi.set_name(func.start_ea, new_name):
        raise IDAError(f"Failed to rename function {hex(func.start_ea)} to {new_name}")
    invalidate_demangled_map()
    refresh_decompiler_ctext(func.start_ea)

@jsonrpc
@idawrite
def set_function_prototype(
    function_address: Annotated[str, "Address of the function"],
    prototype: Annotated[str, "New function prototype"],
):
    func = idaapi.get_func(parse_address(function_address))
    if not func:
        raise IDAError(f"No function found at address {function_address}")
    try:
        tif = ida_typeinf.tinfo_t(prototype, None, ida_typeinf.PT_SIL)
        if not tif.is_func():
            raise IDAError(f"Parsed declaration is not a function type")
        if not ida_typeinf.apply_tinfo(func.start_ea, tif, ida_typeinf.PT_SIL):
            raise IDAError(f"Failed to apply type")
        refresh_decompiler_ctext(func.start_ea)
    except Exception as e:
        raise IDAError(f"Failed to parse prototype string: {prototype}")

class my_modifier_t(ida_hexrays.user_lvar_modifier_t):
    def __init__(self, var_name: str, new_type: ida_typeinf.tinfo_t):
        ida_hexrays.user_lvar_modifier_t.__init__(self)
        self.var_name = var_name
        self.new_type = new_type

    def modify_lvars(self, lvinf):
        for lvar_saved in lvinf.lvvec:
            lvar_saved: ida_hexrays.lvar_saved_info_t
            if lvar_saved.name == self.var_name:
                lvar_saved.type = self.new_type
                return True
        return False


def parse_decls_ctypes(decls: str, hti_flags: int) -> tuple[int, list[str]]:
    if sys.platform == "win32":
        import ctypes

        assert isinstance(decls, str), "decls must be a string"
        assert isinstance(hti_flags, int), "hti_flags must be an int"
        c_decls = decls.encode("utf-8")
        c_til = None
        ida_dll = ctypes.CDLL("ida")
        ida_dll.parse_decls.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        ida_dll.parse_decls.restype = ctypes.c_int

        messages: list[str] = []

        @ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p)
        def magic_printer(fmt: bytes, arg1: bytes):
            if fmt.count(b"%") == 1 and b"%s" in fmt:
                formatted = fmt.replace(b"%s", arg1)
                messages.append(formatted.decode("utf-8"))
                return len(formatted) + 1
            else:
                messages.append(f"unsupported magic_printer fmt: {repr(fmt)}")
                return 0

        errors = ida_dll.parse_decls(c_til, c_decls, magic_printer, hti_flags)
    else:
        
        
        errors = ida_typeinf.parse_decls(None, decls, False, hti_flags)
        messages = []
    return errors, messages

@jsonrpc
@idawrite
def declare_c_type(
    c_declaration: Annotated[str, "C declaration of the type. Examples include: typedef int foo_t; struct bar { int a; bool b; };"],
):
    
    
    
    
    
    
    flags = ida_typeinf.HTI_DCL
    errors, messages = parse_decls_ctypes(c_declaration, flags)

    pretty_messages = "\n".join(messages)
    if errors > 0:
        raise IDAError(f"Failed to parse type:\n{c_declaration}\n\nErrors:\n{pretty_messages}")
    return f"success\n\nInfo:\n{pretty_messages}"

@jsonrpc
@idawrite
def set_local_variable_type(
    function_address: Annotated[str, "Address of the decompiled function containing the variable"],
    variable_name: Annotated[str, "Name of the variable"],
    new_type: Annotated[str, "New type for the variable"],
):
    try:
        
        new_tif = ida_typeinf.tinfo_t(new_type, None, ida_typeinf.PT_SIL)
    except Exception:
        try:
            new_tif = ida_typeinf.tinfo_t()
            
            ida_typeinf.parse_decl(new_tif, None, new_type + ";", ida_typeinf.PT_SIL) 
        except Exception:
            raise IDAError(f"Failed to parse type: {new_type}")
    func = idaapi.get_func(parse_address(function_address))
    if not func:
        raise IDAError(f"No function found at address {function_address}")
    if not ida_hexrays.rename_lvar(func.start_ea, variable_name, variable_name):
        raise IDAError(f"Failed to find local variable: {variable_name}")
    modifier = my_modifier_t(variable_name, new_tif)
    if not ida_hexrays.modify_user_lvars(func.start_ea, modifier):
        raise IDAError(f"Failed to modify local variable: {variable_name}")
    refresh_decompiler_ctext(func.start_ea)

@jsonrpc
@idaread
def get_stack_frame_variables(
        function_address: Annotated[str, "Address of the disassembled function to retrieve the stack frame variables"]
) -> list[StackFrameVariable]:
    return get_stack_frame_variables_internal(parse_address(function_address), True)

def get_stack_frame_variables_internal(function_address: int, raise_error: bool) -> list[StackFrameVariable]:
    
    if ida_major < 9:
        return []

    func = idaapi.get_func(function_address)
    if not func:
        if raise_error:
            raise IDAError(f"No function found at address {function_address}")
        return []

    tif = ida_typeinf.tinfo_t()
    if not tif.get_type_by_tid(func.frame) or not tif.is_udt():
        return []

    members: list[StackFrameVariable] = []
    udt = ida_typeinf.udt_type_data_t()
    tif.get_udt_details(udt)
    for udm in udt:
        if not udm.is_gap():
            name = udm.name
            offset = udm.offset // 8
            size = udm.size // 8
            type = str(udm.type)
            members.append(StackFrameVariable(
                name=name,
                offset=hex(offset),
                size=hex(size),
                type=type
            ))
    return members

class StructureMember(TypedDict):
    name: str
    offset: str
    size: str
    type: str

class StructureDefinition(TypedDict):
    name: str
    size: str
    members: list[StructureMember]

@jsonrpc
@idaread
def get_defined_structures() -> list[StructureDefinition]:

    rv = []
    limit = ida_typeinf.get_ordinal_limit()
    for ordinal in range(1, limit):
        tif = ida_typeinf.tinfo_t()
        tif.get_numbered_type(None, ordinal)
        if tif.is_udt():
            udt = ida_typeinf.udt_type_data_t()
            members = []
            if tif.get_udt_details(udt):
                members = [
                    StructureMember(name=x.name,
                                    offset=hex(x.offset // 8),
                                    size=hex(x.size // 8),
                                    type=str(x.type))
                    for _, x in enumerate(udt)
                ]

            rv += [StructureDefinition(name=tif.get_type_name(), 
                                       size=hex(tif.get_size()),
                                       members=members)]

    return rv

@jsonrpc
@idaread
def analyze_struct_detailed(name: Annotated[str, "Name of the structure to analyze"]) -> dict:
    
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, name):
        raise IDAError(f"Structure '{name}' not found!")

    result = {
        "name": name,
        "type": str(tif._print()),
        "size": tif.get_size(),
        "is_udt": tif.is_udt()
    }

    if not tif.is_udt():
        result["error"] = "This is not a user-defined type!"
        return result

    
    udt_data = ida_typeinf.udt_type_data_t()
    if not tif.get_udt_details(udt_data):
        result["error"] = "Failed to get structure details!"
        return result

    result["member_count"] = udt_data.size()
    result["is_union"] = udt_data.is_union
    result["udt_type"] = "Union" if udt_data.is_union else "Struct"

    
    members = []
    for i, member in enumerate(udt_data):
        offset = member.begin() // 8  
        size = member.size // 8 if member.size > 0 else member.type.get_size()
        member_type = member.type._print()
        member_name = member.name

        member_info = {
            "index": i,
            "offset": f"0x{offset:08X}",
            "size": size,
            "type": member_type,
            "name": member_name,
            "is_nested_udt": member.type.is_udt()
        }

        
        if member.type.is_udt():
            member_info["nested_size"] = member.type.get_size()

        members.append(member_info)

    result["members"] = members
    result["total_size"] = tif.get_size()

    return result

@jsonrpc
@idaread
def get_struct_at_address(address: Annotated[str, "Address to analyze structure at"],
                         struct_name: Annotated[str, "Name of the structure"]) -> dict:
    addr = parse_address(address)

    
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, struct_name):
        raise IDAError(f"Structure '{struct_name}' not found!")

    
    udt_data = ida_typeinf.udt_type_data_t()
    if not tif.get_udt_details(udt_data):
        raise IDAError("Failed to get structure details!")

    result = {
        "struct_name": struct_name,
        "address": f"0x{addr:X}",
        "members": []
    }

    for member in udt_data:
        offset = member.begin() // 8
        member_addr = addr + offset
        member_type = member.type._print()
        member_name = member.name
        member_size = member.type.get_size()

        
        
        
        
        
        try:
            if not ida_bytes.is_loaded(member_addr):
                raise ValueError("not mapped")
            if member.type.is_ptr():
                
                is_64bit = ida_ida.inf_is_64bit() if ida_major >= 9 else idaapi.get_inf_structure().is_64bit()
                if is_64bit:
                    value = idaapi.get_qword(member_addr)
                    value_str = f"0x{value:016X}"
                else:
                    value = idaapi.get_dword(member_addr)
                    value_str = f"0x{value:08X}"
            elif member_size == 1:
                value = idaapi.get_byte(member_addr)
                value_str = f"0x{value:02X} ({value})"
            elif member_size == 2:
                value = idaapi.get_word(member_addr)
                value_str = f"0x{value:04X} ({value})"
            elif member_size == 4:
                value = idaapi.get_dword(member_addr)
                value_str = f"0x{value:08X} ({value})"
            elif member_size == 8:
                value = idaapi.get_qword(member_addr)
                value_str = f"0x{value:016X} ({value})"
            else:
                
                bytes_data = []
                for i in range(min(member_size, 16)):
                    if not ida_bytes.is_loaded(member_addr + i):
                        break
                    try:
                        byte_val = idaapi.get_byte(member_addr + i)
                        bytes_data.append(f"{byte_val:02X}")
                    except:
                        break
                if not bytes_data:
                    raise ValueError("not mapped")
                value_str = f"[{' '.join(bytes_data)}{'...' if member_size > 16 else ''}]"
        except Exception:
            value_str = "<not mapped>" if not ida_bytes.is_loaded(member_addr) else "<failed to read>"

        member_info = {
            "offset": f"0x{offset:08X}",
            "type": member_type,
            "name": member_name,
            "value": value_str
        }

        result["members"].append(member_info)

    return result

@jsonrpc
@idaread
def get_struct_info_simple(name: Annotated[str, "Name of the structure"]) -> dict:
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, name):
        raise IDAError(f"Structure '{name}' not found!")

    info = {
        'name': name,
        'type': tif._print(),
        'size': tif.get_size(),
        'is_udt': tif.is_udt()
    }

    if tif.is_udt():
        udt_data = ida_typeinf.udt_type_data_t()
        if tif.get_udt_details(udt_data):
            info['member_count'] = udt_data.size()
            info['is_union'] = udt_data.is_union

            members = []
            for member in udt_data:
                members.append({
                    'name': member.name,
                    'type': member.type._print(),
                    'offset': member.begin() // 8,
                    'size': member.type.get_size()
                })
            info['members'] = members

    return info

@jsonrpc
@idaread
def search_structures(filter: Annotated[str, "Filter pattern to search for structures (case-insensitive)"]) -> list[dict]:
    results = []
    limit = ida_typeinf.get_ordinal_limit()

    for ordinal in range(1, limit):
        tif = ida_typeinf.tinfo_t()
        if tif.get_numbered_type(None, ordinal):
            type_name: str = tif.get_type_name() 
            if type_name and filter.lower() in type_name.lower():
                if tif.is_udt():
                    udt_data = ida_typeinf.udt_type_data_t()
                    member_count = 0
                    if tif.get_udt_details(udt_data):
                        member_count = udt_data.size()

                    results.append({
                        "name": type_name,
                        "size": tif.get_size(),
                        "member_count": member_count,
                        "is_union": udt_data.is_union if tif.get_udt_details(udt_data) else False,
                        "ordinal": ordinal
                    })

    return results

@jsonrpc
@idawrite
def rename_stack_frame_variable(
        function_address: Annotated[str, "Address of the disassembled function to set the stack frame variables"],
        old_name: Annotated[str, "Current name of the variable"],
        new_name: Annotated[str, "New name for the variable (empty for a default name)"]
):
    func = idaapi.get_func(parse_address(function_address))
    if not func:
        raise IDAError(f"No function found at address {function_address}")

    frame_tif = ida_typeinf.tinfo_t()
    if not ida_frame.get_func_frame(frame_tif, func):
        raise IDAError("No frame returned.")

    idx, udm = frame_tif.get_udm(old_name) 
    if not udm:
        raise IDAError(f"{old_name} not found.")

    tid = frame_tif.get_udm_tid(idx)
    if ida_frame.is_special_frame_member(tid):
        raise IDAError(f"{old_name} is a special frame member. Will not change the name.")

    udm = ida_typeinf.udm_t()
    frame_tif.get_udm_by_tid(udm, tid)
    offset = udm.offset // 8
    if ida_frame.is_funcarg_off(func, offset):
        raise IDAError(f"{old_name} is an argument member. Will not change the name.")

    sval = ida_frame.soff_to_fpoff(func, offset)
    if not ida_frame.define_stkvar(func, new_name, sval, udm.type):
        raise IDAError("failed to rename stack frame variable")

@jsonrpc
@idawrite
def create_stack_frame_variable(
        function_address: Annotated[str, "Address of the disassembled function to set the stack frame variables"],
        offset: Annotated[str, "Offset of the stack frame variable"],
        variable_name: Annotated[str, "Name of the stack variable"],
        type_name: Annotated[str, "Type of the stack variable"]
):

    func = idaapi.get_func(parse_address(function_address))
    if not func:
        raise IDAError(f"No function found at address {function_address}")

    
    ea = _parse_signed_offset(offset)

    frame_tif = ida_typeinf.tinfo_t()
    if not ida_frame.get_func_frame(frame_tif, func):
        raise IDAError("No frame returned.")

    tif = get_type_by_name(type_name)
    if not ida_frame.define_stkvar(func, variable_name, ea, tif):
        raise IDAError("failed to define stack frame variable")

@jsonrpc
@idawrite
def set_stack_frame_variable_type(
        function_address: Annotated[str, "Address of the disassembled function to set the stack frame variables"],
        variable_name: Annotated[str, "Name of the stack variable"],
        type_name: Annotated[str, "Type of the stack variable"]
):

    func = idaapi.get_func(parse_address(function_address))
    if not func:
        raise IDAError(f"No function found at address {function_address}")

    frame_tif = ida_typeinf.tinfo_t()
    if not ida_frame.get_func_frame(frame_tif, func):
        raise IDAError("No frame returned.")

    idx, udm = frame_tif.get_udm(variable_name) 
    if not udm:
        raise IDAError(f"{variable_name} not found.")

    tid = frame_tif.get_udm_tid(idx)
    udm = ida_typeinf.udm_t()
    frame_tif.get_udm_by_tid(udm, tid)
    offset = udm.offset // 8

    tif = get_type_by_name(type_name)
    if not ida_frame.set_frame_member_type(func, offset, tif):
        raise IDAError("failed to set stack frame variable type")

@jsonrpc
@idawrite
def delete_stack_frame_variable(
        function_address: Annotated[str, "Address of the function to set the stack frame variables"],
        variable_name: Annotated[str, "Name of the stack variable"]
):

    func = idaapi.get_func(parse_address(function_address))
    if not func:
        raise IDAError(f"No function found at address {function_address}")

    frame_tif = ida_typeinf.tinfo_t()
    if not ida_frame.get_func_frame(frame_tif, func):
        raise IDAError("No frame returned.")

    idx, udm = frame_tif.get_udm(variable_name) 
    if not udm:
        raise IDAError(f"{variable_name} not found.")

    tid = frame_tif.get_udm_tid(idx)
    if ida_frame.is_special_frame_member(tid):
        raise IDAError(f"{variable_name} is a special frame member. Will not delete.")

    udm = ida_typeinf.udm_t()
    frame_tif.get_udm_by_tid(udm, tid)
    offset = udm.offset // 8
    size = udm.size // 8
    if ida_frame.is_funcarg_off(func, offset):
        raise IDAError(f"{variable_name} is an argument member. Will not delete.")

    if not ida_frame.delete_frame_members(func, offset, offset+size):
        raise IDAError("failed to delete stack frame variable")

@jsonrpc
@idaread
def read_memory_bytes(
        memory_address: Annotated[str, "Address of the memory value to be read"],
        size: Annotated[int, "size of memory to read"]
) -> str:
    ea = parse_address(memory_address)
    if size <= 0:
        raise IDAError("size must be positive")
    
    
    
    
    if not ida_bytes.is_loaded(ea) or not ida_bytes.is_loaded(ea + size - 1):
        raise IDAError(f"Range {ea:#x}..{ea + size:#x} is not mapped in this database")
    data = ida_bytes.get_bytes(ea, size)
    if data is None:
        raise IDAError(f"Range {ea:#x}..{ea + size:#x} is not fully mapped")
    
    return ' '.join(f'{x:#04x}' for x in data)

@jsonrpc
@idaread
def data_read_byte(
    address: Annotated[str, "Address to get 1 byte value from"],
) -> int:
    ea = parse_address(address)
    return ida_bytes.get_wide_byte(ea)

@jsonrpc
@idaread
def data_read_word(
    address: Annotated[str, "Address to get 2 bytes value from"],
) -> int:
    ea = parse_address(address)
    return ida_bytes.get_wide_word(ea)

@jsonrpc
@idaread
def data_read_dword(
    address: Annotated[str, "Address to get 4 bytes value from"],
) -> int:
    ea = parse_address(address)
    return ida_bytes.get_wide_dword(ea)

@jsonrpc
@idaread
def data_read_qword(
        address: Annotated[str, "Address to get 8 bytes value from"]
) -> int:
    ea = parse_address(address)
    return ida_bytes.get_qword(ea)

@jsonrpc
@idaread
def data_read_string(
        address: Annotated[str, "Address to get string from"]
) -> str:
    try:
        return idaapi.get_strlit_contents(parse_address(address),-1,0).decode("utf-8")
    except Exception as e:
        return "Error:" + str(e)

class RegisterValue(TypedDict):
    name: str
    value: str

class ThreadRegisters(TypedDict):
    thread_id: int
    registers: list[RegisterValue]

def dbg_ensure_running() -> "ida_idd.debugger_t":
    dbg = ida_idd.get_dbg()
    if not dbg:
        raise IDAError("Debugger not running")
    
    
    
    try:
        state = ida_dbg.get_process_state()
    except Exception:
        state = None
    if state is not None and state == ida_dbg.DSTATE_NOTASK:
        raise IDAError("No debugged process (the process has exited or was never started)")
    return dbg

def _dbg_wait_suspended(timeout_s: int) -> tuple:
    deadline = time.time() + max(1, int(timeout_s))
    while True:
        now = time.time()
        if now >= deadline:
            return None, "timeout"
        if _dbg_state() == _DSTATE_NOTASK:
            return None, "process_exited"
        remaining = max(1, int(deadline - now))
        try:
            code = ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, remaining)
        except Exception as e:
            return None, f"wait_error: {type(e).__name__}: {e}"
        if code == _DEC_TIMEOUT:
            continue
        if code < 0:
            if _dbg_state() == _DSTATE_NOTASK:
                return None, "process_exited"
            return None, f"debugger_error({int(code)})"
        if _dbg_state() == _DSTATE_NOTASK:
            return None, "process_exited"
        return ida_dbg.get_ip_val(), "suspended"

@idaread
def dbg_get_registers() -> list[ThreadRegisters]:
    result: list[ThreadRegisters] = []
    dbg = dbg_ensure_running()
    for thread_index in range(ida_dbg.get_thread_qty()):
        tid = ida_dbg.getn_thread(thread_index)
        regs = []
        regvals = ida_dbg.get_reg_vals(tid)
        for reg_index, rv in enumerate(regvals):
            reg_info = dbg.regs(reg_index)
            reg_value = rv.pyval(reg_info.dtype)
            if isinstance(reg_value, int):
                reg_value = hex(reg_value)
            if isinstance(reg_value, bytes):
                reg_value = reg_value.hex(" ")
            else:
                reg_value = str(reg_value)
            regs.append({
                "name": reg_info.name,
                "value": reg_value,
            })
        result.append({
            "thread_id": tid,
            "registers": regs,
        })
    return result

@idaread
def dbg_get_call_stack() -> list[dict[str, str]]:
    callstack = []
    try:
        tid = ida_dbg.get_current_thread()
        trace = ida_idd.call_stack_t()

        if not ida_dbg.collect_stack_trace(tid, trace):
            return []
        for frame in trace:
            frame_info = {
                "address": hex(frame.callea),
            }
            try:
                module_info = ida_idd.modinfo_t()
                if ida_dbg.get_module_info(frame.callea, module_info):
                    frame_info["module"] = os.path.basename(module_info.name)
                else:
                    frame_info["module"] = "<unknown>"

                name = (
                    ida_name.get_nice_colored_name(
                        frame.callea,
                        ida_name.GNCN_NOCOLOR
                        | ida_name.GNCN_NOLABEL
                        | ida_name.GNCN_NOSEG
                        | ida_name.GNCN_PREFDBG,
                    )
                    or "<unnamed>"
                )
                frame_info["symbol"] = name

            except Exception as e:
                frame_info["module"] = "<error>"
                frame_info["symbol"] = str(e)

            callstack.append(frame_info)

    except Exception as e:
        callstack.append({"error": str(e)})
    return callstack

class Breakpoint(TypedDict):
    ea: str
    enabled: bool
    condition: Optional[str]

def list_breakpoints():
    breakpoints: list[Breakpoint] = []
    for i in range(ida_dbg.get_bpt_qty()):
        bpt = ida_dbg.bpt_t()
        if ida_dbg.getn_bpt(i, bpt):
            breakpoints.append(Breakpoint(
                ea=hex(bpt.ea),
                enabled=bpt.flags & ida_dbg.BPT_ENABLED,
                condition=str(bpt.condition) if bpt.condition else None,
            ))
    return breakpoints

@idaread
def dbg_list_breakpoints():
    return list_breakpoints()

@idawrite
def dbg_start_process():

    if len(list_breakpoints()) == 0:
        for i in range(ida_entry.get_entry_qty()):
            ordinal = ida_entry.get_entry_ordinal(i)
            address = ida_entry.get_entry(ordinal)
            if address != ida_idaapi.BADADDR:
                ida_dbg.add_bpt(address, 0, idaapi.BPT_SOFT)

    
    
    
    rc = idaapi.start_process("", "", "")
    if rc != 1:
        raise IDAError(
            f"start_process returned {rc} (did the user configure the debugger manually one time?)")
    ip, reason = _dbg_wait_suspended(60)
    if ip is None:
        raise IDAError(f"process launched but never suspended within 60s ({reason})")
    return hex(ip)

@idawrite
def dbg_exit_process():
    dbg_ensure_running()
    if idaapi.exit_process():
        return
    raise IDAError("Failed to exit debugger")

@idawrite
def dbg_continue_process(
    timeout_seconds: Annotated[Optional[int], "How long to wait for the process to suspend again, in seconds (default 30, max 600). On timeout the process is left RUNNING and an error is raised - it is not stopped."],
) -> str:
    dbg_ensure_running()
    wait_s = min(600, max(1, int(timeout_seconds or 30)))
    if not idaapi.continue_process():
        raise IDAError("continue_process request was rejected by the debugger")
    ip, reason = _dbg_wait_suspended(wait_s)
    if ip is None:
        raise IDAError(
            f"process did not suspend within {wait_s}s ({reason}); it is still running")
    return hex(ip)

@idawrite
def dbg_run_to(
    address: Annotated[str, "Run the debugger to the specified address"],
    timeout_seconds: Annotated[Optional[int], "How long to wait for the target address to be reached, in seconds (default 60, max 600). On timeout the process is left RUNNING and an error is raised."],
):
    dbg_ensure_running()
    ea = parse_address(address)
    wait_s = min(600, max(1, int(timeout_seconds or 60)))
    if not idaapi.run_to(ea):
        raise IDAError(f"run_to request was rejected by the debugger for {hex(ea)}")
    ip, reason = _dbg_wait_suspended(wait_s)
    if ip is None:
        raise IDAError(
            f"did not reach {hex(ea)} within {wait_s}s ({reason}); the process is still running")
    if ip != ea:
        raise IDAError(
            f"process suspended at {hex(ip)}, not the requested {hex(ea)} "
            "(another breakpoint or an exception fired first)")
    return hex(ip)

@idawrite
def dbg_set_breakpoint(
    address: Annotated[str, "Set a breakpoint at the specified address"],
):
    ea = parse_address(address)
    if idaapi.add_bpt(ea, 0, idaapi.BPT_SOFT):
        return f"Breakpoint set at {hex(ea)}"
    breakpoints = list_breakpoints()
    for bpt in breakpoints:
        if bpt["ea"] == hex(ea):
            
            return f"Breakpoint already exists at {hex(ea)}"
    raise IDAError(f"Failed to set breakpoint at address {hex(ea)}")

@idawrite
def dbg_step_into():
    dbg_ensure_running()
    if not idaapi.step_into():
        raise IDAError("step_into request was rejected by the debugger")
    ip, reason = _dbg_wait_suspended(30)
    if ip is None:
        raise IDAError(f"step_into did not complete ({reason})")
    return hex(ip)

@idawrite
def dbg_step_over():
    dbg_ensure_running()
    if not idaapi.step_over():
        raise IDAError("step_over request was rejected by the debugger")
    ip, reason = _dbg_wait_suspended(30)
    if ip is None:
        raise IDAError(f"step_over did not complete ({reason})")
    return hex(ip)

@idawrite
def dbg_delete_breakpoint(
    address: Annotated[str, "del a breakpoint at the specified address"],
):
    ea = parse_address(address)
    if idaapi.del_bpt(ea):
        return
    raise IDAError(f"Failed to delete breakpoint at address {hex(ea)}")

@idawrite
def dbg_enable_breakpoint(
    address: Annotated[str, "Enable or disable a breakpoint at the specified address"],
    enable: Annotated[bool, "Enable or disable a breakpoint"],
):
    ea = parse_address(address)
    if idaapi.enable_bpt(ea, enable):
        return
    raise IDAError(f"Failed to {'' if enable else 'disable '}breakpoint at address {hex(ea)}")







def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    out = 0.0
    for c in counts:
        if c > 0:
            p = c / total
            out -= p * math.log2(p)
    return out

def _count_loops_blocks(func) -> tuple:
    try:
        fc = ida_gdl.FlowChart(func)
        blocks = list(fc)
    except Exception:
        return (0, 0)
    _in_loop, loop_count = _natural_loop_blocks(blocks)
    return (len(blocks), loop_count)

def _collect_function_comments(func) -> list:
    out: list = []
    for ea in idautils.FuncItems(func.start_ea):
        c = idaapi.get_cmt(ea, False)
        if c:
            out.append({"address": hex(ea), "type": "regular", "text": c})
        c = idaapi.get_cmt(ea, True)
        if c:
            out.append({"address": hex(ea), "type": "repeatable", "text": c})
    return out

def _safe_decompile(start: int) -> tuple:
    try:
        if not ida_hexrays.init_hexrays_plugin():
            return None, "Hex-Rays not available"
        error = ida_hexrays.hexrays_failure_t()
        cfunc = ida_hexrays.decompile_func(start, error, ida_hexrays.DECOMP_NO_WAIT)
        if not cfunc:
            msg = error.str if error.str else "decompile failed"
            if error.errea != idaapi.BADADDR:
                msg += f" at {hex(error.errea)}"
            return None, msg
        sv = cfunc.get_pseudocode()
        lines = [ida_lines.tag_remove(sl.line) for sl in sv]
        return "\n".join(lines), None
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"

def _disassembly_lines(func) -> list:
    lines: list = []
    func_name = ida_funcs.get_func_name(func.start_ea) or "<unnamed>"
    for ea in idautils.FuncItems(func.start_ea):
        if ea == idaapi.BADADDR:
            continue
        seg = idaapi.getseg(ea)
        segment = idaapi.get_segm_name(seg) if seg else None
        label = idc.get_name(ea, 0)
        if not label or (label == func_name and ea == func.start_ea):
            label = None
        cmts: list = []
        c = idaapi.get_cmt(ea, False)
        if c: cmts.append(c)
        c = idaapi.get_cmt(ea, True)
        if c: cmts.append(c)
        mnem = idc.print_insn_mnem(ea) or ""
        ops: list = []
        for n in range(8):
            if idc.get_operand_type(ea, n) == idaapi.o_void:
                break
            ops.append(idc.print_operand(ea, n) or "")
        line: dict = {"address": hex(ea), "instruction": f"{mnem} {', '.join(ops)}".rstrip()}
        if segment: line["segment"] = segment
        if label: line["label"] = label
        if cmts: line["comments"] = cmts
        lines.append(line)
    return lines

def _callers_for(func_ea: int) -> list:
    callers: dict = {}
    for caller_address in idautils.CodeRefsTo(func_ea, 0):
        f = get_function(caller_address, raise_error=False)
        if not f:
            continue
        insn = idaapi.insn_t()
        idaapi.decode_insn(insn, caller_address)
        if not _insn_is_call(insn):
            continue
        callers[f["address"]] = f
    return list(callers.values())

def _callees_for(func_start: int) -> list:
    func = idaapi.get_func(func_start)
    callees: list = []
    seen: set = set()
    for current_ea in idautils.FuncItems(func.start_ea if func else func_start):
        insn = idaapi.insn_t()
        idaapi.decode_insn(insn, current_ea)
        if _insn_is_call(insn):
            target = idc.get_operand_value(current_ea, 0)
            target_type = idc.get_operand_type(current_ea, 0)
            if target_type in [idaapi.o_mem, idaapi.o_near, idaapi.o_far]:
                key = (target, current_ea)
                if key not in seen:
                    seen.add(key)
                    func_type = "internal" if idaapi.get_func(target) is not None else "external"
                    func_name = idc.get_name(target)
                    if func_name:
                        callees.append({
                            "address": hex(target),
                            "name": func_name,
                            "type": func_type,
                            "call_site": hex(current_ea),
                        })
    return callees

def _xrefs_to_internal(ea: int) -> list:
    out: list = []
    for xref in idautils.XrefsTo(ea):
        out.append({
            "address": hex(xref.frm),
            "type": "code" if xref.iscode else "data",
            "function": get_function(xref.frm, raise_error=False),
        })
    return out




class FunctionProfile(TypedDict):
    name: str
    address: str
    end_address: str
    size: str
    prototype: NotRequired[str]
    return_type: NotRequired[str]
    arguments: NotRequired[list[Argument]]
    pseudocode: Optional[str]
    decompile_error: NotRequired[str]
    assembly: list[DisassemblyLine]
    callers: list[Function]
    callees: list[dict]
    xrefs_in: list[dict]
    stack_frame: list[StackFrameVariable]
    comments: list[dict]
    entropy: float
    instruction_count: int
    block_count: int
    loop_count: int

@jsonrpc
@idaread
def function_profile(
    address: Annotated[str, "Address of the function to profile"],
) -> FunctionProfile:
    start = parse_address(address)
    func = idaapi.get_func(start)
    if not func:
        raise IDAError(f"No function found at address {hex(start)}")

    name = ida_funcs.get_func_name(func.start_ea) or "<unnamed>"
    size = func.end_ea - func.start_ea

    func_bytes = ida_bytes.get_bytes(func.start_ea, size) or b""
    entropy = _shannon_entropy(func_bytes)

    pseudo, err = _safe_decompile(func.start_ea)
    asm = _disassembly_lines(func)
    block_count, loop_count = _count_loops_blocks(func)

    rettype = None
    args = None
    proto = get_prototype(func)
    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, func.start_ea) and tif.is_func():
        ftd = ida_typeinf.func_type_data_t()
        if tif.get_func_details(ftd):
            rettype = str(ftd.rettype)
            args = [Argument(name=(a.name or f"arg{i}"), type=str(a.type)) for i, a in enumerate(ftd)]

    profile: dict = {
        "name": name,
        "address": hex(func.start_ea),
        "end_address": hex(func.end_ea),
        "size": hex(size),
        "pseudocode": pseudo,
        "assembly": asm,
        "callers": _callers_for(func.start_ea),
        "callees": _callees_for(func.start_ea),
        "xrefs_in": _xrefs_to_internal(func.start_ea),
        "stack_frame": get_stack_frame_variables_internal(func.start_ea, False),
        "comments": _collect_function_comments(func),
        "entropy": round(entropy, 4),
        "instruction_count": len(asm),
        "block_count": block_count,
        "loop_count": loop_count,
    }
    if err:
        profile["decompile_error"] = err
    if proto:
        profile["prototype"] = proto
    if rettype:
        profile["return_type"] = rettype
    if args is not None:
        profile["arguments"] = args
    return profile  








_EXEC_BLOCKED_NAMES = {
    "__import__", "compile", "eval", "exec",
    "getattr", "setattr", "delattr", "globals", "vars", "breakpoint",
}
_EXEC_BLOCKED_ATTRS = {
    "system", "popen", "spawn", "spawnv", "spawnve", "fork", "kill",
    
    "settrace", "setprofile",
    "import_module", "getattr", "__getattribute__", "__subclasses__", "load_module",
}
_EXEC_BLOCKED_MODULES = {
    "subprocess", "socket", "ftplib", "smtplib", "requests", "urllib",
    "shutil", "pickle", "marshal", "asyncio", "multiprocessing",
    
    
    
    "importlib", "ctypes", "code", "runpy",
}

class _ExecTimeout(BaseException):
    pass

def _validate_python_source(code: str) -> None:
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        raise IDAError(f"execute_python: SyntaxError: {e}")
    for node in ast.walk(tree):
        
        
        
        
        if isinstance(node, ast.Name) and node.id == "__builtins__":
            raise IDAError("execute_python: referencing __builtins__ is blocked")
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in _EXEC_BLOCKED_NAMES:
                raise IDAError(f"execute_python: '{fn.id}' is blocked")
            if isinstance(fn, ast.Attribute) and fn.attr in _EXEC_BLOCKED_ATTRS:
                raise IDAError(f"execute_python: '.{fn.attr}()' is blocked")
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in _EXEC_BLOCKED_MODULES:
                    raise IDAError(f"execute_python: importing '{alias.name}' is blocked")
        if isinstance(node, ast.ImportFrom):
            top = (node.module or "").split(".")[0]
            if top in _EXEC_BLOCKED_MODULES:
                raise IDAError(f"execute_python: importing from '{node.module}' is blocked")

@jsonrpc
@unsafe
@idawrite
def execute_python(
    code: Annotated[Optional[str], "Python source executed in the IDA scope. Pre-bound modules: idaapi, idc, idautils, ida_bytes, ida_funcs, ida_hexrays, ida_typeinf, ida_nalt, ida_kernwin, ida_xref, ida_entry, ida_name, ida_idd, ida_dbg, ida_idaapi, ida_gdl, ida_lines, ida_frame, ida_ida. Prefer code_b64 for multi-line source to avoid JSON escape issues in MCP transport."],
    timeout_seconds: Annotated[Optional[int], "Soft timeout in seconds (default 5; max 60). Best-effort via sys.settrace; cannot interrupt native code."],
    return_var: Annotated[Optional[str], "Name of a local variable to return as a string. If empty, returns concatenated stdout only."],
    code_b64: Annotated[Optional[str], "Base64-encoded UTF-8 Python source. Use this instead of `code` for multi-line scripts to bypass JSON string-escape fragility in the MCP client. If both are given, code_b64 wins."],
) -> dict:
    import io
    import builtins as _builtins
    import base64 as _base64
    if code_b64:
        try:
            code = _base64.b64decode(code_b64, validate=False).decode("utf-8", errors="strict")
        except Exception as e:
            raise IDAError(f"execute_python: code_b64 decode failed: {e}")
    if not isinstance(code, str) or not code.strip():
        raise IDAError("execute_python: empty code (provide `code` or `code_b64`)")

    timeout = max(1, min(60, int(timeout_seconds or 5)))
    _validate_python_source(code)

    g = {
        
        
        "__builtins__": dict(_builtins.__dict__),
        "idaapi": idaapi, "idc": idc, "idautils": idautils,
        "ida_bytes": ida_bytes, "ida_funcs": ida_funcs, "ida_hexrays": ida_hexrays,
        "ida_typeinf": ida_typeinf, "ida_nalt": ida_nalt, "ida_kernwin": ida_kernwin,
        "ida_xref": ida_xref, "ida_entry": ida_entry, "ida_name": ida_name,
        "ida_idd": ida_idd, "ida_dbg": ida_dbg, "ida_idaapi": ida_idaapi,
        "ida_gdl": ida_gdl, "ida_lines": ida_lines, "ida_frame": ida_frame,
        "ida_ida": ida_ida,
    }

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    start = time.time()
    deadline = start + timeout
    timed_out_flag = [False]

    def _tracer(frame, event, arg):
        
        
        
        
        
        
        sys.settrace(_tracer)
        if time.time() > deadline:
            timed_out_flag[0] = True
            
            
            
            raise _ExecTimeout(f"execute_python: deadline exceeded ({timeout}s)")
        return _tracer

    try:
        compiled = compile(code, "<execute_python>", "exec")
    except Exception as e:
        raise IDAError(f"execute_python: compile failed: {e}")

    success = True
    exc_info: Optional[str] = None
    sys.settrace(_tracer)
    try:
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                exec(compiled, g)
            except _ExecTimeout as e:
                success = False
                exc_info = str(e)
            except Exception as e:
                success = False
                exc_info = f"{type(e).__name__}: {e}"
                stderr_buf.write(traceback.format_exc())
    finally:
        sys.settrace(None)

    runtime_ms = int((time.time() - start) * 1000)
    result: dict = {
        "success": success,
        "stdout": stdout_buf.getvalue(),
        "stderr": stderr_buf.getvalue(),
        "runtime_ms": runtime_ms,
        "timed_out": timed_out_flag[0],
    }
    if exc_info:
        result["error"] = exc_info
    if return_var:
        if return_var in g:
            try:
                result["return_value"] = str(g[return_var])
            except Exception as ex:
                result["return_value"] = f"<unstringifiable: {ex}>"
        else:
            result["return_value"] = None
    return result




def _detect_prologue(ea: int) -> Optional[int]:
    for delta in range(1, 257):
        scan_ea = ea - delta
        if scan_ea < 0:
            return None
        
        
        if not ida_bytes.is_loaded(scan_ea):
            return None
        b0 = ida_bytes.get_byte(scan_ea)
        
        if b0 == 0x55:
            
            if ida_bytes.get_byte(scan_ea + 1) == 0x48 and ida_bytes.get_word(scan_ea + 2) == 0xE589:
                return scan_ea
            
            nw = ida_bytes.get_word(scan_ea + 1)
            if nw in (0xE589, 0xEC8B):
                return scan_ea
        
        if b0 == 0x48 and ida_bytes.get_byte(scan_ea + 1) == 0x83 and ida_bytes.get_byte(scan_ea + 2) == 0xEC:
            return scan_ea
    return None

@jsonrpc
@unsafe
@idawrite
def decompile_repair(
    address: Annotated[str, "Address inside or near the broken function"],
) -> dict:
    ea = parse_address(address)
    diagnostic: list = []
    actions: list = []

    func = idaapi.get_func(ea)
    if not func:
        diagnostic.append(f"No function at {hex(ea)}; scanning back for prologue")
        prologue_ea = _detect_prologue(ea)
        if prologue_ea is None:
            return {"success": False, "address": hex(ea), "diagnostic": diagnostic + ["no prologue found within 256 bytes"], "actions": actions}
        diagnostic.append(f"Prologue candidate at {hex(prologue_ea)}")
        if not ida_funcs.add_func(prologue_ea, idaapi.BADADDR):
            return {"success": False, "address": hex(ea), "diagnostic": diagnostic + [f"add_func({hex(prologue_ea)}) failed"], "actions": actions}
        actions.append(f"add_func({hex(prologue_ea)})")
        func = idaapi.get_func(prologue_ea)
        if not func:
            return {"success": False, "address": hex(ea), "diagnostic": diagnostic + ["function still missing after add_func"], "actions": actions}
        ea = prologue_ea
    else:
        diagnostic.append(f"Existing function {hex(func.start_ea)}-{hex(func.end_ea)}")
        
        
        
        if ida_hexrays.init_hexrays_plugin():
            probe_err = ida_hexrays.hexrays_failure_t()
            probe = ida_hexrays.decompile_func(func.start_ea, probe_err, ida_hexrays.DECOMP_NO_WAIT)
            if probe:
                sv = probe.get_pseudocode()
                return {
                    "success": True,
                    "address": hex(func.start_ea),
                    "end_address": hex(func.end_ea),
                    "diagnostic": diagnostic + ["already decompiles; no repair attempted"],
                    "actions": [],
                    "pseudocode": "\n".join(ida_lines.tag_remove(s.line) for s in sv),
                }

    
    
    
    
    func_start = int(func.start_ea)

    
    try:
        if hasattr(ida_funcs, "reanalyze_function"):
            ida_funcs.reanalyze_function(func)
            actions.append("reanalyze_function")
        
        
        
        ida_auto.auto_wait()
        actions.append("auto_wait")
    except Exception as e:
        diagnostic.append(f"reanalyze failed: {e}")

    
    
    func = idaapi.get_func(func_start)
    if not func:
        return {"success": False, "address": hex(func_start),
                "diagnostic": diagnostic + ["function no longer exists after re-analysis"],
                "actions": actions}
    func_start = int(func.start_ea)
    func_end = int(func.end_ea)

    if not ida_hexrays.init_hexrays_plugin():
        return {"success": False, "address": hex(func_start), "diagnostic": diagnostic + ["Hex-Rays unavailable"], "actions": actions}

    error = ida_hexrays.hexrays_failure_t()
    cfunc = ida_hexrays.decompile_func(func_start, error, ida_hexrays.DECOMP_NO_WAIT)
    if not cfunc:
        diagnostic.append(f"First attempt failed: {error.str or 'unknown'}")
        
        
        
        
        error2 = ida_hexrays.hexrays_failure_t()
        try:
            flags = ida_hexrays.DECOMP_NO_WAIT
        except AttributeError:
            flags = ida_hexrays.DECOMP_NO_WAIT
        cfunc = ida_hexrays.decompile_func(func_start, error2, flags)
        if not cfunc:
            return {"success": False, "address": hex(func_start), "diagnostic": diagnostic + [f"retry failed: {error2.str or 'unknown'}"], "actions": actions}
        actions.append("decompile_with_no_wait")

    sv = cfunc.get_pseudocode()
    pseudo = "\n".join(ida_lines.tag_remove(sl.line) for sl in sv)
    return {
        "success": True,
        "address": hex(func_start),
        "end_address": hex(func_end),
        "diagnostic": diagnostic,
        "actions": actions,
        "pseudocode": pseudo,
    }




_DYNAMIC_RESOLVERS = {
    "LoadLibraryA": 1, "LoadLibraryW": 1,
    "LoadLibraryExA": 1, "LoadLibraryExW": 1,
    "GetModuleHandleA": 1, "GetModuleHandleW": 1,
    "GetProcAddress": 2,
    "GetProcAddressForCaller": 2,
    "RtlDecodeSystemPointer": 1,
}

def _read_string_at(ea: int, max_len: int = 256) -> Optional[str]:
    if ea == idaapi.BADADDR or ea == 0:
        return None
    try:
        s = ida_bytes.get_strlit_contents(ea, max_len, idaapi.STRTYPE_C)
        if s:
            return s.decode("utf-8", errors="replace")
        s = ida_bytes.get_strlit_contents(ea, max_len, idaapi.STRTYPE_C_16)
        if s:
            return s.decode("utf-16-le", errors="replace")
    except Exception:
        pass
    return None

_X86_REG_FAMILIES = [
    ("rax", "eax", "ax", "al", "ah"),
    ("rbx", "ebx", "bx", "bl", "bh"),
    ("rcx", "ecx", "cx", "cl", "ch"),
    ("rdx", "edx", "dx", "dl", "dh"),
    ("rsi", "esi", "si", "sil"),
    ("rdi", "edi", "di", "dil"),
    ("rbp", "ebp", "bp", "bpl"),
    ("rsp", "esp", "sp", "spl"),
] + [(f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b") for n in range(8, 16)]

_X86_REG_ALIAS: dict = {}
for _fam in _X86_REG_FAMILIES:
    _fs = frozenset(_fam)
    for _r in _fam:
        _X86_REG_ALIAS[_r] = _fs

def _reg_family(reg_name: str) -> frozenset:
    r = (reg_name or "").strip().lower()
    return _X86_REG_ALIAS.get(r, frozenset({r}))






_TRACE_VALUE_OPTYPES = (idaapi.o_imm, idaapi.o_mem, idaapi.o_near, idaapi.o_far)

def _trace_arg_back(call_ea: int, reg_name: str, max_back: int = 40) -> tuple:
    seen = 0
    ea = idc.prev_head(call_ea, 0)
    fam = _reg_family(reg_name)
    while ea != idaapi.BADADDR and seen < max_back:
        seen += 1
        mnem = (idc.print_insn_mnem(ea) or "").lower()
        op0 = (idc.print_operand(ea, 0) or "").strip().lower()
        if op0 in fam:
            if mnem not in ("mov", "movzx", "movsx", "lea"):
                
                
                return None, None
            op1_type = idc.get_operand_type(ea, 1)
            val = idc.get_operand_value(ea, 1)
            if op1_type in _TRACE_VALUE_OPTYPES:
                return val, ea
            return None, None
        if mnem == "call":
            return None, None
        ea = idc.prev_head(ea, 0)
    return None, None

def _trace_stack_arg_back(call_ea: int, arg_idx: int, max_back: int = 60) -> tuple:
    if arg_idx < 1:
        return None, None
    seen = 0
    pushes = 0
    ea = idc.prev_head(call_ea, 0)
    while ea != idaapi.BADADDR and seen < max_back:
        seen += 1
        mnem = (idc.print_insn_mnem(ea) or "").lower()
        if mnem == "call":
            return None, None
        if mnem == "push":
            pushes += 1
            if pushes == arg_idx:
                op_type = idc.get_operand_type(ea, 0)
                val = idc.get_operand_value(ea, 0)
                if op_type in _TRACE_VALUE_OPTYPES:
                    return val, ea
                if op_type == idaapi.o_reg:
                    reg_txt = (idc.print_operand(ea, 0) or "").strip().lower()
                    return _trace_arg_back(ea, reg_txt, max_back=max_back)
                return None, None
        ea = idc.prev_head(ea, 0)
    return None, None

@jsonrpc
@idaread
def resolve_dynamic_call(
    function_address: Annotated[str, "Address of the function whose dynamic API resolutions to surface"],
) -> dict:
    func_start = parse_address(function_address)
    func = idaapi.get_func(func_start)
    if not func:
        raise IDAError(f"No function found at address {hex(func_start)}")

    is_64bit = ida_ida.inf_is_64bit() if ida_major >= 9 else idaapi.get_inf_structure().is_64bit()
    arg_regs_64 = ["rcx", "rdx", "r8", "r9"]

    resolved: list = []
    rotate_count = 0

    
    
    
    for current_ea in idautils.FuncItems(func.start_ea):
        mnem = (idc.print_insn_mnem(current_ea) or "").lower()
        if mnem in ("ror", "rol"):
            op_val = idc.get_operand_value(current_ea, 1)
            if op_val in (7, 13):
                rotate_count += 1

        if mnem == "call":
            target = idc.get_operand_value(current_ea, 0)
            target_name = idc.get_name(target) or ""
            clean = target_name.lstrip("_")
            for prefix in ("imp_", "__imp_", "imp"):
                if clean.startswith(prefix):
                    clean = clean[len(prefix):]
            for api, arg_idx in _DYNAMIC_RESOLVERS.items():
                if clean == api or clean.endswith("_" + api) or clean.endswith(api):
                    val = None
                    evidence = None
                    recovery = "none"
                    if is_64bit and 1 <= arg_idx <= 4:
                        reg = arg_regs_64[arg_idx - 1]
                        val, evidence = _trace_arg_back(current_ea, reg)
                        recovery = "register_defuse" if val is not None else "register_defuse_failed"
                    elif not is_64bit:
                        
                        
                        val, evidence = _trace_stack_arg_back(current_ea, arg_idx)
                        recovery = "stack_push_scan" if val is not None else "stack_push_scan_failed"
                    entry: dict = {
                        "call_site": hex(current_ea),
                        "api": api,
                        "target_name": target_name,
                        "arg_index": arg_idx,
                        "arg_recovery": recovery,
                        "arg_value": hex(val) if val is not None else None,
                        "evidence_addr": hex(evidence) if evidence else None,
                    }
                    if val is not None and val not in (0, idaapi.BADADDR):
                        s = _read_string_at(val)
                        if s:
                            entry["resolved_string"] = s
                    resolved.append(entry)
                    break

    return {
        "function_address": hex(func.start_ea),
        "function_name": ida_funcs.get_func_name(func.start_ea) or "<unnamed>",
        "is_64bit": bool(is_64bit),
        "dynamic_calls": resolved,
        "hash_resolver_suspected": rotate_count >= 2,
        "hash_rotate_count": rotate_count,
    }




def _ptr_size() -> int:
    return 8 if (ida_ida.inf_is_64bit() if ida_major >= 9 else idaapi.get_inf_structure().is_64bit()) else 4

def _natural_loop_blocks(blocks) -> tuple:
    succs: dict = {}
    for b in blocks:
        try:
            succs[b.id] = [s.id for s in b.succs()]
        except Exception:
            succs[b.id] = []
    WHITE, GREY, BLACK = 0, 1, 2
    color = {bid: WHITE for bid in succs}
    back_pairs: list = []
    for root in list(succs.keys()):
        if color.get(root, BLACK) != WHITE:
            continue
        color[root] = GREY
        stack = [(root, iter(succs[root]))]
        while stack:
            node, it = stack[-1]
            advanced = False
            for nxt in it:
                c = color.get(nxt, BLACK)
                if c == GREY:
                    back_pairs.append((node, nxt))
                elif c == WHITE:
                    color[nxt] = GREY
                    stack.append((nxt, iter(succs.get(nxt, []))))
                    advanced = True
                    break
            if not advanced:
                color[node] = BLACK
                stack.pop()
    preds: dict = {}
    for b, ss in succs.items():
        for s in ss:
            preds.setdefault(s, []).append(b)
    in_loop: set = set()
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    _work_budget = 2_000_000
    for src, hdr in sorted(set(back_pairs)):
        body = {hdr}
        work: list = []
        if src != hdr:
            body.add(src)
            work.append(src)
        while work:
            n = work.pop()
            for p in preds.get(n, []):
                if p not in body:
                    body.add(p)
                    work.append(p)
            _work_budget -= 1
            if _work_budget <= 0:
                break
        in_loop |= body
        if _work_budget <= 0:
            break
    return in_loop, len(set(back_pairs))

def _validate_handler_table_ex(table_ea: int, max_entries: int = 256,
                               min_required: int = 3, max_holes: int = 8) -> tuple:
    meta = {"entry_format": None, "holes": 0, "truncated": False, "candidates": {}}
    if table_ea in (0, idaapi.BADADDR):
        return [], meta
    imgbase = idaapi.get_imagebase()

    def _decode(width, mode):
        out: list = []
        holes = 0
        truncated = False
        for i in range(max_entries):
            e = table_ea + i * width
            if not ida_bytes.is_loaded(e):
                truncated = True
                break
            try:
                raw = ida_bytes.get_qword(e) if width == 8 else ida_bytes.get_dword(e)
            except Exception:
                truncated = True
                break
            if mode == "rva":
                val = imgbase + raw
            elif mode == "tblrel":
                val = table_ea + raw
            else:
                val = raw
            seg = idaapi.getseg(val)
            if raw == 0 or not seg or not (seg.perm & idaapi.SEGPERM_EXEC):
                holes += 1
                if holes > max_holes:
                    truncated = True
                    break
                out.append(None)      
                continue
            out.append(hex(val))
        else:
            
            
            
            truncated = True
        while out and out[-1] is None:
            out.pop()
        return out, holes, truncated

    ptr_size = _ptr_size()
    best: list = []
    best_meta = None
    for width, mode in ((ptr_size, "abs"), (4, "abs"), (4, "rva"), (4, "tblrel"), (8, "abs")):
        cand, holes, trunc = _decode(width, mode)
        valid = sum(1 for c in cand if c)
        meta["candidates"][f"{width}-byte {mode}"] = valid
        if valid > sum(1 for c in best if c):
            best, best_meta = cand, (f"{width}-byte {mode}", holes, trunc)
    if best_meta is None or sum(1 for c in best if c) < min_required:
        return [], meta
    meta["entry_format"], meta["holes"], meta["truncated"] = best_meta
    return best, meta

def _validate_handler_table(table_ea: int, max_entries: int = 256, min_required: int = 4) -> list:
    handlers, _meta = _validate_handler_table_ex(table_ea, max_entries, min_required)
    return [h for h in handlers if h]

def _dispatch_base_reg_candidates(op_text) -> list:
    text = (op_text or "").lower()
    if "[" in text:
        text = text[text.find("[") + 1:]
    if "]" in text:
        text = text[:text.rfind("]")]
    out: list = []
    token = ""
    for ch in text + " ":
        if ch.isalnum() or ch == "_":
            token += ch
        else:
            if token and not token.isdigit() and token not in out:
                out.append(token)
            token = ""
    return out

def _analyze_dispatcher_in_function(func) -> list:
    out: list = []
    try:
        fc = ida_gdl.FlowChart(func)
        blocks = list(fc)
    except Exception:
        return out
    in_loop, _back_edges = _natural_loop_blocks(blocks)
    mode_map = {
        idaapi.o_reg: "indirect_register",
        idaapi.o_phrase: "indirect_indexed",
        idaapi.o_displ: "table_indexed",
        idaapi.o_mem: "table_direct",
    }
    for block in blocks:
        ea = block.start_ea
        while ea < block.end_ea and ea != idaapi.BADADDR:
            mnem = (idc.print_insn_mnem(ea) or "").lower()
            if mnem == "jmp":
                op_type = idc.get_operand_type(ea, 0)
                if op_type in mode_map and block.id in in_loop:
                    table_ea = None
                    handlers: list = []
                    table_meta: dict = {}
                    if op_type in (idaapi.o_mem, idaapi.o_displ):
                        table_ea = idc.get_operand_value(ea, 0)
                        handlers, table_meta = _validate_handler_table_ex(table_ea)
                    elif op_type == idaapi.o_phrase:
                        
                        
                        
                        
                        
                        
                        
                        
                        
                        
                        
                        try:
                            for base_reg in _dispatch_base_reg_candidates(idc.print_operand(ea, 0)):
                                base, _ev = _trace_arg_back(ea, base_reg)
                                if not base or base in (0, idaapi.BADADDR):
                                    continue
                                cand_h, cand_meta = _validate_handler_table_ex(base)
                                if any(cand_h):
                                    table_ea = base
                                    handlers, table_meta = cand_h, cand_meta
                                    break
                        except Exception:
                            pass
                    if op_type in (idaapi.o_reg, idaapi.o_phrase) or handlers:
                        clean = [h for h in handlers if h]
                        out.append({
                            "dispatcher_ea": hex(ea),
                            "function_ea": hex(func.start_ea),
                            "function_name": ida_funcs.get_func_name(func.start_ea) or "<unnamed>",
                            "dispatch_mode": mode_map[op_type],
                            "table_ea": hex(table_ea) if table_ea else None,
                            "table_entry_format": table_meta.get("entry_format"),
                            "table_holes": table_meta.get("holes", 0),
                            "table_truncated": table_meta.get("truncated", False),
                            "handler_count": len(clean),
                            "handlers_preview": clean[:16],
                            "block_count": len(blocks),
                        })
            nxt = idc.next_head(ea, block.end_ea)
            if nxt == idaapi.BADADDR or nxt <= ea:
                break
            ea = nxt
    return out

@idaread
def dispatcher_find(
    function_address: Annotated[Optional[str], "Optional starting function address. If empty/null, scans the entire database."],
    max_results: Annotated[Optional[int], "Maximum dispatcher candidates to return (default 16)"],
) -> dict:
    limit = max(1, int(max_results or 16))
    candidates: list = []

    scanned = 0
    truncated = False
    stopped_at = None

    if function_address:
        func = idaapi.get_func(parse_address(function_address))
        if not func:
            raise IDAError(f"No function at address {function_address}")
        found = _analyze_dispatcher_in_function(func)
        scanned = 1
        truncated = len(found) > limit
        candidates = found[:limit]
    else:
        for func_ea in idautils.Functions():
            scanned += 1
            func = idaapi.get_func(func_ea)
            if not func:
                continue
            new = _analyze_dispatcher_in_function(func)
            if new:
                candidates.extend(new)
                if len(candidates) >= limit:
                    
                    
                    
                    
                    truncated = True
                    stopped_at = func_ea
                    break
        candidates = candidates[:limit]

    return {
        "candidates_found": len(candidates),
        "functions_scanned": scanned,
        "scan_truncated": truncated,
        "note": (
            f"Scan stopped at the max_results cap; functions at or above "
            f"{hex(stopped_at)} were NOT examined. Raise max_results or pass "
            f"function_address to scan a specific function."
        ) if stopped_at is not None else None,
        "dispatchers": candidates,
    }








_MMAT_BY_NAME = {
    "GENERATED": "MMAT_GENERATED",
    "PREOPTIMIZED": "MMAT_PREOPTIMIZED",
    "LOCOPT": "MMAT_LOCOPT",
    "CALLS": "MMAT_CALLS",
    "GLBOPT1": "MMAT_GLBOPT1",
    "GLBOPT2": "MMAT_GLBOPT2",
    "GLBOPT3": "MMAT_GLBOPT3",
    "LVARS": "MMAT_LVARS",
}

_MMAT_ORDER = ["GENERATED", "PREOPTIMIZED", "LOCOPT", "CALLS", "GLBOPT1", "GLBOPT2", "GLBOPT3", "LVARS"]

def _hf_describe(hf) -> str:
    parts: list = []
    try:
        desc = hf.desc()
        if desc:
            parts.append(desc if isinstance(desc, str) else desc.decode("utf-8", errors="replace"))
    except Exception:
        pass
    try:
        s = getattr(hf, "str", None)
        if s and (not parts or s not in parts[0]):
            parts.append(s if isinstance(s, str) else s.decode("utf-8", errors="replace"))
    except Exception:
        pass
    try:
        code = int(getattr(hf, "code", -1))
        if code >= 0:
            parts.append(f"code={code}")
    except Exception:
        pass
    return " | ".join(parts) if parts else "gen_microcode failed (no diagnostic)"

def _gen_microcode_with_fallback(func, requested_key: str):
    try:
        start_idx = _MMAT_ORDER.index(requested_key)
    except ValueError:
        start_idx = len(_MMAT_ORDER) - 2  
    attempts: list = []
    for idx in range(start_idx, -1, -1):
        key = _MMAT_ORDER[idx]
        mmat_const = getattr(ida_hexrays, _MMAT_BY_NAME[key], None)
        if mmat_const is None:
            continue
        hf = ida_hexrays.hexrays_failure_t()
        mbr = ida_hexrays.mba_ranges_t(func)
        try:
            mba = ida_hexrays.gen_microcode(mbr, hf, None, ida_hexrays.DECOMP_NO_WAIT, mmat_const)
        except Exception as e:
            attempts.append(f"{key}: exception {e}")
            continue
        if mba:
            chain = f"used MMAT_{key}"
            if attempts:
                chain += f" (after fallback from: {'; '.join(attempts)})"
            return mba, key, chain
        msg = _hf_describe(hf)
        try:
            if hf.errea != idaapi.BADADDR:
                msg += f" at {hex(hf.errea)}"
        except Exception:
            pass
        attempts.append(f"{key}: {msg}")
    hint = (" | HINT: identical failure at MMAT_GENERATED implies a translation-level problem, "
            "not an optimizer bug. Fix function boundaries (Alt-P at start EA), verify prolog / "
            "stack pointer (Alt-K), mark noret callees, or undefine+reanalyze the failing EA.")
    return None, None, ("; ".join(attempts) if attempts else "no maturity level succeeded") + hint

class _MicrocodePrinter(ida_hexrays.vd_printer_t):
    def __init__(self):
        ida_hexrays.vd_printer_t.__init__(self)
        self.lines: list = []
    def _print(self, indent, line):
        try:
            self.lines.append(ida_lines.tag_remove(line))
        except Exception:
            self.lines.append(str(line))
        return 1

def _count_microblock_insns(blk) -> int:
    n = 0
    curr = blk.head
    while curr:
        n += 1
        try:
            curr = curr.next
        except Exception:
            break
    return n

@idaread
def microcode_dump(
    address: Annotated[str, "Address of the function (any EA within it)"],
    maturity: Annotated[Optional[str], "Maturity level: GENERATED | PREOPTIMIZED | LOCOPT | CALLS | GLBOPT1 | GLBOPT2 | GLBOPT3 | LVARS (default GLBOPT3)"],
    include_per_block: Annotated[Optional[bool], "Also return a structured per-block summary (default false)"],
) -> dict:
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("Hex-Rays decompiler not available")
    ea = parse_address(address)
    func = idaapi.get_func(ea)
    if not func:
        raise IDAError(f"No function at {hex(ea)}")

    mat_key = (maturity or "GLBOPT3").upper().replace("MMAT_", "")
    if mat_key not in _MMAT_BY_NAME:
        raise IDAError(f"Unknown maturity '{maturity}'. Choose: {sorted(_MMAT_BY_NAME.keys())}")

    mba, used_key, chain_msg = _gen_microcode_with_fallback(func, mat_key)
    if not mba:
        raise IDAError(f"microcode_dump failed: {chain_msg}")

    printer = _MicrocodePrinter()
    try:
        mba._print(printer)
    except Exception as e:
        raise IDAError(f"microcode_dump: failed to print mba: {e}")
    text = "\n".join(printer.lines)

    block_count = mba.qty
    insn_count = 0
    blocks_summary: list = []
    if include_per_block:
        for i in range(block_count):
            blk = mba.get_mblock(i)
            if not blk:
                continue
            n = _count_microblock_insns(blk)
            insn_count += n
            succs: list = []
            preds: list = []
            try:
                succs = [int(s) for s in blk.succset]
            except Exception:
                pass
            try:
                preds = [int(p) for p in blk.predset]
            except Exception:
                pass
            blocks_summary.append({
                "serial": blk.serial,
                "start_ea": hex(blk.start),
                "end_ea": hex(blk.end),
                "type": int(blk.type),
                "instructions": n,
                "succs": succs,
                "preds": preds,
            })
    else:
        for i in range(block_count):
            blk = mba.get_mblock(i)
            if blk:
                insn_count += _count_microblock_insns(blk)

    result: dict = {
        "function_address": hex(func.start_ea),
        "function_end": hex(func.end_ea),
        "function_name": ida_funcs.get_func_name(func.start_ea) or "<unnamed>",
        "maturity": used_key,
        "maturity_requested": mat_key,
        "maturity_fallback": chain_msg,
        "block_count": block_count,
        "instruction_count": insn_count,
        "microcode": text,
    }
    if blocks_summary:
        result["blocks"] = blocks_summary
    return result




_UC_PAGE = 0x1000
_UC_STACK_SIZE = 1 * 1024 * 1024  

def _coerce_int(v) -> int:
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        s = v.strip()
        return int(s, 0) if (s.startswith("0x") or s.startswith("0X") or any(c in "abcdefABCDEF" for c in s)) else int(s)
    raise IDAError(f"Invalid integer literal: {v!r}")

def _hex_to_bytes(s: str) -> bytes:
    s = (s or "").strip().replace(" ", "").replace("\n", "")
    if s.startswith("0x") or s.startswith("0X"):
        s = s[2:]
    if len(s) % 2 != 0:
        raise IDAError(f"hex must be even-length: '{s}'")
    return bytes.fromhex(s)

def _merge_intervals(intervals):
    intervals = sorted(intervals)
    out = []
    for start, end in intervals:
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out

def _is_call_insn(ea: int) -> tuple:
    insn = idaapi.insn_t()
    sz = idaapi.decode_insn(insn, ea)
    if sz <= 0:
        return False, 0
    if _insn_is_call(insn):
        return True, sz
    return False, 0

def _emu_try_string(mu_, addr: int, max_len: int = 256) -> Optional[dict]:
    if addr in (0,) or addr > 0xFFFFFFFFFFFFFFF0:
        return None
    
    
    
    data = None
    n = max_len
    while n >= 8:
        try:
            data = bytes(mu_.mem_read(addr, n))
            break
        except Exception:
            n //= 2
    if not data:
        return None
    
    nul = data.find(b"\x00")
    if 0 < nul <= len(data):
        cand = data[:nul]
        if all((32 <= b < 127) or b in (9, 10, 13) for b in cand):
            try:
                return {"encoding": "ascii", "value": cand.decode("ascii", errors="replace"), "length": nul}
            except Exception:
                pass
    
    chars: list = []
    valid = True
    for i in range(0, len(data) - 1, 2):
        wc = data[i] | (data[i + 1] << 8)
        if wc == 0:
            break
        if wc < 0x20 and wc not in (9, 10, 13):
            valid = False
            break
        if 0x7F <= wc < 0xA0:
            valid = False
            break
        chars.append(wc)
        if len(chars) > 256:
            break
    if valid and len(chars) >= 2:
        try:
            return {"encoding": "utf-16-le", "value": "".join(chr(c) for c in chars), "length": len(chars)}
        except Exception:
            pass
    return None

def _resolve_call_target(ea: int, mu_, ptr_size: int) -> Optional[int]:
    op_type = idc.get_operand_type(ea, 0)
    op_val = idc.get_operand_value(ea, 0)
    if op_type in (idaapi.o_near, idaapi.o_far):
        return op_val
    if op_type == idaapi.o_mem:
        try:
            return int.from_bytes(bytes(mu_.mem_read(op_val, ptr_size)), "little")
        except Exception:
            return None
    return None

@jsonrpc
@unsafe
@idaread
def emulate_range(
    start_address: Annotated[str, "VA where emulation begins"],
    end_address: Annotated[Optional[str], "VA where emulation stops. If empty, runs until instruction limit / timeout / first invalid memory access."],
    registers: Annotated[Optional[dict], "Initial register state, e.g. {'rcx': '0x1000', 'rdx': 16}. x64 names: rax/rbx/rcx/rdx/rsi/rdi/rbp/r8..r15. x86: eax/ebx/ecx/edx/esi/edi/ebp."],
    memory_writes: Annotated[Optional[list], "Pre-populate memory: [{'address': '0x...', 'bytes_hex': 'DEADBEEF'}, ...]"],
    capture_addresses: Annotated[Optional[list], "Read these EAs back after emulation (e.g. to retrieve a decrypted buffer)"],
    capture_size: Annotated[Optional[int], "Bytes per capture (default 256, max 4096)"],
    max_instructions: Annotated[Optional[int], "Instruction limit (default 100000)"],
    timeout_us: Annotated[Optional[int], "Hard timeout in microseconds (default 5_000_000 = 5s)"],
    skip_calls: Annotated[Optional[bool], "Skip CALL instructions, just step over them (default true)"],
    capture_call_registers: Annotated[Optional[bool], "If true, snapshot calling-convention argument registers (RCX/RDX/R8/R9 on x64, ECX/EDX + first 4 stack dwords on x86) at every encountered CALL, and auto-dereference each as a possible ASCII or UTF-16-LE C-string. Output appears under call_sites[*].registers and call_sites[*].string_at_<reg>. Default false."],
    extra_map: Annotated[Optional[list], "Map ADDITIONAL memory regions before emulation: [{'address':'0x70000000','size':'0x10000','permission':'rw'}]. Permission is any combo of 'r','w','x'. Page-aligned automatically."],
    auto_teb: Annotated[Optional[bool], "If true, build a minimal fake TEB (and PEB) and set GS_BASE (x64) / FS_BASE (x86) so MSVC/CRT reads like gs:[0x60], fs:[0x30] succeed. Sets TEB.Self, TEB.PEB, TEB.StackBase/Limit, PEB.ImageBaseAddress. Default false."],
    auto_map_on_invalid: Annotated[Optional[bool], "If true, when emulation hits an unmapped address, auto-map a 4 KB RWX page there and retry the instruction. Solves most heap/stack runtime state gaps. Default false (errors are logged)."],
    skip_call_retval: Annotated[Optional[int], "Value written to RAX/EAX for every call skipped via skip_calls, standing in for the callee's return value. Default 0. Set this when the emulated code branches on a call result (e.g. a success/failure check) that would otherwise take the wrong path."],
) -> dict:
    try:
        import unicorn
        from unicorn import Uc, UC_HOOK_CODE, UC_HOOK_MEM_INVALID
        from unicorn import x86_const
    except ImportError:
        raise IDAError("Unicorn engine not installed. Run: pip install unicorn")

    is_64 = ida_ida.inf_is_64bit() if ida_major >= 9 else idaapi.get_inf_structure().is_64bit()
    try:
        proc = (ida_ida.inf_get_procname() if ida_major >= 9 else idaapi.get_inf_structure().procname).lower()
    except Exception:
        proc = "metapc"
    if "metapc" not in proc and "x86" not in proc and "x64" not in proc:
        raise IDAError(f"emulate_range supports only x86/x64 today. Detected procname: {proc}")

    mu = Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64 if is_64 else unicorn.UC_MODE_32)

    if is_64:
        REG_MAP = {
            "rax": x86_const.UC_X86_REG_RAX, "rbx": x86_const.UC_X86_REG_RBX,
            "rcx": x86_const.UC_X86_REG_RCX, "rdx": x86_const.UC_X86_REG_RDX,
            "rsi": x86_const.UC_X86_REG_RSI, "rdi": x86_const.UC_X86_REG_RDI,
            "rsp": x86_const.UC_X86_REG_RSP, "rbp": x86_const.UC_X86_REG_RBP,
            "rip": x86_const.UC_X86_REG_RIP,
            "r8":  x86_const.UC_X86_REG_R8,  "r9":  x86_const.UC_X86_REG_R9,
            "r10": x86_const.UC_X86_REG_R10, "r11": x86_const.UC_X86_REG_R11,
            "r12": x86_const.UC_X86_REG_R12, "r13": x86_const.UC_X86_REG_R13,
            "r14": x86_const.UC_X86_REG_R14, "r15": x86_const.UC_X86_REG_R15,
        }
        SP_REG = x86_const.UC_X86_REG_RSP
        IP_REG = x86_const.UC_X86_REG_RIP
        PTR_SIZE = 8
        stack_base = 0x00007FFE00000000
        CAPTURE_REGS = ["rcx", "rdx", "r8", "r9"]
        CAPTURE_STACK_DWORDS = 0
    else:
        REG_MAP = {
            "eax": x86_const.UC_X86_REG_EAX, "ebx": x86_const.UC_X86_REG_EBX,
            "ecx": x86_const.UC_X86_REG_ECX, "edx": x86_const.UC_X86_REG_EDX,
            "esi": x86_const.UC_X86_REG_ESI, "edi": x86_const.UC_X86_REG_EDI,
            "esp": x86_const.UC_X86_REG_ESP, "ebp": x86_const.UC_X86_REG_EBP,
            "eip": x86_const.UC_X86_REG_EIP,
        }
        SP_REG = x86_const.UC_X86_REG_ESP
        IP_REG = x86_const.UC_X86_REG_EIP
        PTR_SIZE = 4
        stack_base = 0x90000000
        CAPTURE_REGS = ["ecx", "edx"]   
        CAPTURE_STACK_DWORDS = 4         

    
    segs: list = []
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if not seg:
            continue
        segs.append({
            "start": int(seg.start_ea),
            "end": int(seg.end_ea),
            "name": idaapi.get_segm_name(seg) or "?",
        })
    intervals = [(s["start"] & ~(_UC_PAGE - 1),
                  (s["end"] + _UC_PAGE - 1) & ~(_UC_PAGE - 1)) for s in segs]
    merged = _merge_intervals(intervals)
    mapped_regions: list = []
    segment_map_failed: list = []
    for start, end in merged:
        try:
            mu.mem_map(start, end - start, unicorn.UC_PROT_ALL)
            mapped_regions.append({"start": hex(start), "end": hex(end)})
        except unicorn.UcError as e:
            
            
            segment_map_failed.append({"start": hex(start), "end": hex(end), "error": str(e)})
    
    
    
    
    
    segment_write_gaps: list = []
    for s in segs:
        s_start, s_end = s["start"], s["end"]
        data = ida_bytes.get_bytes(s_start, s_end - s_start)
        if data:
            try:
                mu.mem_write(s_start, data)
                continue
            except unicorn.UcError as e:
                segment_write_gaps.append({"start": hex(s_start), "end": hex(s_end),
                                           "reason": f"write failed: {e}"})
                continue
        gap_bytes = 0
        chunk = s_start
        while chunk < s_end:
            n = min(_UC_PAGE, s_end - chunk)
            page = ida_bytes.get_bytes(chunk, n)
            if page:
                try:
                    mu.mem_write(chunk, page)
                except unicorn.UcError:
                    gap_bytes += n
            else:
                gap_bytes += n
            chunk += n
        if gap_bytes:
            segment_write_gaps.append({"start": hex(s_start), "end": hex(s_end),
                                       "unwritten_bytes": gap_bytes,
                                       "reason": "partially loaded segment"})

    
    
    
    
    stack_mapped = False
    stack_error = None
    for _attempt in range(64):
        try:
            mu.mem_map(stack_base, _UC_STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
            stack_mapped = True
            break
        except unicorn.UcError as e:
            stack_error = str(e)
            stack_base += _UC_STACK_SIZE
            if is_64:
                stack_base &= 0x0000FFFFFFFFFFFF
            else:
                stack_base &= 0xFFFFFFFF
    if not stack_mapped:
        raise IDAError(f"emulate_range: could not map a {_UC_STACK_SIZE} byte stack "
                       f"(last error: {stack_error})")
    mapped_regions.append({"start": hex(stack_base), "end": hex(stack_base + _UC_STACK_SIZE), "kind": "stack"})
    initial_sp = stack_base + _UC_STACK_SIZE // 2
    mu.reg_write(SP_REG, initial_sp)

    
    if extra_map:
        for region in extra_map:
            if not isinstance(region, dict):
                continue
            try:
                addr = _coerce_int(region.get("address"))
                size = _coerce_int(region.get("size"))
                perm_str = str(region.get("permission") or "rw").lower()
                perm = 0
                if "r" in perm_str: perm |= unicorn.UC_PROT_READ
                if "w" in perm_str: perm |= unicorn.UC_PROT_WRITE
                if "x" in perm_str: perm |= unicorn.UC_PROT_EXEC
                if perm == 0:
                    perm = unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE
                a_start = addr & ~(_UC_PAGE - 1)
                a_end = (addr + size + _UC_PAGE - 1) & ~(_UC_PAGE - 1)
                mu.mem_map(a_start, a_end - a_start, perm)
                mapped_regions.append({"start": hex(a_start), "end": hex(a_end), "kind": "extra_user"})
            except Exception as e:
                mapped_regions.append({"kind": "extra_user_failed", "error": f"{type(e).__name__}: {e}", "region": region})

    
    
    
    
    segment_base_error: Optional[str] = None
    if auto_teb:
        try:
            if is_64:
                TEB_BASE = 0x00007FF400000000
                PEB_BASE = TEB_BASE + 0x10000
            else:
                TEB_BASE = 0x7FFDF000
                PEB_BASE = TEB_BASE + 0x10000
            TEB_SIZE = 0x2000
            PEB_SIZE = 0x1000
            try:
                mu.mem_map(TEB_BASE, TEB_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
            except unicorn.UcError:
                pass
            try:
                mu.mem_map(PEB_BASE, PEB_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
            except unicorn.UcError:
                pass
            try:
                image_base = idaapi.get_imagebase()
            except Exception:
                image_base = 0
            if is_64:
                
                mu.mem_write(TEB_BASE + 0x08, (stack_base + _UC_STACK_SIZE).to_bytes(8, "little"))
                mu.mem_write(TEB_BASE + 0x10, stack_base.to_bytes(8, "little"))
                
                mu.mem_write(TEB_BASE + 0x30, TEB_BASE.to_bytes(8, "little"))
                
                mu.mem_write(TEB_BASE + 0x60, PEB_BASE.to_bytes(8, "little"))
                
                mu.mem_write(PEB_BASE + 0x10, image_base.to_bytes(8, "little"))
                
                try:
                    mu.reg_write(x86_const.UC_X86_REG_GS_BASE, TEB_BASE)
                    if mu.reg_read(x86_const.UC_X86_REG_GS_BASE) != TEB_BASE:
                        segment_base_error = "GS_BASE write did not take effect"
                except Exception as e:
                    segment_base_error = f"GS_BASE: {type(e).__name__}: {e}"
            else:
                
                
                mu.mem_write(TEB_BASE + 0x04, (stack_base + _UC_STACK_SIZE).to_bytes(4, "little"))
                mu.mem_write(TEB_BASE + 0x08, stack_base.to_bytes(4, "little"))
                
                mu.mem_write(TEB_BASE + 0x18, TEB_BASE.to_bytes(4, "little"))
                
                mu.mem_write(TEB_BASE + 0x30, PEB_BASE.to_bytes(4, "little"))
                
                mu.mem_write(PEB_BASE + 0x08, image_base.to_bytes(4, "little"))
                try:
                    mu.reg_write(x86_const.UC_X86_REG_FS_BASE, TEB_BASE)
                    if mu.reg_read(x86_const.UC_X86_REG_FS_BASE) != TEB_BASE:
                        segment_base_error = "FS_BASE write did not take effect"
                except Exception as e:
                    segment_base_error = f"FS_BASE: {type(e).__name__}: {e}"
            mapped_regions.append({"start": hex(TEB_BASE), "end": hex(TEB_BASE + TEB_SIZE), "kind": "teb"})
            mapped_regions.append({"start": hex(PEB_BASE), "end": hex(PEB_BASE + PEB_SIZE), "kind": "peb"})
        except Exception as e:
            segment_base_error = f"teb setup: {type(e).__name__}: {e}"
            mapped_regions.append({"kind": "teb_setup_failed", "error": f"{type(e).__name__}: {e}"})

    
    if registers:
        
        
        
        
        ignored = [str(n) for n in registers.keys() if str(n).lower() not in REG_MAP]
        if ignored:
            raise IDAError(
                f"Unknown register name(s) {sorted(ignored)} for this architecture. "
                f"Valid names: {sorted(REG_MAP.keys())}. "
                "Use the full-width name (rcx, not ecx/cx/cl)."
            )
        for name, val in registers.items():
            key = str(name).lower()
            try:
                mu.reg_write(REG_MAP[key], _coerce_int(val))
            except Exception as e:
                raise IDAError(f"register init failed for {name}={val!r}: {e}")

    
    if memory_writes:
        for w in memory_writes:
            if not isinstance(w, dict):
                continue
            try:
                ea = _coerce_int(w.get("address"))
                data = _hex_to_bytes(w.get("bytes_hex", ""))
            except Exception as e:
                raise IDAError(f"mem_write bad entry {w!r}: {e}")
            try:
                mu.mem_write(ea, data)
            except unicorn.UcError:
                
                a_start = ea & ~(_UC_PAGE - 1)
                a_end = (ea + len(data) + _UC_PAGE - 1) & ~(_UC_PAGE - 1)
                try:
                    mu.mem_map(a_start, a_end - a_start, unicorn.UC_PROT_ALL)
                    mapped_regions.append({"start": hex(a_start), "end": hex(a_end), "kind": "auto_for_write"})
                    mu.mem_write(ea, data)
                except unicorn.UcError as e:
                    raise IDAError(f"mem_write failed at {w.get('address')}: {e}")

    
    start_ea = parse_address(start_address)
    mu.reg_write(IP_REG, start_ea)
    end_ea = parse_address(end_address) if end_address else 0

    insn_count = [0]
    call_sites: list = []
    skip_flag = True if skip_calls is None else bool(skip_calls)
    skip_retval = _coerce_int(skip_call_retval) if skip_call_retval is not None else 0
    capture_reg_flag = bool(capture_call_registers)
    auto_map_flag = bool(auto_map_on_invalid)
    insn_limit = max(100, int(max_instructions or 100000))

    hook_errors: list = []
    def _hook_err(where, ex):
        if len(hook_errors) < 64:
            hook_errors.append({"where": where, "error": f"{type(ex).__name__}: {ex}"})

    def _code_hook(mu_, address, size, _ud):
        insn_count[0] += 1
        if insn_count[0] > insn_limit:
            mu_.emu_stop()
            return
        try:
            is_call, call_sz = _is_call_insn(address)
        except Exception as ex:
            _hook_err("decode", ex)
            return
        if not is_call:
            return
        
        
        
        
        
        if skip_flag:
            try:
                mu_.reg_write(IP_REG, address + call_sz)
            except Exception as ex:
                _hook_err("skip_redirect", ex)
        entry: dict = {"ea": hex(address), "size": call_sz}
        try:
            target_ea = _resolve_call_target(address, mu_, PTR_SIZE)
        except Exception as ex:
            _hook_err("resolve_target", ex)
            target_ea = None
        if target_ea is not None:
            entry["target_ea"] = hex(target_ea)
            try:
                tname = idc.get_name(target_ea)
                if tname:
                    entry["target_name"] = tname
            except Exception:
                pass
        if capture_reg_flag:
            regs_snapshot: dict = {}
            for reg_name in CAPTURE_REGS:
                try:
                    val = mu_.reg_read(REG_MAP[reg_name])
                    regs_snapshot[reg_name] = hex(val)
                    s = _emu_try_string(mu_, val)
                    if s:
                        entry[f"string_at_{reg_name}"] = s
                except Exception:
                    pass
            if CAPTURE_STACK_DWORDS:
                try:
                    sp_val = mu_.reg_read(SP_REG)
                    for i in range(CAPTURE_STACK_DWORDS):
                        arg_addr = sp_val + i * PTR_SIZE
                        arg_val = int.from_bytes(bytes(mu_.mem_read(arg_addr, PTR_SIZE)), "little")
                        slot = f"stack+{i*PTR_SIZE:#x}"
                        regs_snapshot[slot] = hex(arg_val)
                        s = _emu_try_string(mu_, arg_val)
                        if s:
                            entry[f"string_at_{slot}"] = s
                except Exception:
                    pass
            entry["registers"] = regs_snapshot
        if len(call_sites) < 4096:
            call_sites.append(entry)
        if skip_flag:
            
            
            
            
            
            
            
            
            try:
                mu_.reg_write(REG_MAP["rax"] if is_64 else REG_MAP["eax"], skip_retval)
            except Exception as ex:
                entry["skip_error"] = f"{type(ex).__name__}: {ex}"

    mem_errors: list = []
    mem_error_total = [0]
    auto_mapped_count = [0]
    def _mem_invalid_hook(mu_, access, address, size, value, _ud):
        
        
        
        mem_error_total[0] += 1
        if len(mem_errors) < 256:
            mem_errors.append({"address": hex(address), "size": size, "access": int(access)})
        if auto_map_flag:
            
            if auto_mapped_count[0] >= 256:
                return False
            a_start = address & ~(_UC_PAGE - 1)
            try:
                mu_.mem_map(a_start, _UC_PAGE, unicorn.UC_PROT_ALL)
                auto_mapped_count[0] += 1
                mapped_regions.append({"start": hex(a_start), "end": hex(a_start + _UC_PAGE), "kind": "auto_on_fault"})
                return True  
            except unicorn.UcError:
                return False
        return False

    mu.hook_add(UC_HOOK_CODE, _code_hook)
    mu.hook_add(UC_HOOK_MEM_INVALID, _mem_invalid_hook)

    
    
    
    MAX_TIMEOUT_US = 60_000_000
    MAX_INSTRUCTIONS = 5_000_000
    requested_timeout = max(1000, int(timeout_us or 5_000_000))
    timeout = min(requested_timeout, MAX_TIMEOUT_US)
    requested_limit = insn_limit
    insn_limit = min(insn_limit, MAX_INSTRUCTIONS)
    limits_clamped = (timeout != requested_timeout) or (insn_limit != requested_limit)

    emu_error: Optional[str] = None
    _wall_start = time.time()
    try:
        if end_ea:
            mu.emu_start(start_ea, end_ea, timeout=timeout, count=insn_limit)
        else:
            
            far_end = 0xFFFFFFFFFFFFFFFE if is_64 else 0xFFFFFFFE
            mu.emu_start(start_ea, far_end, timeout=timeout, count=insn_limit)
    except Exception as e:
        emu_error = f"{type(e).__name__}: {e}"
    _wall_ms = int((time.time() - _wall_start) * 1000)

    
    
    try:
        _final_ip = mu.reg_read(IP_REG)
    except Exception:
        _final_ip = None
    if emu_error is not None:
        stop_reason = "exception"
    elif end_ea and _final_ip == end_ea:
        
        
        
        
        stop_reason = "reached_end_address"
    elif insn_count[0] >= insn_limit:
        stop_reason = "instruction_limit"
    elif _wall_ms * 1000 >= timeout * 0.9:
        stop_reason = "timeout"
    else:
        stop_reason = "emu_stop_or_unknown"

    
    final_regs: dict = {}
    for name, const in REG_MAP.items():
        try:
            final_regs[name] = hex(mu.reg_read(const))
        except Exception:
            pass

    
    captures: list = []
    if capture_addresses:
        size_per = min(4096, max(1, int(capture_size or 256)))
        for ea_s in capture_addresses:
            try:
                ea = _coerce_int(ea_s)
                data = bytes(mu.mem_read(ea, size_per))
                printable = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
                
                cstr = None
                nul = data.find(b"\x00")
                if 0 < nul <= len(data):
                    candidate = data[:nul]
                    if all(32 <= b < 127 or b in (9, 10, 13) for b in candidate):
                        cstr = candidate.decode("ascii", errors="replace")
                captures.append({
                    "address": hex(ea),
                    "size": size_per,
                    "hex": data.hex(),
                    "ascii": printable,
                    "cstring": cstr,
                })
            except Exception as ex:
                captures.append({"address": str(ea_s), "error": str(ex)})

    return {
        "start_address": hex(start_ea),
        "end_address": hex(end_ea) if end_ea else None,
        "is_64bit": bool(is_64),
        "instructions_executed": insn_count[0],
        "instruction_limit_hit": insn_count[0] >= insn_limit,
        
        
        "stop_reason": stop_reason,
        "final_ip": hex(_final_ip) if _final_ip is not None else None,
        "wall_ms": _wall_ms,
        "timeout_us_effective": timeout,
        "max_instructions_effective": insn_limit,
        "limits_clamped": limits_clamped,
        "skip_calls": skip_flag,
        "skip_call_retval": skip_retval,
        "capture_call_registers": capture_reg_flag,
        "auto_map_on_invalid": auto_map_flag,
        "auto_mapped_pages": auto_mapped_count[0],
        "call_sites": call_sites,
        "mapped_regions": mapped_regions[:64],  
        "segment_map_failed": segment_map_failed,
        "segment_write_gaps": segment_write_gaps[:32],
        "segment_base_error": segment_base_error,
        "final_registers": final_regs,
        "captures": captures,
        "memory_errors": mem_errors[:64],
        "memory_error_total": mem_error_total[0],
        "hook_errors": hook_errors,
        "hook_error_count": len(hook_errors),
        "error": emu_error,
    }








_WALK_BLOCK_MAX_SPAN = 0x400

def _walk_block_end(start: int, max_insns: int = 256, max_span: int = _WALK_BLOCK_MAX_SPAN) -> int:
    ea = start
    for _ in range(max_insns):
        if ea == idaapi.BADADDR or ea - start >= max_span:
            return min(ea, start + max_span)
        if not ida_bytes.is_loaded(ea):
            return ea
        insn = idaapi.insn_t()
        sz = idaapi.decode_insn(insn, ea)
        if sz <= 0:
            return ea if ea > start else start
        nxt = ea + sz
        try:
            if insn.get_canon_feature() & idaapi.CF_STOP:
                return nxt
        except Exception:
            mnem = (insn.get_canon_mnem() or "").lower()
            if mnem in ("ret", "retn", "retf", "iret", "iretd", "iretq", "jmp"):
                return nxt
        ea = nxt
    return ea

def _probe_microcode_range(start: int, end: int) -> tuple:
    if end <= start:
        return ("skipped", "empty range")
    try:
        hf = ida_hexrays.hexrays_failure_t()
        mbr = ida_hexrays.mba_ranges_t()
        mbr.ranges.push_back(ida_range.range_t(start, end))
        mba = ida_hexrays.gen_microcode(mbr, hf, None, ida_hexrays.DECOMP_NO_WAIT, ida_hexrays.MMAT_GENERATED)
        if mba:
            return ("ok", None)
        return ("failed", _hf_describe(hf))
    except Exception as e:
        return ("exception", f"{type(e).__name__}: {e}")

def _probe_microcode(func) -> tuple:
    if func is None:
        return ("skipped", "no function")
    return _probe_microcode_range(int(func.start_ea), int(func.end_ea))

@idaread
def handler_catalog(
    dispatcher_address: Annotated[str, "Address of the dispatcher (an indirect-jmp EA, OR a function EA that contains a dispatcher)"],
    max_handlers: Annotated[Optional[int], "Cap on number of handlers to enumerate (default 256, hard max 4096)"],
    probe_microcode: Annotated[Optional[bool], "If true, call gen_microcode(MMAT_GENERATED) on each handler RANGE and mark ok/failed. Probing is capped (see max_probes) because it runs synchronously on IDA's UI thread. Default true."],
    max_probes: Annotated[Optional[int], "Cap on how many handlers are microcode-probed (default 64, hard max 512). Handlers beyond the cap report microcode='skipped' and probe_truncated is set."],
) -> dict:
    cap = min(4096, max(1, int(max_handlers or 256)))
    probe = True if probe_microcode is None else bool(probe_microcode)
    probe_cap = min(512, max(0, int(max_probes if max_probes is not None else 64)))

    ea = parse_address(dispatcher_address)
    func = idaapi.get_func(ea)

    
    dispatcher_results: list = []
    if func:
        dispatcher_results = _analyze_dispatcher_in_function(func)

    primary = dispatcher_results[0] if dispatcher_results else None

    
    handler_addrs: list = []
    table_ea: Optional[int] = None
    discovery_mode = "none"

    if primary and primary.get("table_ea"):
        table_ea = parse_address(primary["table_ea"])
        handler_addrs = [parse_address(h) for h in _validate_handler_table(table_ea, max_entries=cap)]
        discovery_mode = primary["dispatch_mode"]
    else:
        
        op_type = idc.get_operand_type(ea, 0)
        if op_type in (idaapi.o_mem, idaapi.o_displ):
            table_ea = idc.get_operand_value(ea, 0)
            handler_addrs = [parse_address(h) for h in _validate_handler_table(table_ea, max_entries=cap)]
            discovery_mode = "direct_table_at_insn"
        elif op_type == idaapi.o_phrase:
            
            
            
            
            
            try:
                base_reg = (idc.print_operand(ea, 0) or "").strip("[] ").split("+")[0].strip()
                base, _ev = _trace_arg_back(ea, base_reg) if base_reg else (None, None)
            except Exception:
                base = None
            if base:
                table_ea = base
                handler_addrs = [parse_address(h) for h in _validate_handler_table(table_ea, max_entries=cap)]
                discovery_mode = "direct_table_at_insn_phrase"
        elif op_type == idaapi.o_reg:
            
            host = func if func else idaapi.get_func(ea)
            if host:
                for code_ea in idautils.FuncItems(host.start_ea):
                    for x in idautils.DataRefsFrom(code_ea):
                        seg = idaapi.getseg(x)
                        if seg and (seg.perm & idaapi.SEGPERM_EXEC):
                            handler_addrs.append(x)
            discovery_mode = "register_dispatch_xrefs"

    
    seen: set = set()
    deduped: list = []
    for h in handler_addrs:
        if h not in seen and h != idaapi.BADADDR and h != 0:
            seen.add(h)
            deduped.append(h)
    deduped = deduped[:cap]

    
    handlers: list = []
    mc_ok = 0
    mc_fail = 0
    mc_skipped = 0
    probes_done = 0
    probe_truncated = False
    hexrays_avail = bool(probe and ida_hexrays.init_hexrays_plugin())

    for idx, h_ea in enumerate(deduped):
        hfunc = idaapi.get_func(h_ea)
        is_func_start = bool(hfunc and hfunc.start_ea == h_ea)
        if is_func_start:
            start, end = int(hfunc.start_ea), int(hfunc.end_ea)
        else:
            start = h_ea
            end = _walk_block_end(h_ea)
        size = max(0, end - start)

        first_bytes_data = ida_bytes.get_bytes(start, min(64, size)) or b""

        
        
        instr_count = 0
        ea_walk = start
        while ea_walk < end and ea_walk != idaapi.BADADDR and instr_count < 4096:
            if not ida_bytes.is_loaded(ea_walk):
                break
            _insn = idaapi.insn_t()
            _sz = idaapi.decode_insn(_insn, ea_walk)
            if _sz <= 0:
                break
            instr_count += 1
            ea_walk += _sz

        mc_status = "skipped"
        mc_error: Optional[str] = None
        if not hexrays_avail:
            mc_error = "hex-rays unavailable" if probe else None
            mc_skipped += 1
        elif probes_done >= probe_cap:
            probe_truncated = True
            mc_error = f"probe cap ({probe_cap}) reached"
            mc_skipped += 1
        else:
            
            probes_done += 1
            mc_status, mc_error = _probe_microcode_range(start, end)
            if mc_status == "ok":
                mc_ok += 1
            elif mc_status == "skipped":
                mc_skipped += 1
            else:
                mc_fail += 1

        entry: dict = {
            "index": idx,
            "ea": hex(start),
            "end_ea": hex(end),
            "size": size,
            "instruction_count": instr_count,
            "first_bytes_hex": first_bytes_data.hex(),
            "name": idc.get_name(start) or None,
            "is_function": is_func_start,
            "microcode": mc_status,
        }
        if mc_error:
            entry["microcode_error"] = mc_error
        handlers.append(entry)

    return {
        "dispatcher_address": hex(ea),
        "discovery_mode": discovery_mode,
        "primary_dispatcher": primary,
        "table_ea": hex(table_ea) if table_ea else None,
        "handler_count": len(handlers),
        
        
        "microcode_ok_count": mc_ok,
        "microcode_fail_count": mc_fail,
        "microcode_skipped_count": mc_skipped,
        "microcode_probed": probes_done,
        "probe_truncated": probe_truncated,
        "handlers": handlers,
    }




def _mop_to_string(mop) -> str:
    if not mop:
        return ""
    try:
        s = mop._print()
        if isinstance(s, bytes):
            s = s.decode("utf-8", errors="replace")
        return ida_lines.tag_remove(s) if s else ""
    except Exception:
        try:
            return str(mop)
        except Exception:
            return ""

def _classify_mop_source(mop) -> str:
    if not mop:
        return "unknown"
    try:
        t = mop.t
    except Exception:
        return "unknown"
    
    table = getattr(_classify_mop_source, "_table", None)
    if table is None:
        table = {}
        mapping = {
            "mop_r": "register",
            "mop_n": "constant",
            "mop_S": "stack_local",
            "mop_v": "global",
            "mop_a": "address_of",
            "mop_l": "lvar",
            "mop_d": "instruction_result",
            "mop_f": "call_info",
            "mop_b": "block_ref",
            "mop_h": "helper",
            "mop_str": "string",
            "mop_c": "switch_cases",
            "mop_fn": "func_name",
            "mop_p": "pair",
            "mop_sc": "scattered",
            "mop_z": "none",
        }
        for attr, label in mapping.items():
            v = getattr(ida_hexrays, attr, None)
            if v is not None:
                table[int(v)] = label
        _classify_mop_source._table = table  
    return table.get(int(t), f"unknown_t{int(t)}")

@idaread
def microcode_memory_ops(
    address: Annotated[str, "Address of the function to analyze"],
    maturity: Annotated[Optional[str], "Maturity level: GENERATED | PREOPTIMIZED | LOCOPT | CALLS | GLBOPT1 | GLBOPT2 | GLBOPT3 | LVARS (default GLBOPT3)"],
) -> dict:
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("Hex-Rays decompiler not available")
    ea = parse_address(address)
    func = idaapi.get_func(ea)
    if not func:
        raise IDAError(f"No function at {hex(ea)}")

    mat_key = (maturity or "GLBOPT3").upper().replace("MMAT_", "")
    if mat_key not in _MMAT_BY_NAME:
        raise IDAError(f"Unknown maturity '{maturity}'. Choose: {sorted(_MMAT_BY_NAME.keys())}")

    mba, used_key, chain_msg = _gen_microcode_with_fallback(func, mat_key)
    if not mba:
        raise IDAError(f"microcode_memory_ops failed: {chain_msg}")

    
    
    
    
    block_count = mba.qty
    _succs: dict = {}
    for i in range(block_count):
        blk = mba.get_mblock(i)
        if not blk:
            _succs[i] = []
            continue
        try:
            _succs[i] = [int(s) for s in blk.succset]
        except Exception:
            _succs[i] = []

    class _MBlockRef:
        __slots__ = ("id", "_s")
        def __init__(self, bid, s):
            self.id = bid
            self._s = s
        def succs(self):
            return [_MBlockRef(x, _succs.get(x, [])) for x in self._s]

    in_loop, _mba_back_edges = _natural_loop_blocks(
        [_MBlockRef(i, _succs.get(i, [])) for i in range(block_count)]
    )

    loads: list = []
    stores: list = []
    calls: list = []

    m_ldx = getattr(ida_hexrays, "m_ldx", None)
    m_stx = getattr(ida_hexrays, "m_stx", None)
    m_call = getattr(ida_hexrays, "m_call", None)
    m_icall = getattr(ida_hexrays, "m_icall", None)

    for i in range(block_count):
        blk = mba.get_mblock(i)
        if not blk:
            continue
        curr = blk.head
        while curr is not None:
            try:
                opcode = curr.opcode
                ea_curr = curr.ea
                ea_str = hex(ea_curr) if ea_curr != idaapi.BADADDR else None
                if m_ldx is not None and opcode == m_ldx:
                    
                    loads.append({
                        "ea": ea_str,
                        "block": i,
                        "in_loop": i in in_loop,
                        "size_bytes": curr.d.size if curr.d else 0,
                        "ptr_expr": _mop_to_string(curr.r),
                        "ptr_source_class": _classify_mop_source(curr.r),
                        "dest": _mop_to_string(curr.d),
                    })
                elif m_stx is not None and opcode == m_stx:
                    
                    stores.append({
                        "ea": ea_str,
                        "block": i,
                        "in_loop": i in in_loop,
                        "size_bytes": curr.l.size if curr.l else 0,
                        "ptr_expr": _mop_to_string(curr.d),
                        "ptr_source_class": _classify_mop_source(curr.d),
                        "value_expr": _mop_to_string(curr.l),
                        "value_source_class": _classify_mop_source(curr.l),
                    })
                elif m_call is not None and opcode == m_call:
                    target_name = None
                    try:
                        if curr.l and getattr(ida_hexrays, "mop_v", None) is not None and curr.l.t == ida_hexrays.mop_v:
                            target_name = idc.get_name(curr.l.g) or None
                    except Exception:
                        pass
                    calls.append({
                        "ea": ea_str,
                        "block": i,
                        "in_loop": i in in_loop,
                        "is_indirect": False,
                        "target_expr": _mop_to_string(curr.l),
                        "target_name": target_name,
                    })
                elif m_icall is not None and opcode == m_icall:
                    calls.append({
                        "ea": ea_str,
                        "block": i,
                        "in_loop": i in in_loop,
                        "is_indirect": True,
                        "target_expr": _mop_to_string(curr.l),
                        "target_name": None,
                    })
            except Exception:
                pass
            try:
                curr = curr.next
            except Exception:
                break

    summary = {
        "loads": len(loads),
        "stores": len(stores),
        "calls": len(calls),
        "indirect_calls": sum(1 for c in calls if c["is_indirect"]),
        "loads_in_loop": sum(1 for l in loads if l["in_loop"]),
        "stores_in_loop": sum(1 for s in stores if s["in_loop"]),
        "computed_loads": sum(1 for l in loads if l["ptr_source_class"] == "instruction_result"),
        "constant_loads": sum(1 for l in loads if l["ptr_source_class"] == "constant"),
    }

    return {
        "function_address": hex(func.start_ea),
        "function_name": ida_funcs.get_func_name(func.start_ea) or "<unnamed>",
        
        
        
        
        "maturity": used_key,
        "maturity_requested": mat_key,
        "maturity_fallback": chain_msg,
        "block_count": block_count,
        "back_edges": _mba_back_edges,
        "summary": summary,
        "loads": loads,
        "stores": stores,
        "calls": calls,
    }


_active_server: Optional["Server"] = None

@jsonrpc
def get_instance_info() -> dict:
    if _active_server is None or not _active_server.running:
        raise IDAError("Server is not running")
    
    
    
    
    return _redact_entry(_active_server._build_entry())

class MCP(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "MCP Plugin"
    help = "MCP"
    wanted_name = "MCP"
    wanted_hotkey = "Ctrl-Alt-M"

    def init(self):
        global _active_server
        self.server = Server()
        _active_server = self.server
        hotkey = MCP.wanted_hotkey.replace("-", "+")
        if sys.platform == "darwin":
            hotkey = hotkey.replace("Alt", "Option")
        print(f"{LOG_PREFIX} Plugin loaded, use Edit -> Plugins -> MCP ({hotkey}) to toggle the server")
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        
        if self.server.running:
            self.server.stop()
        else:
            self.server.start()

    def term(self):
        global _active_server
        self.server.stop()
        if _active_server is self.server:
            _active_server = None

def PLUGIN_ENTRY():
    return MCP()



























_SEARCH_HARD_CAP = 1000
_IMM_HARD_CAP = 2000
_SCAN_MATCH_LIMIT = 20000
_GET_BYTES_HARD_CAP = 4096



_IMM_SCAN_INSN_BUDGET = 400000

_SEG_TYPE_NAMES = {
    0: "SEG_NORM",
    1: "SEG_XTRN",
    2: "SEG_CODE",
    3: "SEG_DATA",
    4: "SEG_IMP",
    6: "SEG_GRP",
    7: "SEG_NULL",
    8: "SEG_UNDF",
    9: "SEG_BSS",
    10: "SEG_ABSSYM",
    11: "SEG_COMM",
    12: "SEG_IMEM",
}

_BITNESS_NAMES = {0: 16, 1: 32, 2: 64}

def _seg_perm_string(perm: int) -> str:
    r = "r" if perm & ida_segment.SEGPERM_READ else "-"
    w = "w" if perm & ida_segment.SEGPERM_WRITE else "-"
    x = "x" if perm & ida_segment.SEGPERM_EXEC else "-"
    return r + w + x

def _seg_is_executable(seg) -> bool:
    if seg is None:
        return False
    if seg.perm & ida_segment.SEGPERM_EXEC:
        return True
    
    if seg.perm == 0 and seg.type == 2:
        return True
    return False

def _segment_name_at(ea: int) -> Optional[str]:
    seg = idaapi.getseg(ea)
    if seg is None:
        return None
    return idaapi.get_segm_name(seg) or None

def _func_ref(ea: int) -> Optional[dict]:
    fn = idaapi.get_func(ea)
    if fn is None:
        return None
    name = ida_funcs.get_func_name(fn.start_ea) or "<unnamed>"
    return {
        "address": hex(fn.start_ea),
        "name": name,
        "offset": hex(ea - fn.start_ea),
    }

def _disasm_at(ea: int) -> str:
    try:
        line = idc.generate_disasm_line(ea, 0)
        if line:
            return ida_lines.tag_remove(line).strip()
    except Exception:
        pass
    mnem = idc.print_insn_mnem(ea) or ""
    ops: list = []
    for n in range(8):
        if idc.get_operand_type(ea, n) == idaapi.o_void:
            break
        ops.append(idc.print_operand(ea, n) or "")
    return f"{mnem} {', '.join(ops)}".rstrip()

def _hex_dump(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)

def _ascii_render(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)

def _utf16_render(data: bytes) -> str:
    if len(data) < 2:
        return ""
    trimmed = data[: len(data) - (len(data) % 2)]
    try:
        decoded = trimmed.decode("utf-16-le", errors="replace")
    except Exception:
        return ""
    return "".join(c if (32 <= ord(c) < 127 or ord(c) > 0xA0) else "." for c in decoded)

def _decode_strlit(raw: bytes) -> str:
    if not raw:
        return ""
    if len(raw) >= 4 and raw.count(b"\x00") * 2 >= len(raw):
        try:
            return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
        except Exception:
            pass
    return raw.decode("utf-8", errors="replace").rstrip("\x00")

def _probe_unmarked_string(ea: int, max_len: int = 256) -> Optional[str]:
    data = None
    for size in (max_len, 128, 64, 32, 16, 8):
        if size > max_len:
            continue
        data = ida_bytes.get_bytes(ea, size)
        if data:
            break
    if not data:
        return None
    data = bytes(data)
    if len(data) >= 4 and data[0] != 0 and data[1] == 0 and data[3] == 0:
        chars: list = []
        i = 0
        while i + 1 < len(data):
            lo, hi = data[i], data[i + 1]
            if lo == 0 and hi == 0:
                break
            if hi != 0 or not (32 <= lo < 127):
                chars = []
                break
            chars.append(chr(lo))
            i += 2
        if len(chars) >= 2:
            return "".join(chars)
    end = data.find(b"\x00")
    if end < 0:
        end = len(data)
    chunk = data[:end]
    if len(chunk) < 2:
        return None
    for b in chunk:
        if not (32 <= b < 127) and b not in (9, 10, 13):
            return None
    return chunk.decode("ascii", errors="replace")

def _string_literal_at(ea: int, include_unmarked: bool) -> Optional[dict]:
    if ea == idaapi.BADADDR or ea == 0:
        return None
    if not ida_bytes.is_loaded(ea):
        return None
    try:
        flags = ida_bytes.get_flags(ea)
    except Exception:
        return None
    if ida_bytes.is_strlit(flags):
        try:
            stype = ida_nalt.get_str_type(ea)
        except Exception:
            stype = None
        raw = None
        try:
            raw = ida_bytes.get_strlit_contents(ea, -1, stype if stype is not None else idaapi.STRTYPE_C)
        except Exception:
            raw = None
        if raw is None:
            try:
                raw = ida_bytes.get_strlit_contents(ea, -1, idaapi.STRTYPE_C)
            except Exception:
                raw = None
        if raw:
            text = _decode_strlit(bytes(raw))
            if text:
                return {
                    "string": text,
                    "length": len(text),
                    "str_type": int(stype) if isinstance(stype, int) else None,
                    "defined": True,
                }
        return None
    if not include_unmarked:
        return None
    probed = _probe_unmarked_string(ea, 256)
    if probed:
        return {
            "string": probed,
            "length": len(probed),
            "str_type": None,
            "defined": False,
        }
    return None

def _search_ranges(start_ea: Optional[int], end_ea: Optional[int], executable_only: bool) -> list:
    try:
        lo = ida_ida.inf_get_min_ea() if ida_major >= 9 else idaapi.get_inf_structure().min_ea
        hi = ida_ida.inf_get_max_ea() if ida_major >= 9 else idaapi.get_inf_structure().max_ea
    except Exception:
        lo, hi = 0, idaapi.BADADDR

    clip_lo = lo if start_ea is None else start_ea
    clip_hi = hi if end_ea is None else end_ea
    if clip_hi <= clip_lo:
        raise IDAError(f"Empty search range: start {hex(clip_lo)} >= end {hex(clip_hi)}")

    ranges: list = []
    qty = ida_segment.get_segm_qty()
    if qty == 0:
        raise IDAError("The database has no segments — nothing to search. Load or map an image first.")
    for i in range(qty):
        seg = ida_segment.getnseg(i)
        if seg is None:
            continue
        if executable_only and not _seg_is_executable(seg):
            continue
        s = max(seg.start_ea, clip_lo)
        e = min(seg.end_ea, clip_hi)
        if e > s:
            ranges.append((s, e, idaapi.get_segm_name(seg) or f"seg{i}"))
    if not ranges:
        if executable_only:
            raise IDAError("No executable segments overlap the requested range. Retry with executable_only=false.")
        raise IDAError(f"No mapped segments overlap the range {hex(clip_lo)}..{hex(clip_hi)}")
    return ranges

def _compile_binpat(pattern: str, anchor_ea: int, text_mode: bool) -> tuple:
    raw = (pattern or "").strip()
    if not raw:
        raise IDAError("Empty pattern. Provide an IDA byte pattern like '48 8B ?? 89' or set text_mode for a string.")

    if text_mode:
        if '"' in raw:
            raise IDAError("text_mode patterns may not contain a double-quote character")
        expr = '"' + raw + '"'
    else:
        cleaned = raw
        for tok in cleaned.split():
            if tok in ("?", "??"):
                continue
            if len(tok) > 2 or any(c not in "0123456789abcdefABCDEF" for c in tok):
                raise IDAError(
                    f"Bad byte-pattern token '{tok}'. Expected space-separated hex bytes "
                    f"and '?'/'??' wildcards, e.g. '48 8B ?? 89'."
                )
        expr = cleaned

    patterns = ida_bytes.compiled_binpat_vec_t()
    try:
        ida_bytes.parse_binpat_str(patterns, anchor_ea, expr, 16)
    except TypeError:
        ida_bytes.parse_binpat_str(patterns, anchor_ea, expr, 16, 0)
    except Exception as e:
        raise IDAError(f"Failed to parse pattern '{pattern}': {type(e).__name__}: {e}")

    if len(patterns) == 0:
        raise IDAError(
            f"IDA could not compile the pattern '{pattern}'. Use hex bytes with '?' wildcards "
            f"('48 8B ?? 89') or set text_mode=true for a literal string."
        )

    plen = 0
    try:
        plen = len(bytes(patterns[0].bytes))
    except Exception:
        plen = len([t for t in expr.split()]) if not text_mode else len(raw)
    return patterns, max(1, plen)

def _bin_search_flags(case_insensitive: bool) -> int:
    flags = getattr(ida_bytes, "BIN_SEARCH_FORWARD", 0)
    if case_insensitive:
        flags |= getattr(ida_bytes, "BIN_SEARCH_NOCASE", 0)
    else:
        flags |= getattr(ida_bytes, "BIN_SEARCH_CASE", 0)
    flags |= getattr(ida_bytes, "BIN_SEARCH_NOBREAK", 0)
    return flags

def _bin_search_once(start: int, end: int, patterns, flags: int) -> int:
    fn = getattr(ida_bytes, "bin_search", None)
    if fn is None:
        fn = getattr(ida_bytes, "bin_search3", None)
    if fn is None:
        raise IDAError("This IDA build exposes neither ida_bytes.bin_search nor bin_search3")
    try:
        res = fn(start, end, patterns, flags)
    except Exception as e:
        raise IDAError(f"bin_search failed over {hex(start)}..{hex(end)}: {type(e).__name__}: {e}")
    if res is None:
        return idaapi.BADADDR
    if isinstance(res, tuple):
        res = res[0] if len(res) else idaapi.BADADDR
    if res is None:
        return idaapi.BADADDR
    return int(res)

def _collect_pattern_hits(ranges: list, patterns, flags: int) -> tuple:
    hits: list = []
    limited = False
    for seg_start, seg_end, seg_name in ranges:
        ea = seg_start
        while ea < seg_end:
            hit = _bin_search_once(ea, seg_end, patterns, flags)
            if hit == idaapi.BADADDR or hit >= seg_end:
                break
            hits.append((hit, seg_name))
            if len(hits) >= _SCAN_MATCH_LIMIT:
                limited = True
                break
            ea = hit + 1
        if limited:
            break
    return hits, limited

def _immediate_variants(value: int) -> set:
    variants: set = set()
    for bits in (8, 16, 32, 64):
        mask = (1 << bits) - 1
        if value < 0:
            if value < -(1 << (bits - 1)):
                continue
            narrow = value & mask
        elif value <= mask:
            narrow = value & mask
        else:
            continue
        variants.add(narrow)
        if narrow & (1 << (bits - 1)):
            variants.add((narrow | ~mask) & 0xFFFFFFFFFFFFFFFF)
    variants.add(value & 0xFFFFFFFFFFFFFFFF)
    return variants

@jsonrpc
@idaread
def bin_search(
    pattern: Annotated[str, "IDA-style byte pattern, e.g. '48 8B ?? 89' or 'AA BB CC'. With text_mode=true this is a literal string instead."],
    start_address: Annotated[Optional[str], "Optional EA to start searching from (default: database min EA)"],
    end_address: Annotated[Optional[str], "Optional EA to stop searching at, exclusive (default: database max EA)"],
    text_mode: Annotated[Optional[bool], "If true, treat `pattern` as a literal text string instead of hex bytes. Default false."],
    case_insensitive: Annotated[Optional[bool], "If true, match case-insensitively (only meaningful with text_mode). Default false."],
    max_results: Annotated[Optional[int], "Cap on returned matches (default 100, hard max 1000). total_matches always reports the true count."],
    executable_only: Annotated[Optional[bool], "If true, only search segments with the executable permission (or SEG_CODE when perms are stripped). Default false."],
) -> dict:
    text = bool(text_mode)
    nocase = bool(case_insensitive)
    cap = min(_SEARCH_HARD_CAP, max(1, int(max_results or 100)))
    exec_only = bool(executable_only)

    start_ea = parse_address(start_address) if start_address else None
    end_ea = parse_address(end_address) if end_address else None
    if start_ea == idaapi.BADADDR or end_ea == idaapi.BADADDR:
        raise IDAError("start_address/end_address must be real addresses, not BADADDR")

    ranges = _search_ranges(start_ea, end_ea, exec_only)
    anchor = ranges[0][0]
    patterns, plen = _compile_binpat(pattern, anchor, text)
    flags = _bin_search_flags(nocase)

    hits, limited = _collect_pattern_hits(ranges, patterns, flags)

    context_len = min(64, plen + 16)
    matches: list = []
    for hit_ea, seg_name in hits[:cap]:
        data = ida_bytes.get_bytes(hit_ea, context_len)
        if data is None:
            data = b""
        matches.append({
            "address": hex(hit_ea),
            "segment": seg_name,
            "function": _func_ref(hit_ea),
            "context_bytes_hex": _hex_dump(bytes(data)),
            "disasm_line": _disasm_at(hit_ea),
        })

    return {
        "pattern": pattern,
        "mode": "text" if text else "bytes",
        "case_insensitive": nocase,
        "pattern_length": plen,
        "searched_ranges": [
            {"segment": name, "start": hex(s), "end": hex(e)} for s, e, name in ranges
        ],
        "executable_only": exec_only,
        "total_matches": len(hits),
        "total_matches_is_lower_bound": limited,
        "returned": len(matches),
        "truncated": len(hits) > len(matches) or limited,
        "matches": matches,
    }

def _parse_immediate_value(text: str) -> tuple:
    if not isinstance(text, str) or not text.strip():
        raise IDAError("search_immediate: empty value")
    s = text.strip()
    neg = s.startswith("-")
    body = s[1:] if neg else s
    try:
        if body[:2].lower() in ("0x", "0o", "0b"):
            val, how = int(body, 0), "explicit-prefix"
        elif body.isdigit():
            val, how = int(body, 10), "decimal"
        else:
            val, how = int(body, 16), "hex (contains a-f)"
    except ValueError:
        raise IDAError(
            f"search_immediate: cannot parse '{text}' as a number. "
            "Use a bare decimal ('305419896'), an explicit hex ('0x12345678'), "
            "or a bare hex containing letters ('deadbeef')."
        )
    return (-val if neg else val), how

@jsonrpc
@idaread
def search_immediate(
    value: Annotated[str, "The immediate value to find. A bare digit string is read as DECIMAL ('305419896'); for hex use an explicit 0x prefix ('0x12345678'). A bare string containing a-f letters ('deadbeef') is read as hex. Negatives ('-1') are accepted. The response echoes how the value was actually parsed."],
    max_results: Annotated[Optional[int], "Cap on returned hits (default 200, hard max 2000). total_matches always reports the true count."],
    executable_only: Annotated[Optional[bool], "If true, only scan executable segments. Default true — immediates live in code."],
    match_addresses: Annotated[Optional[bool], "Also match memory/displacement operand values (e.g. 'mov eax, [0x12345678]'), not just true immediates. Default false."],
) -> dict:
    
    
    
    
    
    target, target_parsed_as = _parse_immediate_value(value)
    cap = min(_IMM_HARD_CAP, max(1, int(max_results or 200)))
    exec_only = True if executable_only is None else bool(executable_only)
    with_addrs = bool(match_addresses)

    variants = _immediate_variants(target)
    ranges = _search_ranges(None, None, exec_only)

    hits: list = []
    limited = False
    scanned = 0
    budget_hit = False
    stopped_at = None
    insn = idaapi.insn_t()
    for seg_start, seg_end, seg_name in ranges:
        for ea in idautils.Heads(seg_start, seg_end):
            if ea == idaapi.BADADDR:
                continue
            if scanned >= _IMM_SCAN_INSN_BUDGET:
                budget_hit = True
                stopped_at = ea
                break
            scanned += 1
            try:
                if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
                    continue
                if idaapi.decode_insn(insn, ea) <= 0:
                    continue
            except Exception:
                continue
            matched_ops: list = []
            for n in range(8):
                op = insn.ops[n]
                if op.type == idaapi.o_void:
                    break
                candidate = None
                if op.type == idaapi.o_imm:
                    candidate = int(op.value) & 0xFFFFFFFFFFFFFFFF
                elif with_addrs and op.type in (idaapi.o_mem, idaapi.o_displ, idaapi.o_near, idaapi.o_far):
                    candidate = int(op.addr) & 0xFFFFFFFFFFFFFFFF
                if candidate is not None and candidate in variants:
                    matched_ops.append(n)
            if matched_ops:
                hits.append((ea, seg_name, matched_ops))
                if len(hits) >= _SCAN_MATCH_LIMIT:
                    limited = True
                    stopped_at = ea
                    break
        if limited or budget_hit:
            break

    matches: list = []
    for hit_ea, seg_name, ops in hits[:cap]:
        matches.append({
            "address": hex(hit_ea),
            "segment": seg_name,
            "function": _func_ref(hit_ea),
            "operands": ops,
            "disasm_line": _disasm_at(hit_ea),
        })

    return {
        "value": hex(target) if target >= 0 else str(target),
        "value_decimal": target,
        "interpretation": (
            f"'{value}' was parsed as decimal {target} "
            f"(= {hex(target & 0xFFFFFFFFFFFFFFFF)}). If you meant another number, "
            "pass it with an explicit 0x prefix."
        ),
        "matched_encodings": sorted(hex(v) for v in variants),
        "executable_only": exec_only,
        "match_addresses": with_addrs,
        "instructions_scanned": scanned,
        "scan_budget": _IMM_SCAN_INSN_BUDGET,
        "scan_truncated": budget_hit,
        "scan_stopped_at": hex(stopped_at) if stopped_at is not None else None,
        "scan_note": (
            f"Scan stopped after {scanned} instructions at {hex(stopped_at)}; nothing "
            "above that address was examined. Narrow the search with executable_only, "
            "or use bin_search with the encoded byte pattern instead."
            if budget_hit else None
        ),
        "total_matches": len(hits),
        "total_matches_is_lower_bound": limited or budget_hit,
        "returned": len(matches),
        "truncated": len(hits) > len(matches) or limited or budget_hit,
        "matches": matches,
    }

@jsonrpc
@idaread
def list_segments(
    filter: Annotated[Optional[str], "Optional case-insensitive substring filter on the segment name (empty/None for all)"],
) -> dict:
    qty = ida_segment.get_segm_qty()
    if qty == 0:
        raise IDAError("The database has no segments — nothing is mapped. Load or map an image first.")

    segments: list = []
    for i in range(qty):
        seg = ida_segment.getnseg(i)
        if seg is None:
            continue
        name = idaapi.get_segm_name(seg) or f"seg{i}"
        try:
            seg_class = ida_segment.get_segm_class(seg) or ""
        except Exception:
            seg_class = ""
        try:
            bitness = _BITNESS_NAMES.get(seg.bitness, 0)
        except Exception:
            bitness = 0
        segments.append({
            "index": i,
            "name": name,
            "class": seg_class,
            "start": hex(seg.start_ea),
            "end": hex(seg.end_ea),
            "size": hex(max(0, seg.end_ea - seg.start_ea)),
            "permissions": _seg_perm_string(seg.perm),
            "perm_raw": int(seg.perm),
            "executable": _seg_is_executable(seg),
            "bitness": bitness,
            "type": _SEG_TYPE_NAMES.get(int(seg.type), f"UNKNOWN({int(seg.type)})"),
            "type_raw": int(seg.type),
        })

    if filter:
        segments = pattern_filter(segments, filter, "name")

    return {
        "total_segments": qty,
        "returned": len(segments),
        "truncated": False,
        "segments": segments,
    }

@jsonrpc
@idaread
def get_bytes_at(
    address: Annotated[str, "EA to read from"],
    size: Annotated[int, "Number of bytes to read (hard cap 4096)"],
) -> dict:
    ea = parse_address(address)
    if ea == idaapi.BADADDR:
        raise IDAError("Refusing to read at BADADDR")
    requested = int(size)
    if requested <= 0:
        raise IDAError(f"size must be positive, got {requested}")
    capped = min(_GET_BYTES_HARD_CAP, requested)

    if not ida_bytes.is_loaded(ea):
        raise IDAError(
            f"Address {hex(ea)} is not mapped/loaded in this database. "
            f"Call list_segments to see which ranges exist."
        )

    readable = 0
    while readable < capped and ida_bytes.is_loaded(ea + readable):
        readable += 1

    data = ida_bytes.get_bytes(ea, readable) if readable else None
    if data is None:
        raise IDAError(f"Failed to read {readable} bytes at {hex(ea)} even though the start is loaded")
    data = bytes(data)

    return {
        "address": hex(ea),
        "segment": _segment_name_at(ea),
        "function": _func_ref(ea),
        "requested_size": requested,
        "returned_size": len(data),
        "readable_size": readable,
        "mapped": readable == capped and requested <= _GET_BYTES_HARD_CAP,
        "mapped_bytes_checked": capped,
        "truncated": len(data) < requested,
        "capped_at": _GET_BYTES_HARD_CAP if requested > _GET_BYTES_HARD_CAP else None,
        "hex": _hex_dump(data),
        "ascii": _ascii_render(data),
        "utf16": _utf16_render(data),
    }

@jsonrpc
@idaread
def strings_in_function(
    function_address: Annotated[str, "Address of (or inside) the function whose referenced strings you want"],
    max_results: Annotated[Optional[int], "Cap on returned string entries (default 200, hard max 1000). total_strings always reports the true count."],
    min_length: Annotated[Optional[int], "Ignore strings shorter than this many characters (default 2)"],
    include_unmarked: Annotated[Optional[bool], "Also report printable data that IDA has not marked as a string literal. Default false."],
) -> dict:
    ea_in = parse_address(function_address)
    func = idaapi.get_func(ea_in)
    if func is None:
        raise IDAError(f"No function found at address {hex(ea_in)}. Use get_function_by_address or list_functions first.")

    cap = min(1000, max(1, int(max_results or 200)))
    minlen = max(1, int(min_length if min_length is not None else 2))
    unmarked = bool(include_unmarked)

    found: dict = {}
    for ea in idautils.FuncItems(func.start_ea):
        if ea == idaapi.BADADDR:
            continue
        candidates: list = []
        try:
            candidates.extend(list(idautils.DataRefsFrom(ea)))
        except Exception:
            pass
        for n in range(8):
            op_type = idc.get_operand_type(ea, n)
            if op_type == idaapi.o_void:
                break
            if op_type in (idaapi.o_imm, idaapi.o_mem, idaapi.o_displ):
                try:
                    candidates.append(idc.get_operand_value(ea, n))
                except Exception:
                    pass

        for target in candidates:
            if target is None or target == idaapi.BADADDR or target == 0:
                continue
            if target in found:
                if ea not in found[target]["_refs"]:
                    found[target]["_refs"].append(ea)
                continue
            info = _string_literal_at(target, unmarked)
            if info is None or info["length"] < minlen:
                continue
            info["_refs"] = [ea]
            found[target] = info

    entries: list = []
    for target in sorted(found.keys()):
        info = found[target]
        refs = info.pop("_refs")
        entries.append({
            "address": hex(target),
            "string": info["string"],
            "length": info["length"],
            "str_type": info["str_type"],
            "defined": info["defined"],
            "segment": _segment_name_at(target),
            "referenced_from": [hex(r) for r in refs],
            "reference_count": len(refs),
        })

    total = len(entries)
    shown = entries[:cap]

    return {
        "function": {
            "address": hex(func.start_ea),
            "name": ida_funcs.get_func_name(func.start_ea) or "<unnamed>",
            "size": hex(func.end_ea - func.start_ea),
        },
        "min_length": minlen,
        "include_unmarked": unmarked,
        "total_strings": total,
        "returned": len(shown),
        "truncated": total > len(shown),
        "strings": shown,
    }

@jsonrpc
@idaread
def find_pattern_functions(
    pattern: Annotated[str, "IDA-style byte pattern, e.g. '48 8B ?? 89'. With text_mode=true this is a literal string instead."],
    text_mode: Annotated[Optional[bool], "If true, treat `pattern` as a literal text string instead of hex bytes. Default false."],
    case_insensitive: Annotated[Optional[bool], "If true, match case-insensitively (only meaningful with text_mode). Default false."],
    max_results: Annotated[Optional[int], "Cap on returned functions (default 200, hard max 1000). total_functions always reports the true count."],
    executable_only: Annotated[Optional[bool], "If true, only search executable segments. Default true — this tool looks for code."],
) -> dict:
    text = bool(text_mode)
    nocase = bool(case_insensitive)
    cap = min(_SEARCH_HARD_CAP, max(1, int(max_results or 200)))
    exec_only = True if executable_only is None else bool(executable_only)

    ranges = _search_ranges(None, None, exec_only)
    anchor = ranges[0][0]
    patterns, plen = _compile_binpat(pattern, anchor, text)
    flags = _bin_search_flags(nocase)

    hits, limited = _collect_pattern_hits(ranges, patterns, flags)

    by_func: dict = {}
    unattributed: list = []
    for hit_ea, seg_name in hits:
        fn = idaapi.get_func(hit_ea)
        if fn is None:
            unattributed.append({
                "address": hex(hit_ea),
                "segment": seg_name,
                "disasm_line": _disasm_at(hit_ea),
            })
            continue
        entry = by_func.get(fn.start_ea)
        if entry is None:
            entry = {
                "address": hex(fn.start_ea),
                "name": ida_funcs.get_func_name(fn.start_ea) or "<unnamed>",
                "size": hex(fn.end_ea - fn.start_ea),
                "segment": seg_name,
                "prototype": get_prototype(fn),
                "match_count": 0,
                "match_addresses": [],
            }
            by_func[fn.start_ea] = entry
        entry["match_count"] += 1
        if len(entry["match_addresses"]) < 32:
            entry["match_addresses"].append(hex(hit_ea))

    functions = [by_func[k] for k in sorted(by_func.keys())]
    total_functions = len(functions)
    shown = functions[:cap]

    return {
        "pattern": pattern,
        "mode": "text" if text else "bytes",
        "pattern_length": plen,
        "executable_only": exec_only,
        "total_hits": len(hits),
        "total_hits_is_lower_bound": limited,
        "total_functions": total_functions,
        "returned": len(shown),
        "truncated": total_functions > len(shown) or limited,
        "functions": shown,
        "unattributed_hit_count": len(unattributed),
        "unattributed_hits": unattributed[:64],
    }

























import ida_auto
import ida_diskio
import ida_loader
import ida_segment


_LUMINA_PROTO_SNAPSHOT_CAP = 5000


_PER_DECL_PROBE_CAP = 64


_UNRESOLVED_NAME_PREFIXES = (
    "sub_",
    "j_sub_",
    "nullsub_",
    "j_nullsub_",
    "unknown_libname_",
    "loc_",
    "def_",
    "SEH_",
)

def _is_unresolved_func_name(ea: int, name: str) -> bool:
    if not name:
        return True
    for prefix in _UNRESOLVED_NAME_PREFIXES:
        if name.startswith(prefix):
            return True
    try:
        if ida_bytes.has_dummy_name(ida_bytes.get_flags(ea)):
            return True
    except Exception:
        pass
    return False

def _function_name_snapshot() -> dict[int, str]:
    snapshot: dict[int, str] = {}
    for ea in idautils.Functions():
        try:
            name = ida_funcs.get_func_name(ea)
        except Exception:
            name = idc.get_func_name(ea)
        snapshot[int(ea)] = name or ""
    return snapshot

def _count_named(snapshot: dict[int, str]) -> int:
    return sum(1 for ea, name in snapshot.items() if not _is_unresolved_func_name(ea, name))

def _diff_named(before: dict[int, str], after: dict[int, str]) -> list[dict]:
    resolved: list[dict] = []
    for ea, new_name in after.items():
        old_name = before.get(ea)
        if old_name is None:
            
            if not _is_unresolved_func_name(ea, new_name):
                resolved.append({"address": hex(ea), "old_name": None, "new_name": new_name})
            continue
        if new_name == old_name:
            continue
        if _is_unresolved_func_name(ea, old_name) and not _is_unresolved_func_name(ea, new_name):
            resolved.append({"address": hex(ea), "old_name": old_name, "new_name": new_name})
    resolved.sort(key=lambda e: e["new_name"])
    return resolved

def _sig_search_dirs() -> list[str]:
    dirs: list[str] = []

    def _add(path):
        if not path:
            return
        path = str(path)
        if path not in dirs and os.path.isdir(path):
            dirs.append(path)

    try:
        flags = ida_diskio.IDA_SUBDIR_IDP | ida_diskio.IDA_SUBDIR_ONLY_EXISTING
        for path in ida_diskio.get_ida_subdirs("sig", flags):
            _add(path)
    except Exception:
        pass
    
    try:
        procname = ida_ida.inf_get_procname() or "pc"
    except Exception:
        procname = "pc"
    try:
        root = ida_diskio.idadir("sig")
        _add(root)
        _add(os.path.join(root, procname))
    except Exception:
        pass
    try:
        user_root = os.path.join(ida_diskio.get_user_idadir(), "sig")
        _add(user_root)
        _add(os.path.join(user_root, procname))
    except Exception:
        pass
    return dirs

def _applied_signature_states() -> dict[str, str]:
    states: dict[str, str] = {}
    try:
        qty = ida_funcs.get_idasgn_qty()
    except Exception:
        return states
    for n in range(qty):
        try:
            desc = ida_funcs.get_idasgn_desc(n)
        except Exception:
            desc = None
        if desc is None:
            continue
        if isinstance(desc, (tuple, list)):
            signame = desc[0] if desc else ""
        else:
            signame = str(desc)
        if not signame:
            continue
        try:
            state = ida_funcs.calc_idasgn_state(n)
        except Exception:
            state = None
        label = {
            getattr(ida_funcs, "IDASGN_APPLIED", -101): "applied",
            getattr(ida_funcs, "IDASGN_CURRENT", -102): "being_applied",
            getattr(ida_funcs, "IDASGN_PLANNED", -103): "planned",
            getattr(ida_funcs, "IDASGN_BADARG", -104): "bad",
        }.get(state, f"state_{state}")
        key = os.path.splitext(os.path.basename(signame))[0].lower()
        states[key] = label
    return states

def _enumerate_sig_files() -> list[dict]:
    states = _applied_signature_states()
    seen: set[str] = set()
    result: list[dict] = []
    for directory in _sig_search_dirs():
        try:
            entries = sorted(os.listdir(directory))
        except Exception:
            continue
        for entry in entries:
            if not entry.lower().endswith(".sig"):
                continue
            key = os.path.splitext(entry)[0].lower()
            if key in seen:
                continue
            seen.add(key)
            path = os.path.join(directory, entry)
            description = None
            try:
                description = ida_funcs.get_idasgn_title(path)
            except Exception:
                description = None
            if not description:
                try:
                    description = ida_funcs.get_idasgn_title(key)
                except Exception:
                    description = None
            try:
                size = os.path.getsize(path)
            except Exception:
                size = None
            result.append({
                "name": key,
                "file": entry,
                "path": path,
                "description": description or None,
                "size_bytes": size,
                "state": states.get(key, "not_applied"),
                "applied": states.get(key) in ("applied", "being_applied"),
            })
    
    for key, label in states.items():
        if key not in seen:
            result.append({
                "name": key,
                "file": key + ".sig",
                "path": None,
                "description": None,
                "size_bytes": None,
                "state": label,
                "applied": label in ("applied", "being_applied"),
            })
    result.sort(key=lambda e: e["name"])
    return result

def _resolve_sig_name(name: str) -> tuple[str, Optional[str]]:
    raw = (name or "").strip().strip('"')
    if not raw:
        raise IDAError("apply_signature: empty signature name")
    if os.path.isabs(raw) and os.path.isfile(raw):
        return raw, raw
    key = os.path.splitext(os.path.basename(raw))[0].lower()
    for entry in _enumerate_sig_files():
        if entry["name"] == key:
            return (entry["path"] or entry["file"]), entry["path"]
    
    return (raw if raw.lower().endswith(".sig") else raw + ".sig"), None

def _apply_one_signature(sig_name: str) -> dict:
    arg, path = _resolve_sig_name(sig_name)
    before = _function_name_snapshot()
    try:
        planned = ida_funcs.plan_to_apply_idasgn(arg)
    except AttributeError:
        raise IDAError(
            "ida_funcs.plan_to_apply_idasgn is not available in this IDA build; "
            "FLIRT signatures cannot be applied over MCP here."
        )
    except Exception as e:
        raise IDAError(f"plan_to_apply_idasgn('{arg}') raised: {e}")
    if not planned:
        raise IDAError(
            f"IDA refused signature '{sig_name}' (resolved to '{arg}'). "
            "The file was not found in any sig/ directory, or it does not match this "
            "processor/file type. Call list_signature_files to see valid names."
        )
    ida_auto.auto_wait()
    after = _function_name_snapshot()
    newly = _diff_named(before, after)
    return {
        "signature": os.path.splitext(os.path.basename(arg))[0],
        "resolved_path": path,
        "planned": int(planned),
        "functions_before": len(before),
        "functions_after": len(after),
        "named_before": _count_named(before),
        "named_after": _count_named(after),
        "newly_named_count": len(newly),
        "newly_named_sample": [e["new_name"] for e in newly[:40]],
        "newly_named": newly[:200],
        "state_after": _applied_signature_states().get(
            os.path.splitext(os.path.basename(arg))[0].lower(), "unknown"),
    }

def _detect_toolchain_profile() -> dict:
    profile: dict = {
        "compiler_id": None,
        "compiler": "unknown",
        "bits": 32,
        "filetype": None,
        "procname": None,
        "runtime_hints": [],
    }
    try:
        profile["bits"] = 64 if ida_ida.inf_is_64bit() else 32
    except Exception:
        pass
    try:
        profile["procname"] = ida_ida.inf_get_procname()
    except Exception:
        pass
    try:
        profile["filetype"] = int(ida_ida.inf_get_filetype())
    except Exception:
        pass
    try:
        cc = ida_ida.inf_get_cc_id()
        profile["compiler_id"] = int(cc)
        profile["compiler"] = ida_typeinf.get_compiler_name(cc) or "unknown"
    except Exception:
        pass
    hints = profile["runtime_hints"]
    for segname in (".gopclntab", ".go.buildinfo"):
        try:
            if ida_segment.get_segm_by_name(segname) is not None:
                hints.append("golang")
                break
        except Exception:
            pass
    for segname in ("__swift5_types", "__swift5_proto"):
        try:
            if ida_segment.get_segm_by_name(segname) is not None:
                hints.append("swift")
                break
        except Exception:
            pass
    try:
        comp_name = (profile["compiler"] or "").lower()
    except Exception:
        comp_name = ""
    if "visual" in comp_name or "microsoft" in comp_name:
        hints.append("msvc")
    elif "gnu" in comp_name:
        hints.append("gnu")
    elif "borland" in comp_name or "delphi" in comp_name:
        hints.append("borland")
    elif "watcom" in comp_name:
        hints.append("watcom")
    return profile



_SIG_CANDIDATES_MSVC64 = ["vc64rtf", "vc64_14", "vc64ucrt", "vc64seh", "mssdk64"]
_SIG_CANDIDATES_MSVC64_EXTRA = ["vc64extra", "vc64atl", "vc64mfc", "msddk64", "ms64wdk"]
_SIG_CANDIDATES_MSVC32 = ["vc32rtf", "vc32_14", "vc32ucrt", "vcseh", "mssdk32"]
_SIG_CANDIDATES_MSVC32_EXTRA = ["vcextra", "vc7atl", "vc8atl", "vc32mfc", "msddk32", "ms32wdk"]
_SIG_CANDIDATES_GNU = ["gcc32rtf", "libc"]
_SIG_CANDIDATES_GO = ["go_std_abi0", "go_std_abiinternal"]
_SIG_CANDIDATES_BORLAND = ["bcb5rt", "delphi", "bds", "bds2007", "bdsext"]
_SIG_CANDIDATES_WATCOM = ["wa32rto", "wa32rtd", "wa32rtw"]

def _candidate_signatures(profile: dict, available: set[str], include_extras: bool) -> list[str]:
    hints = profile.get("runtime_hints") or []
    bits = profile.get("bits", 32)
    filetype = profile.get("filetype")
    
    
    f_pe = getattr(ida_ida, "f_PE", None)
    f_elf = getattr(ida_ida, "f_ELF", None)
    candidates: list[str] = []
    if "golang" in hints:
        candidates += _SIG_CANDIDATES_GO
    if "msvc" in hints or (f_pe is not None and filetype == int(f_pe)):
        if bits == 64:
            candidates += _SIG_CANDIDATES_MSVC64
            if include_extras:
                candidates += _SIG_CANDIDATES_MSVC64_EXTRA
        else:
            candidates += _SIG_CANDIDATES_MSVC32
            if include_extras:
                candidates += _SIG_CANDIDATES_MSVC32_EXTRA
    if "gnu" in hints or (f_elf is not None and filetype == int(f_elf)):
        candidates += _SIG_CANDIDATES_GNU
    if "borland" in hints:
        candidates += _SIG_CANDIDATES_BORLAND
    if "watcom" in hints:
        candidates += _SIG_CANDIDATES_WATCOM
    ordered: list[str] = []
    for name in candidates:
        if name in available and name not in ordered:
            ordered.append(name)
    return ordered

def _loaded_type_libraries() -> list[dict]:
    result: list[dict] = []
    try:
        idati = ida_typeinf.get_idati()
    except Exception as e:
        raise IDAError(f"ida_typeinf.get_idati() failed: {e}")
    if idati is None:
        raise IDAError("No type library is attached to this database (get_idati() returned None)")
    try:
        nbases = int(idati.nbases)
    except Exception:
        nbases = 0
    for i in range(nbases):
        try:
            base = idati.base(i)
        except Exception:
            base = None
        if base is None:
            continue
        result.append({
            "name": getattr(base, "name", None),
            "description": getattr(base, "desc", None),
        })
    return result

def _available_type_libraries() -> list[str]:
    names: set[str] = set()
    dirs: list[str] = []
    try:
        procname = ida_ida.inf_get_procname() or "pc"
    except Exception:
        procname = "pc"
    try:
        flags = ida_diskio.IDA_SUBDIR_IDP | ida_diskio.IDA_SUBDIR_ONLY_EXISTING
        dirs.extend(ida_diskio.get_ida_subdirs("til", flags))
    except Exception:
        pass
    for extra in (ida_diskio.idadir("til"), os.path.join(ida_diskio.idadir("til"), procname)):
        if extra not in dirs:
            dirs.append(extra)
    try:
        user_til = os.path.join(ida_diskio.get_user_idadir(), "til")
        dirs.append(user_til)
        dirs.append(os.path.join(user_til, procname))
    except Exception:
        pass
    for directory in dirs:
        try:
            for entry in os.listdir(str(directory)):
                if entry.lower().endswith(".til"):
                    names.add(os.path.splitext(entry)[0])
        except Exception:
            continue
    return sorted(names)

def _read_source_blob(source: Optional[str], source_b64: Optional[str], file_path: Optional[str]) -> tuple[str, str]:
    import base64 as _base64
    if source_b64:
        try:
            decoded = _base64.b64decode(source_b64, validate=False).decode("utf-8", errors="strict")
        except Exception as e:
            raise IDAError(f"source_b64 decode failed (must be base64 of UTF-8 text): {e}")
        return decoded, "source_b64"
    if source and source.strip():
        return source, "source"
    if file_path and file_path.strip():
        path = file_path.strip().strip('"')
        if not os.path.isfile(path):
            raise IDAError(f"header file not found: {path}")
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(), f"file:{path}"
        except Exception as e:
            raise IDAError(f"failed to read header file {path}: {e}")
    raise IDAError("no source given: provide exactly one of `source`, `source_b64` or `file_path`")

def _split_c_decls(source: str) -> tuple[str, list[str]]:
    prelude: list[str] = []
    out: list[str] = []
    i = 0
    n = len(source)
    at_line_start = True
    while i < n:
        c = source[i]
        if c == "\n":
            out.append("\n")
            at_line_start = True
            i += 1
            continue
        if c in " \t\r":
            out.append(c)
            i += 1
            continue
        if at_line_start and c == "#":
            j = i
            while j < n:
                if source[j] == "\n" and (j == 0 or source[j - 1] != "\\"):
                    break
                j += 1
            prelude.append(source[i:j])
            i = j
            continue
        at_line_start = False
        if c == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and source[i + 1] == "*":
            end = source.find("*/", i + 2)
            i = n if end < 0 else end + 2
            out.append(" ")
            continue
        if c in "\"'":
            quote = c
            j = i + 1
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == quote:
                    j += 1
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue
        out.append(c)
        i += 1

    body = "".join(out)
    decls: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(body):
        if ch in "{([":
            depth += 1
        elif ch in "})]":
            depth = max(0, depth - 1)
        elif ch == ";" and depth == 0:
            chunk = body[start:idx + 1].strip()
            if chunk:
                decls.append(chunk)
            start = idx + 1
    tail = body[start:].strip()
    if tail:
        decls.append(tail)
    return "\n".join(prelude), decls

def _local_type_names() -> set[str]:
    names: set[str] = set()
    try:
        idati = ida_typeinf.get_idati()
        count = ida_typeinf.get_ordinal_count(idati)
    except Exception:
        return names
    for ordinal in range(1, int(count) + 1):
        try:
            name = ida_typeinf.get_numbered_type_name(idati, ordinal)
        except Exception:
            name = None
        if name:
            names.add(name)
    return names

def _resolve_func_ea(address_or_name: str) -> int:
    text = str(address_or_name).strip()
    if not text:
        raise IDAError("empty address_or_name")
    ea = idaapi.BADADDR
    try:
        ea = parse_address(text)
    except IDAError:
        ea = idaapi.BADADDR
    if ea == idaapi.BADADDR or idaapi.get_func(ea) is None:
        by_name = ida_name.get_name_ea(idaapi.BADADDR, text)
        if by_name != idaapi.BADADDR:
            ea = by_name
    if ea == idaapi.BADADDR:
        raise IDAError(f"could not resolve '{address_or_name}' to an address or known name")
    func = idaapi.get_func(ea)
    if func is None:
        raise IDAError(f"'{address_or_name}' resolves to {hex(ea)} which is not inside a function")
    return func.start_ea

def _normalize_prototype_entry(entry) -> tuple[str, str]:
    if isinstance(entry, dict):
        target = (entry.get("address_or_name") or entry.get("address")
                  or entry.get("name") or entry.get("ea"))
        proto = entry.get("prototype") or entry.get("proto") or entry.get("type")
    elif isinstance(entry, (list, tuple)) and len(entry) == 2:
        target, proto = entry[0], entry[1]
    else:
        raise IDAError(f"unsupported entry shape: {repr(entry)[:120]}")
    if not target or not proto:
        raise IDAError(f"entry is missing address_or_name or prototype: {repr(entry)[:120]}")
    return str(target), str(proto)

@jsonrpc
@idaread
def list_signature_files() -> dict:
    files = _enumerate_sig_files()
    dirs = _sig_search_dirs()
    applied = [f for f in files if f["applied"]]
    return {
        "search_directories": dirs,
        "total": len(files),
        "applied_count": len(applied),
        "applied": [f["name"] for f in applied],
        "signatures": files,
    }

@jsonrpc
@idawrite
def apply_signature(
    signature_name: Annotated[str, "Signature name as reported by list_signature_files (e.g. 'vc64rtf'), a file name ('vc64rtf.sig'), or an absolute path to a .sig file"],
) -> dict:
    result = _apply_one_signature(signature_name)
    if result["newly_named_count"] == 0:
        result["verdict"] = (
            "Signature was accepted and analysis completed, but ZERO functions were "
            "renamed. This signature does not match this binary's runtime/compiler."
        )
    else:
        result["verdict"] = (
            f"{result['newly_named_count']} function(s) went from an auto-generated name "
            f"to a real library name."
        )
    return result

@jsonrpc
@idawrite
def auto_resolve_library_code(
    include_extras: Annotated[Optional[bool], "Also apply the larger optional signature sets (MFC/ATL/DDK/extra CRT). Slower, occasionally noisy. Default false."],
    load_pdb: Annotated[Optional[bool], "Also attempt to run IDA's PDB plugin to load debug symbols for the input file. Default true."],
    signature_names: Annotated[Optional[list], "Explicit ordered list of signature names to apply instead of the auto-detected set. Leave empty to auto-detect from the compiler/runtime fingerprint."],
) -> dict:
    extras = bool(include_extras) if include_extras is not None else False
    want_pdb = True if load_pdb is None else bool(load_pdb)

    profile = _detect_toolchain_profile()
    available_entries = _enumerate_sig_files()
    available = {e["name"] for e in available_entries}

    if signature_names:
        requested = [str(s).strip() for s in signature_names if str(s).strip()]
        selection_reason = "caller-supplied signature list"
    else:
        requested = _candidate_signatures(profile, available, extras)
        selection_reason = (
            f"auto-detected from compiler='{profile.get('compiler')}', "
            f"bits={profile.get('bits')}, hints={profile.get('runtime_hints')}"
        )

    before_all = _function_name_snapshot()

    applied: list[dict] = []
    failed: list[dict] = []
    for name in requested:
        try:
            res = _apply_one_signature(name)
        except IDAError as e:
            failed.append({"signature": name, "error": e.message})
            continue
        except Exception as e:
            failed.append({"signature": name, "error": f"{type(e).__name__}: {e}"})
            continue
        applied.append({
            "signature": res["signature"],
            "newly_named_count": res["newly_named_count"],
            "sample": res["newly_named_sample"][:12],
        })

    
    
    
    pdb_report: dict = {
        "attempted": want_pdb,
        "plugin_ran": False,
        "functions_named_by_pdb": None,
        "detail": None,
    }
    if want_pdb:
        try:
            pdb_before = _function_name_snapshot()
            
            ok = ida_loader.load_and_run_plugin("pdb", 1)
            ida_auto.auto_wait()
            pdb_report["plugin_ran"] = bool(ok)
            pdb_report["functions_named_by_pdb"] = len(
                _diff_named(pdb_before, _function_name_snapshot()))
            pdb_report["detail"] = (
                "pdb plugin ran; functions_named_by_pdb is the measured number of "
                "functions it renamed (0 means no matching PDB was found or it added "
                "nothing new)."
                if ok else
                "pdb plugin could not be loaded or refused to run (no symbol path "
                "configured, or the plugin is disabled). No symbols were loaded."
            )
        except Exception as e:
            pdb_report["detail"] = f"pdb plugin invocation raised: {type(e).__name__}: {e}"

    after_all = _function_name_snapshot()
    newly = _diff_named(before_all, after_all)

    named_before = _count_named(before_all)
    named_after = _count_named(after_all)

    not_done: list[str] = []
    if not requested:
        not_done.append(
            "No signature set matched the detected toolchain. Call list_signature_files "
            "and pass signature_names explicitly."
        )
    if failed:
        not_done.append(f"{len(failed)} signature(s) were rejected by IDA (see signatures_failed).")
    if want_pdb and not pdb_report["plugin_ran"]:
        not_done.append("The PDB plugin did not run, so no debug symbols were loaded.")
    elif want_pdb and not pdb_report["functions_named_by_pdb"]:
        not_done.append("The PDB plugin ran but renamed no function: no matching PDB was found.")
    if not newly:
        not_done.append("No function was renamed: library code in this binary is still unresolved.")

    return {
        "toolchain": profile,
        "selection_reason": selection_reason,
        "signatures_requested": requested,
        "signatures_applied": applied,
        "signatures_failed": failed,
        "pdb": pdb_report,
        "functions_total_before": len(before_all),
        "functions_total_after": len(after_all),
        "named_before": named_before,
        "named_after": named_after,
        "total_newly_named": len(newly),
        "newly_named_sample": [e["new_name"] for e in newly[:60]],
        "still_unnamed": sum(1 for ea, nm in after_all.items() if _is_unresolved_func_name(ea, nm)),
        "could_not_do": not_done,
    }

@jsonrpc
@idawrite
def lumina_pull(
    function_addresses: Annotated[Optional[list], "Addresses (hex strings or ints) of specific functions to pull metadata for. Leave empty to pull for the whole database."],
) -> dict:
    try:
        import ida_lumina as _ida_lumina
    except Exception as e:
        raise IDAError(
            "Lumina is not available in this IDA installation (ida_lumina could not be "
            f"imported: {e}). Lumina requires IDA Pro/Professional with a Lumina-enabled "
            "license."
        )

    action = "LuminaPullMd" if function_addresses else "LuminaPullAllMds"
    try:
        state = ida_kernwin.get_action_state(action)
    except Exception as e:
        raise IDAError(f"Cannot query UI action '{action}' in this IDA build: {e}")
    if not state or not state[0]:
        raise IDAError(
            f"The Lumina action '{action}' is not registered in this IDA build. Lumina is "
            "either disabled in your configuration or unsupported by this license."
        )
    disabled_states = {
        getattr(ida_kernwin, "AST_DISABLE_ALWAYS", 4),
        getattr(ida_kernwin, "AST_DISABLE_FOR_IDB", 5),
        getattr(ida_kernwin, "AST_DISABLE_FOR_WIDGET", 6),
        getattr(ida_kernwin, "AST_DISABLE", 7),
    }
    if len(state) > 1 and state[1] in disabled_states:
        raise IDAError(
            f"The Lumina action '{action}' is registered but DISABLED right now "
            f"(action_state={state[1]}). Lumina is switched off in the configuration, the "
            "license does not cover it, or no database is loaded. Nothing was pulled — "
            "running it would have reported 'nothing changed' instead of an error."
        )

    
    
    connection_detail = None
    probe = getattr(_ida_lumina, "get_server_connection2", None) or getattr(
        _ida_lumina, "get_server_connection", None)
    if probe is not None:
        try:
            conn = probe(0) if probe.__name__.endswith("2") else probe()
            connection_detail = "connected" if conn is not None else "no active connection"
        except Exception as e:
            connection_detail = f"probe failed: {type(e).__name__}: {e}"

    targets: list[int] = []
    errors: list[str] = []
    if function_addresses:
        for item in function_addresses:
            try:
                targets.append(_resolve_func_ea(item))
            except IDAError as e:
                errors.append(e.message)

    before = _function_name_snapshot()
    
    
    
    proto_scope = list(targets) if targets else sorted(before.keys())
    proto_truncated = len(proto_scope) > _LUMINA_PROTO_SNAPSHOT_CAP
    if proto_truncated:
        proto_scope = proto_scope[:_LUMINA_PROTO_SNAPSHOT_CAP]
    before_protos: dict[int, str] = {}
    for ea in proto_scope:
        func = idaapi.get_func(ea)
        if func is not None:
            before_protos[ea] = get_prototype(func) or ""

    ran = 0
    if targets:
        for ea in targets:
            try:
                ida_kernwin.jumpto(ea)
                if ida_kernwin.process_ui_action(action):
                    ran += 1
                else:
                    errors.append(f"process_ui_action('{action}') returned false at {hex(ea)}")
            except Exception as e:
                errors.append(f"{hex(ea)}: {type(e).__name__}: {e}")
    elif function_addresses:
        raise IDAError(
            "None of the supplied function_addresses could be resolved: " + "; ".join(errors))
    else:
        try:
            if ida_kernwin.process_ui_action(action):
                ran = 1
            else:
                errors.append(f"process_ui_action('{action}') returned false")
        except Exception as e:
            raise IDAError(f"Lumina pull failed: {type(e).__name__}: {e}")

    ida_auto.auto_wait()

    after = _function_name_snapshot()
    
    
    
    renamed = [
        {"address": hex(ea), "old_name": before.get(ea), "new_name": name}
        for ea, name in sorted(after.items())
        if before.get(ea, name) != name
    ]
    newly_resolved = _diff_named(before, after)
    retyped: list[dict] = []
    for ea in before_protos:
        func = idaapi.get_func(ea)
        if func is None:
            continue
        new_proto = get_prototype(func) or ""
        old_proto = before_protos.get(ea, "")
        if new_proto and new_proto != old_proto:
            retyped.append({"address": hex(ea), "prototype": new_proto})

    result = {
        "scope": "selected_functions" if targets else "whole_database",
        "requested_functions": len(targets) if function_addresses else len(before),
        "actions_dispatched": ran,
        "connection": connection_detail,
        "functions_renamed": len(renamed),
        "renamed_sample": [e["new_name"] for e in renamed[:60]],
        "newly_resolved_count": len(newly_resolved),
        "functions_retyped": len(retyped),
        "retyped_sample": retyped[:30],
        "prototype_check_scope": len(before_protos),
        "prototype_check_truncated": proto_truncated,
        "prototype_check_note": (
            f"Only the first {len(before_protos)} functions were checked for prototype "
            "changes; functions_retyped is a lower bound. Pass function_addresses to "
            "check specific functions exactly."
            if proto_truncated else None
        ),
        "errors": errors,
    }
    if not renamed and not retyped:
        result["verdict"] = (
            "Lumina ran but nothing changed: either the server has no metadata for these "
            "functions, or the pull did not reach the server. Check the IDA Output window."
        )
    else:
        result["verdict"] = (
            f"Lumina updated {len(renamed)} name(s) and {len(retyped)} prototype(s)."
        )
    return result

@jsonrpc
@idawrite
def load_type_library(
    til_name: Annotated[Optional[str], "Type library name without extension, e.g. 'mssdk64', 'ntapi64_win10', 'vc10_64', 'gnulnx_x64'. Leave empty to only list the currently loaded and available libraries."],
) -> dict:
    available = _available_type_libraries()
    if not til_name or not str(til_name).strip():
        return {
            "action": "list",
            "loaded": _loaded_type_libraries(),
            "available_on_disk": available,
            "hint": "Call again with til_name set to one of available_on_disk to load it.",
        }

    name = str(til_name).strip().strip('"')
    base = os.path.splitext(os.path.basename(name))[0]
    loaded_before = {e["name"] for e in _loaded_type_libraries() if e.get("name")}

    try:
        flags = ida_typeinf.ADDTIL_DEFAULT | ida_typeinf.ADDTIL_SILENT
        code = ida_typeinf.add_til(base, flags)
    except AttributeError:
        raise IDAError(
            "ida_typeinf.add_til is not available in this IDA build; type libraries cannot "
            "be loaded over MCP here."
        )
    except Exception as e:
        raise IDAError(f"add_til('{base}') raised: {type(e).__name__}: {e}")

    labels = {
        getattr(ida_typeinf, "ADDTIL_FAILED", 0): "failed",
        getattr(ida_typeinf, "ADDTIL_OK", 1): "ok",
        getattr(ida_typeinf, "ADDTIL_COMP", 2): "ok_with_compiler_mismatch",
        getattr(ida_typeinf, "ADDTIL_ABORTED", 3): "aborted",
    }
    status = labels.get(code, f"code_{code}")

    if status in ("failed", "aborted"):
        close = [n for n in available if base.lower() in n.lower() or n.lower() in base.lower()]
        raise IDAError(
            f"IDA refused to load type library '{base}' (status={status}). "
            f"Similar names on disk: {close if close else 'none'}. "
            f"Call load_type_library with no name to list all available libraries."
        )

    loaded_after = _loaded_type_libraries()
    newly = [e for e in loaded_after if e.get("name") and e["name"] not in loaded_before]
    return {
        "action": "load",
        "requested": base,
        "status": status,
        "note": (
            "Compiler of the type library does not exactly match the database compiler; "
            "types were still loaded but verify calling conventions."
            if status == "ok_with_compiler_mismatch" else None
        ),
        "newly_attached": newly,
        "already_attached": base in loaded_before,
        "loaded": loaded_after,
    }

@jsonrpc
@idawrite
def parse_c_header(
    source: Annotated[Optional[str], "Raw C declarations as text. Fragile over MCP transport if it contains newlines/quotes — prefer source_b64."],
    source_b64: Annotated[Optional[str], "Base64-encoded UTF-8 C declarations. Use this for anything multi-line. Wins over `source` if both are given."],
    file_path: Annotated[Optional[str], "Absolute path to a .h file to read and parse. Used only if neither source nor source_b64 is given."],
    relaxed: Annotated[Optional[bool], "Enable relaxed parsing (HTI_RELAXED), which tolerates some non-standard constructs. Default false."],
) -> dict:
    text, origin = _read_source_blob(source, source_b64, file_path)
    if not text.strip():
        raise IDAError("parse_c_header: source is empty after decoding")

    
    
    
    
    
    
    flags = ida_typeinf.HTI_DCL
    if relaxed:
        flags |= getattr(ida_typeinf, "HTI_RELAXED", 0)

    before_types = _local_type_names()
    errors, messages = parse_decls_ctypes(text, flags)
    after_types = _local_type_names()
    types_added = sorted(after_types - before_types)

    per_declaration: list[dict] = []
    per_declaration_truncated = False
    if errors > 0:
        prelude, chunks = _split_c_decls(text)
        
        
        
        if len(chunks) > _PER_DECL_PROBE_CAP:
            per_declaration_truncated = True
            chunks = chunks[:_PER_DECL_PROBE_CAP]
        for chunk in chunks:
            probe_before = _local_type_names()
            probe_src = (prelude + "\n" + chunk) if prelude else chunk
            try:
                chunk_errors, chunk_messages = parse_decls_ctypes(probe_src, flags)
            except Exception as e:
                chunk_errors, chunk_messages = 1, [f"{type(e).__name__}: {e}"]
            probe_after = _local_type_names()
            per_declaration.append({
                "declaration": chunk if len(chunk) <= 300 else chunk[:300] + " ...",
                "ok": chunk_errors == 0,
                "errors": int(chunk_errors),
                "messages": chunk_messages,
                "types_added": sorted(probe_after - probe_before),
            })
        types_added = sorted(_local_type_names() - before_types)

    result = {
        "origin": origin,
        "source_bytes": len(text),
        "errors": int(errors),
        "messages": messages,
        "types_added_count": len(types_added),
        "types_added": types_added[:400],
        "per_declaration": per_declaration,
        "per_declaration_truncated": per_declaration_truncated,
        "per_declaration_note": (
            f"Only the first {_PER_DECL_PROBE_CAP} declarations were re-checked "
            "individually; a failing declaration after that point is not listed. Split "
            "the header and re-run to localise the rest."
            if per_declaration_truncated else None
        ),
    }
    if errors > 0:
        failed = [d["declaration"] for d in per_declaration if not d["ok"]]
        result["verdict"] = (
            f"PARTIAL: IDA reported {errors} error(s). {len(types_added)} type(s) were still "
            f"committed to the IDB. {len(failed)} declaration(s) failed the per-declaration "
            "re-check — see per_declaration for the exact parser errors."
        )
    elif not types_added:
        result["verdict"] = (
            "Parsed without errors but no new local type appeared. The declarations were "
            "probably already present, or contained only function prototypes that do not "
            "create named local types."
        )
    else:
        result["verdict"] = f"OK: {len(types_added)} type(s) added to the local types."
    return result

@jsonrpc
@idawrite
def apply_prototypes_bulk(
    entries: Annotated[Optional[list], "List of {\"address_or_name\": \"0x140001000\" or \"CreateFileW\", \"prototype\": \"int __fastcall f(int a, char *b)\"} objects. Two-element [address, prototype] arrays are also accepted."],
    entries_json: Annotated[Optional[str], "The same list encoded as a JSON string, for clients that cannot send nested arrays. Wins over `entries` if both are given."],
) -> dict:
    if entries_json and str(entries_json).strip():
        try:
            entries = json.loads(entries_json)
        except Exception as e:
            raise IDAError(f"entries_json is not valid JSON: {e}")
    if not entries:
        raise IDAError("apply_prototypes_bulk: no entries given (provide `entries` or `entries_json`)")
    if not isinstance(entries, list):
        raise IDAError(f"apply_prototypes_bulk: entries must be a list, got {type(entries).__name__}")

    applied: list[dict] = []
    failures: list[dict] = []
    touched: list[int] = []

    for index, raw in enumerate(entries):
        try:
            target, proto = _normalize_prototype_entry(raw)
        except IDAError as e:
            failures.append({"index": index, "entry": repr(raw)[:160], "error": e.message})
            continue

        try:
            ea = _resolve_func_ea(target)
        except IDAError as e:
            failures.append({"index": index, "address_or_name": target, "prototype": proto, "error": e.message})
            continue

        old_prototype = None
        func = idaapi.get_func(ea)
        if func is not None:
            old_prototype = get_prototype(func)

        try:
            tif = ida_typeinf.tinfo_t(proto, None, ida_typeinf.PT_SIL)
        except Exception as e:
            failures.append({
                "index": index, "address": hex(ea), "address_or_name": target,
                "prototype": proto,
                "error": f"failed to parse prototype: {type(e).__name__}: {e}",
            })
            continue

        if not tif.is_func():
            failures.append({
                "index": index, "address": hex(ea), "address_or_name": target,
                "prototype": proto,
                "error": "parsed declaration is not a function type",
            })
            continue

        try:
            
            
            
            
            ok = ida_typeinf.apply_tinfo(
                ea, tif, getattr(ida_typeinf, "TINFO_DEFINITE", 1))
        except Exception as e:
            failures.append({
                "index": index, "address": hex(ea), "address_or_name": target,
                "prototype": proto, "error": f"apply_tinfo raised: {type(e).__name__}: {e}",
            })
            continue

        if not ok:
            failures.append({
                "index": index, "address": hex(ea), "address_or_name": target,
                "prototype": proto,
                "error": "apply_tinfo returned false (IDA rejected the type for this function)",
            })
            continue

        func = idaapi.get_func(ea)
        new_prototype = get_prototype(func) if func is not None else None
        applied.append({
            "index": index,
            "address": hex(ea),
            "address_or_name": target,
            "old_prototype": old_prototype,
            "new_prototype": new_prototype or proto,
        })
        touched.append(ea)

    try:
        refresh_decompiler_widget()
    except Exception:
        pass

    return {
        "total": len(entries),
        "applied_count": len(applied),
        "failed_count": len(failures),
        "applied": applied,
        "failures": failures,
        "note": (
            "Prototypes were applied one by one; the IDB now contains exactly the entries "
            "listed under `applied`. Decompiler pseudocode for those functions is "
            "regenerated on the next decompile_function call."
        ),
    }

































_DBG_MAX_MEM_READ = 4096          
_DBG_MAX_MEM_WRITE = 4096         
_DBG_TRACE_HARD_CAP = 20000       
_DBG_TRACE_DEFAULT_ENTRIES = 5000
_DBG_TRACE_DEFAULT_INSNS = 20000
_DBG_DEFAULT_TIMEOUT = 30         
_DBG_MAX_TIMEOUT = 600            
_DBG_DEFAULT_MAX_RESUMES = 512

_DSTATE_NOTASK = getattr(ida_dbg, "DSTATE_NOTASK", 0)
_DSTATE_SUSP = getattr(ida_dbg, "DSTATE_SUSP", -1)
_DSTATE_RUN = getattr(ida_dbg, "DSTATE_RUN", 1)
_DEC_TIMEOUT = getattr(ida_dbg, "DEC_TIMEOUT", 0)

_DBG_GP_REGS_64 = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "efl",
]
_DBG_GP_REGS_32 = [
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "efl",
]


_DBG_SUBREG_PARENT = {
    "eax": ("rax", 4, False), "ax": ("rax", 2, False), "al": ("rax", 1, False), "ah": ("rax", 1, True),
    "ebx": ("rbx", 4, False), "bx": ("rbx", 2, False), "bl": ("rbx", 1, False), "bh": ("rbx", 1, True),
    "ecx": ("rcx", 4, False), "cx": ("rcx", 2, False), "cl": ("rcx", 1, False), "ch": ("rcx", 1, True),
    "edx": ("rdx", 4, False), "dx": ("rdx", 2, False), "dl": ("rdx", 1, False), "dh": ("rdx", 1, True),
    "esi": ("rsi", 4, False), "si": ("rsi", 2, False), "sil": ("rsi", 1, False),
    "edi": ("rdi", 4, False), "di": ("rdi", 2, False), "dil": ("rdi", 1, False),
    "ebp": ("rbp", 4, False), "bp": ("rbp", 2, False), "bpl": ("rbp", 1, False),
    "esp": ("rsp", 4, False), "sp": ("rsp", 2, False), "spl": ("rsp", 1, False),
    "r8d": ("r8", 4, False), "r8w": ("r8", 2, False), "r8b": ("r8", 1, False),
    "r9d": ("r9", 4, False), "r9w": ("r9", 2, False), "r9b": ("r9", 1, False),
    "r10d": ("r10", 4, False), "r10w": ("r10", 2, False), "r10b": ("r10", 1, False),
    "r11d": ("r11", 4, False), "r11w": ("r11", 2, False), "r11b": ("r11", 1, False),
    "r12d": ("r12", 4, False), "r12w": ("r12", 2, False), "r12b": ("r12", 1, False),
    "r13d": ("r13", 4, False), "r13w": ("r13", 2, False), "r13b": ("r13", 1, False),
    "r14d": ("r14", 4, False), "r14w": ("r14", 2, False), "r14b": ("r14", 1, False),
    "r15d": ("r15", 4, False), "r15w": ("r15", 2, False), "r15b": ("r15", 1, False),
}


def _dbg_state() -> int:
    try:
        return int(ida_dbg.get_process_state())
    except Exception:
        return _DSTATE_NOTASK


def _dbg_state_name(state: int) -> str:
    if state == _DSTATE_NOTASK:
        return "no_process"
    if state == _DSTATE_SUSP:
        return "suspended"
    if state == _DSTATE_RUN:
        return "running"
    return f"unknown({state})"


def _dbg_require_active() -> None:
    dbg_ensure_running()
    state = _dbg_state()
    if state == _DSTATE_NOTASK:
        raise IDAError(
            "No debugged process is active. A debugger backend is selected but nothing is "
            "running. Use dbg_start_process() first."
        )


def _dbg_require_suspended(what: str) -> None:
    _dbg_require_active()
    state = _dbg_state()
    if state != _DSTATE_SUSP:
        raise IDAError(
            f"{what} requires a suspended process, but the process state is "
            f"'{_dbg_state_name(state)}'. Suspend it first (hit a breakpoint, or use "
            f"dbg_run_until_address_hit)."
        )


def _dbg_clamp_timeout(timeout_seconds) -> int:
    if timeout_seconds is None:
        return _DBG_DEFAULT_TIMEOUT
    try:
        value = int(timeout_seconds)
    except Exception:
        return _DBG_DEFAULT_TIMEOUT
    if value < 1:
        return 1
    return min(value, _DBG_MAX_TIMEOUT)


def _dbg_read(ea: int, size: int) -> Optional[bytes]:
    if size <= 0:
        return b""
    try:
        ida_dbg.invalidate_dbgmem_contents(ea, size)
    except Exception:
        pass
    try:
        data = ida_dbg.read_dbg_memory(ea, size)
    except Exception:
        return None
    if not data:
        return None
    try:
        return bytes(data)
    except Exception:
        return None


def _dbg_read_ptr(ea: int) -> Optional[int]:
    ptr_size = _ptr_size()
    data = _dbg_read(ea, ptr_size)
    if data is None or len(data) < ptr_size:
        return None
    return int.from_bytes(data[:ptr_size], "little")


def _dbg_ascii_render(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def _dbg_utf16_render(data: bytes) -> str:
    out: list = []
    for i in range(0, len(data) - 1, 2):
        wc = data[i] | (data[i + 1] << 8)
        
        
        
        if 0xD800 <= wc <= 0xDFFF:
            out.append(".")
        elif 32 <= wc < 0x7F or 0xA0 <= wc <= 0xFFFD:
            out.append(chr(wc))
        else:
            out.append(".")
    return "".join(out)


def _dbg_try_string(addr: int, max_len: int) -> Optional[dict]:
    if addr in (0,) or addr > 0xFFFFFFFFFFFFFFF0:
        return None
    limit = max(2, min(int(max_len or 256), 512))
    
    
    
    
    try:
        for _region in _dbg_memory_regions():
            if _region["start"] <= addr < _region["end"]:
                limit = max(2, min(limit, _region["end"] - addr))
                break
    except Exception:
        pass
    data = _dbg_read(addr, limit)
    if not data:
        
        probe = limit // 2
        while probe >= 8 and not data:
            data = _dbg_read(addr, probe)
            probe //= 2
    if not data:
        return None
    nul = data.find(b"\x00")
    if 0 < nul <= len(data):
        cand = data[:nul]
        if all((32 <= b < 127) or b in (9, 10, 13) for b in cand):
            try:
                return {"encoding": "ascii", "value": cand.decode("ascii", errors="replace"), "length": nul}
            except Exception:
                pass
    chars: list = []
    valid = True
    for i in range(0, len(data) - 1, 2):
        wc = data[i] | (data[i + 1] << 8)
        if wc == 0:
            break
        if wc < 0x20 and wc not in (9, 10, 13):
            valid = False
            break
        if 0x7F <= wc < 0xA0:
            valid = False
            break
        
        
        if 0xD800 <= wc <= 0xDFFF:
            valid = False
            break
        chars.append(wc)
        if len(chars) > 256:
            break
    if valid and len(chars) >= 2:
        try:
            return {"encoding": "utf-16-le", "value": "".join(chr(c) for c in chars), "length": len(chars)}
        except Exception:
            pass
    return None


def _dbg_module_at(ea: int) -> Optional[str]:
    try:
        info = ida_idd.modinfo_t()
        if ida_dbg.get_module_info(ea, info):
            return os.path.basename(str(info.name))
    except Exception:
        pass
    return None


def _dbg_symbol_at(ea: int) -> Optional[str]:
    try:
        name = idc.get_name(ea)
        if name:
            return name
    except Exception:
        pass
    try:
        name = ida_name.get_nice_colored_name(
            ea,
            ida_name.GNCN_NOCOLOR | ida_name.GNCN_NOLABEL | ida_name.GNCN_NOSEG | ida_name.GNCN_PREFDBG,
        )
        return name or None
    except Exception:
        return None


def _dbg_register_names() -> list:
    dbg = dbg_ensure_running()
    count = 0
    try:
        count = int(dbg.nregs)
    except Exception:
        count = 0
    if count <= 0:
        try:
            tid = ida_dbg.get_current_thread()
            count = len(ida_dbg.get_reg_vals(tid))
        except Exception:
            count = 0
    names: list = []
    for i in range(count):
        try:
            names.append(str(dbg.regs(i).name))
        except Exception:
            break
    return names


def _dbg_gp_reg_names() -> list:
    base = _DBG_GP_REGS_64 if _ptr_size() == 8 else _DBG_GP_REGS_32
    try:
        available = {n.lower() for n in _dbg_register_names()}
    except Exception:
        available = set()
    if not available:
        return list(base)
    picked = [r for r in base if r in available]
    return picked if picked else list(base)


def _dbg_get_reg(name: str) -> Optional[int]:
    try:
        value = ida_dbg.get_reg_val(name)
    except Exception:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return None


def _dbg_snapshot_regs(names: list) -> dict:
    out: dict = {}
    for name in names:
        value = _dbg_get_reg(name)
        if value is not None:
            out[name] = value
    return out


def _dbg_hexify_regs(snapshot: dict) -> dict:
    return {k: hex(v) for k, v in snapshot.items()}


def _dbg_thread_ip(tid: int) -> Optional[int]:
    dbg = ida_idd.get_dbg()
    if not dbg:
        return None
    try:
        regvals = ida_dbg.get_reg_vals(tid)
    except Exception:
        return None
    for index, rv in enumerate(regvals):
        try:
            reg_info = dbg.regs(index)
        except Exception:
            break
        if str(reg_info.name).lower() in ("rip", "eip", "pc"):
            try:
                value = rv.pyval(reg_info.dtype)
            except Exception:
                return None
            return value if isinstance(value, int) else None
    return None


def _dbg_memory_regions() -> list:
    out: list = []
    try:
        infos = ida_idd.meminfo_vec_t()
        if not ida_dbg.get_dbg_memory_info(infos):
            return out
    except Exception:
        return out
    for mi in infos:
        try:
            out.append({
                "start": int(mi.start_ea),
                "end": int(mi.end_ea),
                "perm": int(getattr(mi, "perm", 0) or 0),
                "name": str(getattr(mi, "name", "") or ""),
            })
        except Exception:
            continue
    return out


def _dbg_perm_string(perm: int) -> str:
    out = ""
    out += "r" if perm & 4 else "-"
    out += "w" if perm & 2 else "-"
    out += "x" if perm & 1 else "-"
    return out


def _dbg_region_for(ea: int) -> Optional[dict]:
    for region in _dbg_memory_regions():
        if region["start"] <= ea < region["end"]:
            return {
                "start": hex(region["start"]),
                "end": hex(region["end"]),
                "permissions": _dbg_perm_string(region["perm"]) if region["perm"] else "unknown",
                "name": region["name"] or None,
            }
    return None


def _dbg_disasm(ea: int) -> str:
    try:
        line = idaapi.generate_disasm_line(ea, getattr(idaapi, "GENDSM_FORCE_CODE", 0))
        if line:
            return ida_lines.tag_remove(line)
    except Exception:
        pass
    try:
        return idc.GetDisasm(ea) or ""
    except Exception:
        return ""


def _dbg_bpt_state(ea: int) -> tuple:
    try:
        bpt = ida_dbg.bpt_t()
        if ida_dbg.get_bpt(ea, bpt):
            return True, bool(int(bpt.flags) & int(ida_dbg.BPT_ENABLED))
    except Exception:
        pass
    target = hex(ea)
    for bpt_entry in list_breakpoints():
        if bpt_entry["ea"] == target:
            return True, bool(bpt_entry.get("enabled"))
    return False, False


def _dbg_add_temp_bpt(ea: int) -> dict:
    pre_existing, was_enabled = _dbg_bpt_state(ea)
    added = False
    re_enabled = False
    if not pre_existing:
        if not idaapi.add_bpt(ea, 0, idaapi.BPT_SOFT):
            raise IDAError(f"Failed to set temporary breakpoint at {hex(ea)}")
        added = True
    elif not was_enabled:
        try:
            ok = ida_dbg.enable_bpt(ea, True)
        except Exception as e:
            raise IDAError(
                f"A disabled breakpoint already exists at {hex(ea)} and enabling it failed "
                f"({type(e).__name__}: {e}); the address could never be reached."
            )
        if not ok:
            raise IDAError(
                f"A disabled breakpoint already exists at {hex(ea)} and it could not be enabled; "
                f"the address could never be reached. Enable or delete it first."
            )
        re_enabled = True
    return {
        "ea": ea,
        "pre_existing": pre_existing,
        "was_enabled": was_enabled,
        "added": added,
        "re_enabled": re_enabled,
    }


def _dbg_drop_temp_bpt(book: dict, keep: bool) -> bool:
    if keep:
        return False
    if book.get("re_enabled"):
        try:
            ida_dbg.enable_bpt(book["ea"], False)
        except Exception:
            pass
        return False
    if not book.get("added"):
        return False
    try:
        return bool(idaapi.del_bpt(book["ea"]))
    except Exception:
        return False


def _dbg_run_to_ea(ea: int, timeout_seconds: int, max_resumes: int, accept_current: bool = False) -> dict:
    started = time.time()
    deadline = started + timeout_seconds
    resumes = 0
    hit = False
    reason = "timeout"
    events: list = []
    started_at_address = False
    if _dbg_state() == _DSTATE_SUSP:
        try:
            entry_ip = ida_dbg.get_ip_val()
        except Exception:
            entry_ip = None
        if entry_ip is not None and entry_ip == ea:
            started_at_address = True
            if accept_current:
                hit = True
                reason = "already_at_address"
    while not hit:
        now = time.time()
        if now >= deadline:
            reason = "timeout"
            break
        state = _dbg_state()
        if state == _DSTATE_NOTASK:
            reason = "process_exited"
            break
        flags = ida_dbg.WFNE_SUSP
        if state == _DSTATE_SUSP:
            if resumes >= max_resumes:
                reason = "resume_budget_exhausted"
                break
            flags |= ida_dbg.WFNE_CONT
            resumes += 1
        remaining = max(1, int(deadline - now))
        try:
            code = ida_dbg.wait_for_next_event(flags, remaining)
        except Exception as e:
            reason = f"wait_error: {type(e).__name__}: {e}"
            break
        events.append(int(code))
        if len(events) > 64:
            events = events[-64:]
        if code == _DEC_TIMEOUT:
            continue
        if code < 0:
            reason = "process_exited" if _dbg_state() == _DSTATE_NOTASK else f"debugger_error({int(code)})"
            break
        if _dbg_state() == _DSTATE_NOTASK:
            reason = "process_exited"
            break
        ip = ida_dbg.get_ip_val()
        if ip is not None and ip == ea:
            hit = True
            reason = "address_hit"
            break
    return {
        "hit": hit,
        "reason": reason,
        "started_at_address": started_at_address,
        "resumes": resumes,
        "max_resumes": max_resumes,
        "timeout_seconds": timeout_seconds,
        "elapsed_seconds": round(time.time() - started, 3),
        "last_event_codes": events[-8:],
        "process_state": _dbg_state_name(_dbg_state()),
    }


def _dbg_describe_pointer(value: int, depth: int, preview_bytes: int) -> dict:
    info: dict = {"value": hex(value)}
    if value == 0:
        info["readable"] = False
        info["note"] = "null"
        return info
    symbol = _dbg_symbol_at(value)
    if symbol:
        info["symbol"] = symbol
    module = _dbg_module_at(value)
    if module:
        info["module"] = module
    data = _dbg_read(value, max(0, min(int(preview_bytes or 32), 64)))
    if data is None:
        info["readable"] = False
        return info
    info["readable"] = True
    info["bytes_hex"] = data.hex()
    text = _dbg_try_string(value, 256)
    if text:
        info["string"] = text
    inner = _dbg_read_ptr(value)
    if inner is not None:
        info["deref_ptr"] = hex(inner)
        if depth > 0 and inner not in (0, value):
            info["deref"] = _dbg_describe_pointer(inner, depth - 1, preview_bytes)
    return info




@idawrite
def dbg_write_memory(
    address: Annotated[str, "Virtual address in the DEBUGGED process to write to (hex like '0x140001000' or a plain hex string)"],
    bytes_hex: Annotated[str, "Bytes to write as a hex string, e.g. '9090' or '90 90 C3'. Whitespace and a leading 0x are ignored. Must be even length."],
) -> dict:
    _dbg_require_active()
    ea = parse_address(address)
    data = _hex_to_bytes(bytes_hex)
    if not data:
        raise IDAError("bytes_hex decoded to zero bytes — nothing to write")
    if len(data) > _DBG_MAX_MEM_WRITE:
        raise IDAError(f"Refusing to write {len(data)} bytes; per-call cap is {_DBG_MAX_MEM_WRITE}")

    before = _dbg_read(ea, len(data))
    region = _dbg_region_for(ea)

    try:
        written = ida_dbg.write_dbg_memory(ea, data)
    except Exception as e:
        raise IDAError(f"write_dbg_memory failed at {hex(ea)}: {type(e).__name__}: {e}")
    written = int(written) if isinstance(written, int) else 0

    after = _dbg_read(ea, len(data))
    verified = after is not None and after == data

    result: dict = {
        "address": hex(ea),
        "size_requested": len(data),
        "bytes_written": written,
        "bytes_requested_hex": data.hex(),
        "bytes_before_hex": before.hex() if before is not None else None,
        "bytes_after_hex": after.hex() if after is not None else None,
        "before_readable": before is not None,
        "after_readable": after is not None,
        "verified": bool(verified),
        "region": region,
        "process_state": _dbg_state_name(_dbg_state()),
    }
    if not verified:
        result["warning"] = (
            "Read-back does not match the requested bytes. The write did not take effect as "
            "requested (page protection, or the target rewrote the bytes)."
        )
    return result




@idawrite
def dbg_set_register(
    register_name: Annotated[str, "Register to set, e.g. 'rax', 'rip', 'rsp', 'eflags'/'efl' (x64) or 'eax', 'eip' (x86). Case-insensitive."],
    value: Annotated[str, "New value: hex ('0x1234') or decimal ('4660')."],
    thread_id: Annotated[Optional[str], "Thread id to operate on (decimal or hex). If omitted, the current thread is used."],
) -> dict:
    _dbg_require_suspended("dbg_set_register")
    name = (register_name or "").strip()
    if not name:
        raise IDAError("register_name is empty")
    lower = name.lower()
    new_value = _coerce_int(value)

    available = _dbg_register_names()
    available_lower = {n.lower(): n for n in available}

    if lower not in available_lower and lower in _DBG_SUBREG_PARENT:
        parent, width, high_byte = _DBG_SUBREG_PARENT[lower]
        parent_actual = available_lower.get(parent, parent)
        parent_value = _dbg_get_reg(parent_actual)
        if parent_value is None:
            raise IDAError(
                f"'{name}' is a sub-register of '{parent}', which this debugger backend does not "
                f"expose either. Available registers: {', '.join(available[:48])}"
            )
        mask = (1 << (width * 8)) - 1
        if high_byte:
            suggested = (parent_value & ~(mask << 8)) | ((new_value & mask) << 8)
        elif width == 4:
            suggested = new_value & 0xFFFFFFFF   
        else:
            suggested = (parent_value & ~mask) | (new_value & mask)
        raise IDAError(
            f"'{name}' is a sub-register and cannot be written directly. Set '{parent}' instead. "
            f"Current {parent} = {hex(parent_value)}; to make {name} = {hex(new_value)} call "
            f"dbg_set_register('{parent}', '{hex(suggested)}')."
        )

    if lower not in available_lower:
        alias = {"eflags": "efl", "flags": "efl", "pc": "rip" if _ptr_size() == 8 else "eip"}.get(lower)
        if alias and alias in available_lower:
            lower = alias
        else:
            raise IDAError(
                f"Unknown register '{name}' for the current debugger backend. Available: "
                f"{', '.join(available[:64])}"
            )

    actual_name = available_lower[lower]

    previous_thread = None
    target_tid = None
    if thread_id is not None and str(thread_id).strip() != "":
        target_tid = _coerce_int(thread_id)
        previous_thread = ida_dbg.get_current_thread()
        if target_tid != previous_thread:
            if not ida_dbg.select_thread(target_tid):
                raise IDAError(f"Failed to select thread {target_tid}")

    try:
        old_value = _dbg_get_reg(actual_name)
        try:
            ok = ida_dbg.set_reg_val(actual_name, new_value)
        except Exception as e:
            raise IDAError(f"set_reg_val('{actual_name}', {hex(new_value)}) failed: {type(e).__name__}: {e}")
        if not ok:
            raise IDAError(f"Debugger refused to set register '{actual_name}' to {hex(new_value)}")
        read_back = _dbg_get_reg(actual_name)
    finally:
        if previous_thread is not None and target_tid is not None and target_tid != previous_thread:
            try:
                ida_dbg.select_thread(previous_thread)
            except Exception:
                pass

    return {
        "register": actual_name,
        "thread_id": target_tid if target_tid is not None else ida_dbg.get_current_thread(),
        "old_value": hex(old_value) if old_value is not None else None,
        "requested_value": hex(new_value),
        "new_value": hex(read_back) if read_back is not None else None,
        "verified": read_back is not None and read_back == new_value,
        "process_state": _dbg_state_name(_dbg_state()),
    }




@idaread
def dbg_read_memory(
    address: Annotated[str, "Virtual address in the DEBUGGED process to read from"],
    size: Annotated[Optional[int], "Number of bytes to read (default 256, hard cap 4096)"],
) -> dict:
    _dbg_require_active()
    ea = parse_address(address)
    requested = 256 if size is None else int(size)
    if requested <= 0:
        raise IDAError("size must be positive")
    truncated = requested > _DBG_MAX_MEM_READ
    effective = min(requested, _DBG_MAX_MEM_READ)

    data = _dbg_read(ea, effective)
    region = _dbg_region_for(ea)

    result: dict = {
        "address": hex(ea),
        "size_requested": requested,
        "size_read": len(data) if data is not None else 0,
        "truncated": truncated,
        "max_size": _DBG_MAX_MEM_READ,
        "readable": data is not None,
        "region": region,
        "module": _dbg_module_at(ea),
        "symbol": _dbg_symbol_at(ea),
        "process_state": _dbg_state_name(_dbg_state()),
    }
    if data is None:
        result["bytes_hex"] = None
        result["ascii"] = None
        result["utf16le"] = None
        result["detected_string"] = None
        result["note"] = f"Memory at {hex(ea)} is not readable in the debugged process."
        return result

    result["bytes_hex"] = data.hex()
    result["ascii"] = _dbg_ascii_render(data)
    result["utf16le"] = _dbg_utf16_render(data)
    result["detected_string"] = _dbg_try_string(ea, 256)
    return result




@idaread
def dbg_get_modules(
    name_filter: Annotated[Optional[str], "Case-insensitive substring filter on module name/path, e.g. 'ntdll'. Omit for all modules."],
    limit: Annotated[Optional[int], "Maximum modules to return (default 500, hard cap 2000)"],
) -> dict:
    _dbg_require_active()
    modules: list = []
    try:
        info = ida_idd.modinfo_t()
        ok = ida_dbg.get_first_module(info)
        while ok:
            try:
                path = str(info.name)
                modules.append({
                    "name": os.path.basename(path) or path,
                    "path": path,
                    "base": hex(int(info.base)),
                    "size": hex(int(info.size)),
                    "size_dec": int(info.size),
                    "end": hex(int(info.base) + int(info.size)),
                    "rebase_to": hex(int(info.rebase_to)) if int(info.rebase_to) != idaapi.BADADDR else None,
                })
            except Exception:
                pass
            ok = ida_dbg.get_next_module(info)
    except Exception as e:
        raise IDAError(f"Failed to enumerate modules: {type(e).__name__}: {e}")

    if name_filter:
        needle = name_filter.lower()
        modules = [m for m in modules if needle in m["name"].lower() or needle in m["path"].lower()]

    modules.sort(key=lambda m: int(m["base"], 16))
    total = len(modules)
    cap = 500 if limit is None else max(1, min(int(limit), 2000))
    truncated = total > cap

    return {
        "modules": modules[:cap],
        "total": total,
        "returned": min(total, cap),
        "truncated": truncated,
        "name_filter": name_filter,
        "process_state": _dbg_state_name(_dbg_state()),
    }




@idaread
def dbg_get_threads() -> dict:
    _dbg_require_active()
    state = _dbg_state()
    state_name = _dbg_state_name(state)
    current = None
    try:
        current = ida_dbg.get_current_thread()
    except Exception:
        current = None

    threads: list = []
    try:
        count = ida_dbg.get_thread_qty()
    except Exception as e:
        raise IDAError(f"Failed to enumerate threads: {type(e).__name__}: {e}")

    for index in range(count):
        try:
            tid = ida_dbg.getn_thread(index)
        except Exception:
            continue
        entry: dict = {"index": index, "thread_id": tid, "is_current": tid == current, "state": state_name}
        try:
            name = ida_dbg.getn_thread_name(index)
            if name:
                entry["name"] = str(name)
        except Exception:
            pass
        ip = _dbg_thread_ip(tid)
        if ip is None:
            entry["ea"] = None
            entry["note"] = "instruction pointer unavailable (thread may be running)"
        else:
            entry["ea"] = hex(ip)
            entry["module"] = _dbg_module_at(ip)
            entry["symbol"] = _dbg_symbol_at(ip)
            entry["disasm"] = _dbg_disasm(ip)
        threads.append(entry)

    return {
        "threads": threads,
        "total": len(threads),
        "current_thread_id": current,
        "process_state": state_name,
    }




@idawrite
def dbg_run_until_address_hit(
    address: Annotated[str, "Virtual address to run to"],
    timeout_seconds: Annotated[Optional[int], "Wall-clock budget in seconds (default 30, max 600). Reported back in the result."],
    max_resumes: Annotated[Optional[int], "How many times the process may be resumed while waiting (other breakpoints/exceptions consume resumes). Default 512."],
    keep_breakpoint: Annotated[Optional[bool], "If true, leave the breakpoint installed after the hit. Default false — the temporary breakpoint is removed."],
) -> dict:
    _dbg_require_active()
    ea = parse_address(address)
    timeout = _dbg_clamp_timeout(timeout_seconds)
    resume_budget = _DBG_DEFAULT_MAX_RESUMES if max_resumes is None else max(1, min(int(max_resumes), 100000))

    book = _dbg_add_temp_bpt(ea)
    try:
        run = _dbg_run_to_ea(ea, timeout, resume_budget)
    finally:
        removed = _dbg_drop_temp_bpt(book, bool(keep_breakpoint))

    result: dict = {
        "address": hex(ea),
        "hit": run["hit"],
        "reason": run["reason"],
        "resumes": run["resumes"],
        "max_resumes": resume_budget,
        "timeout_seconds": timeout,
        "elapsed_seconds": run["elapsed_seconds"],
        "breakpoint_was_preexisting": book["pre_existing"],
        "breakpoint_was_enabled": book["was_enabled"],
        "breakpoint_removed": removed,
        "started_at_address": run["started_at_address"],
        "process_state": _dbg_state_name(_dbg_state()),
    }

    if not run["hit"]:
        ip = ida_dbg.get_ip_val() if _dbg_state() == _DSTATE_SUSP else None
        result["ip"] = hex(ip) if ip is not None else None
        result["registers"] = None
        note = f"Address {hex(ea)} was NOT reached ({run['reason']})."
        if run["started_at_address"]:
            note += (
                " The process was already suspended AT this address when the call started, so it was "
                "resumed past it; execution did not come back within the budget."
            )
        result["note"] = note
        return result

    tid = ida_dbg.get_current_thread()
    snapshot = _dbg_snapshot_regs(_dbg_gp_reg_names())
    ip = ida_dbg.get_ip_val()
    result["ip"] = hex(ip) if ip is not None else None
    result["thread_id"] = tid
    result["registers"] = _dbg_hexify_regs(snapshot)
    result["disasm"] = _dbg_disasm(ea)
    result["module"] = _dbg_module_at(ea)
    result["symbol"] = _dbg_symbol_at(ea)
    return result




@idawrite
def dbg_trace_range(
    start_address: Annotated[Optional[str], "EA where tracing begins. If omitted, tracing starts at the current instruction pointer. If given and IP is elsewhere, a temporary breakpoint is used to reach it first."],
    end_address: Annotated[Optional[str], "EA that stops the trace when reached. If omitted, only the instruction budget and the timeout stop the trace."],
    max_instructions: Annotated[Optional[int], "Single-step budget (default 20000). Stepping stops here even if end_address was never reached."],
    timeout_seconds: Annotated[Optional[int], "Wall-clock budget in seconds (default 30, max 600)."],
    max_trace_entries: Annotated[Optional[int], "How many trace entries to return (default 5000, hard cap 20000). Stepping continues past this; recording stops and truncated becomes true."],
    record_registers: Annotated[Optional[bool], "If true, diff the general-purpose registers after every step and record, on each trace entry, the registers that THAT entry's instruction changed. Roughly 3-5x slower. Default false."],
    step_over_calls: Annotated[Optional[bool], "If true, use step-over so CALLs execute as a single unit (much shorter traces through API calls). If false/omitted, step into everything."],
) -> dict:
    _dbg_require_suspended("dbg_trace_range")

    timeout = _dbg_clamp_timeout(timeout_seconds)
    insn_budget = _DBG_TRACE_DEFAULT_INSNS if max_instructions is None else max(1, int(max_instructions))
    entry_cap = _DBG_TRACE_DEFAULT_ENTRIES if max_trace_entries is None else max(1, int(max_trace_entries))
    entry_cap = min(entry_cap, _DBG_TRACE_HARD_CAP)
    with_regs = bool(record_registers)
    step_over = bool(step_over_calls)

    end_ea = parse_address(end_address) if end_address else None

    started = time.time()
    deadline = started + timeout
    run_to_start = None

    if start_address:
        start_ea = parse_address(start_address)
        current_ip = ida_dbg.get_ip_val()
        if current_ip != start_ea:
            book = _dbg_add_temp_bpt(start_ea)
            try:
                run_to_start = _dbg_run_to_ea(start_ea, max(1, int(deadline - time.time())), _DBG_DEFAULT_MAX_RESUMES)
            finally:
                _dbg_drop_temp_bpt(book, False)
            if not run_to_start["hit"]:
                return {
                    "start_ea": hex(start_ea),
                    "end_ea": hex(end_ea) if end_ea is not None else None,
                    "stop_reason": "start_address_never_reached",
                    "run_to_start": run_to_start,
                    "trace": [],
                    "trace_entries": 0,
                    "truncated": False,
                    "total_instructions": 0,
                    "instructions_executed": 0,
                    "max_instructions": insn_budget,
                    "max_trace_entries": entry_cap,
                    "timeout_seconds": timeout,
                    "elapsed_seconds": round(time.time() - started, 3),
                    "unique_addresses": 0,
                    "most_visited": [],
                    "loop_detected": False,
                    "registers_initial": {},
                    "registers_final": {},
                    "record_registers": with_regs,
                    "step_mode": "over" if step_over else "into",
                    "process_state": _dbg_state_name(_dbg_state()),
                }
    else:
        start_ea = ida_dbg.get_ip_val()
        if start_ea is None:
            raise IDAError("Could not read the instruction pointer — is the process suspended?")

    reg_names = _dbg_gp_reg_names()
    initial_regs = _dbg_snapshot_regs(reg_names)
    previous_regs = dict(initial_regs)

    trace: list = []
    visits: dict = {}
    executed = 0
    truncated = False
    stop_reason = "instruction_budget"
    last_entry = None

    while True:
        if time.time() >= deadline:
            stop_reason = "timeout"
            break
        if _dbg_state() == _DSTATE_NOTASK:
            stop_reason = "process_exited"
            break

        ea = ida_dbg.get_ip_val()
        if ea is None:
            stop_reason = "ip_unavailable"
            break

        visits[ea] = visits.get(ea, 0) + 1

        if len(trace) < entry_cap:
            entry: dict = {"index": executed, "ea": hex(ea), "disasm": _dbg_disasm(ea)}
            if with_regs:
                
                
                
                
                
                entry["regs_changed"] = {}
            trace.append(entry)
            last_entry = entry
        else:
            truncated = True
            last_entry = None

        if end_ea is not None and ea == end_ea:
            stop_reason = "end_address"
            break
        if executed >= insn_budget:
            stop_reason = "instruction_budget"
            break

        try:
            stepped = idaapi.step_over() if step_over else idaapi.step_into()
        except Exception as e:
            stop_reason = f"step_error: {type(e).__name__}: {e}"
            break
        if not stepped:
            stop_reason = "step_rejected"
            break

        remaining = max(1, int(deadline - time.time()))
        try:
            code = ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, remaining)
        except Exception as e:
            stop_reason = f"wait_error: {type(e).__name__}: {e}"
            break
        if code == _DEC_TIMEOUT:
            stop_reason = "timeout"
            break
        if code < 0:
            stop_reason = "process_exited" if _dbg_state() == _DSTATE_NOTASK else f"debugger_error({int(code)})"
            break

        executed += 1
        if with_regs:
            current_regs = _dbg_snapshot_regs(reg_names)
            if last_entry is not None:
                last_entry["regs_changed"] = {
                    k: hex(v) for k, v in current_regs.items() if previous_regs.get(k) != v
                }
            previous_regs = current_regs

    final_regs = _dbg_snapshot_regs(reg_names) if _dbg_state() == _DSTATE_SUSP else {}
    ranked = sorted(visits.items(), key=lambda kv: kv[1], reverse=True)
    most_visited = [{"ea": hex(k), "count": v} for k, v in ranked[:10]]
    loop_detected = bool(ranked and ranked[0][1] >= 3)

    return {
        "start_ea": hex(start_ea),
        "end_ea": hex(end_ea) if end_ea is not None else None,
        "stop_reason": stop_reason,
        "run_to_start": run_to_start,
        "trace": trace,
        "trace_entries": len(trace),
        "truncated": truncated,
        "total_instructions": executed,
        "instructions_executed": executed,
        "max_instructions": insn_budget,
        "max_trace_entries": entry_cap,
        "trace_hard_cap": _DBG_TRACE_HARD_CAP,
        "timeout_seconds": timeout,
        "elapsed_seconds": round(time.time() - started, 3),
        "unique_addresses": len(visits),
        "most_visited": most_visited,
        "loop_detected": loop_detected,
        "registers_initial": _dbg_hexify_regs(initial_regs),
        "registers_final": _dbg_hexify_regs(final_regs),
        "record_registers": with_regs,
        "step_mode": "over" if step_over else "into",
        "final_ea": hex(ida_dbg.get_ip_val()) if _dbg_state() == _DSTATE_SUSP and ida_dbg.get_ip_val() is not None else None,
        "process_state": _dbg_state_name(_dbg_state()),
    }




@idawrite
def dbg_call_site_capture(
    call_address: Annotated[str, "EA of the CALL instruction to snapshot (the breakpoint lands ON the call, before it executes, so argument registers are still live)"],
    timeout_seconds: Annotated[Optional[int], "Wall-clock budget in seconds while waiting for the call site (default 30, max 600)."],
    max_resumes: Annotated[Optional[int], "How many process resumes are allowed while waiting. Default 512."],
    stack_arg_count: Annotated[Optional[int], "How many stack argument slots to read (default 4, max 16). x64: read from RSP+0x20 (past the shadow space, i.e. arg5 onward). x86: read from ESP+0 (arg1 onward)."],
    deref_depth: Annotated[Optional[int], "How many pointer hops to follow when an argument looks like a pointer-to-pointer (default 1, max 3)."],
    keep_breakpoint: Annotated[Optional[bool], "If true, leave the breakpoint installed. Default false — the temporary breakpoint is removed."],
) -> dict:
    _dbg_require_active()
    ea = parse_address(call_address)
    timeout = _dbg_clamp_timeout(timeout_seconds)
    resume_budget = _DBG_DEFAULT_MAX_RESUMES if max_resumes is None else max(1, min(int(max_resumes), 100000))
    stack_slots = 4 if stack_arg_count is None else max(0, min(int(stack_arg_count), 16))
    depth = 1 if deref_depth is None else max(0, min(int(deref_depth), 3))

    is_call, call_size = _is_call_insn(ea)
    ptr_size = _ptr_size()

    book = _dbg_add_temp_bpt(ea)
    try:
        
        
        
        run = _dbg_run_to_ea(ea, timeout, resume_budget, True)
    finally:
        removed = _dbg_drop_temp_bpt(book, bool(keep_breakpoint))

    result: dict = {
        "call_address": hex(ea),
        "is_call_instruction": bool(is_call),
        "instruction_size": call_size,
        "disasm": _dbg_disasm(ea),
        "hit": run["hit"],
        "reason": run["reason"],
        "resumes": run["resumes"],
        "max_resumes": resume_budget,
        "timeout_seconds": timeout,
        "elapsed_seconds": run["elapsed_seconds"],
        "breakpoint_was_preexisting": book["pre_existing"],
        "breakpoint_was_enabled": book["was_enabled"],
        "breakpoint_removed": removed,
        "started_at_address": run["started_at_address"],
        "architecture": "x64" if ptr_size == 8 else "x86",
        "deref_depth": depth,
        "stack_arg_count": stack_slots,
        "arguments": [],
        "process_state": _dbg_state_name(_dbg_state()),
    }
    if not is_call:
        result["warning"] = f"{hex(ea)} does not decode to a CALL instruction; argument slots may be meaningless."

    if not run["hit"]:
        result["registers"] = None
        result["note"] = f"Call site {hex(ea)} was NOT reached ({run['reason']}); no arguments captured."
        return result

    reg_names = _dbg_gp_reg_names()
    snapshot = _dbg_snapshot_regs(reg_names)
    result["registers"] = _dbg_hexify_regs(snapshot)
    result["thread_id"] = ida_dbg.get_current_thread()

    target_ea = None
    try:
        op_type = idc.get_operand_type(ea, 0)
        op_val = idc.get_operand_value(ea, 0)
        if op_type in (idaapi.o_near, idaapi.o_far):
            target_ea = op_val
        elif op_type == idaapi.o_mem:
            target_ea = _dbg_read_ptr(op_val)
    except Exception:
        target_ea = None
    if target_ea is not None:
        result["target_ea"] = hex(target_ea)
        result["target_name"] = _dbg_symbol_at(target_ea)
        result["target_module"] = _dbg_module_at(target_ea)

    if ptr_size == 8:
        reg_args = ["rcx", "rdx", "r8", "r9"]
        sp_name = "rsp"
        stack_base_offset = 0x20          
        first_stack_index = 4
    else:
        reg_args = ["ecx", "edx"]
        sp_name = "esp"
        stack_base_offset = 0x00          
        first_stack_index = 0

    arguments: list = []
    for index, reg in enumerate(reg_args):
        value = snapshot.get(reg)
        if value is None:
            value = _dbg_get_reg(reg)
        if value is None:
            arguments.append({"index": index, "slot": reg, "kind": "register", "value": None,
                              "note": "register unavailable"})
            continue
        entry = {"index": index, "slot": reg, "kind": "register"}
        entry.update(_dbg_describe_pointer(value, depth, 32))
        arguments.append(entry)

    sp_value = snapshot.get(sp_name)
    if sp_value is None:
        sp_value = _dbg_get_reg(sp_name)
    if sp_value is not None and stack_slots:
        for i in range(stack_slots):
            slot_ea = sp_value + stack_base_offset + i * ptr_size
            raw = _dbg_read_ptr(slot_ea)
            entry = {
                "index": first_stack_index + i,
                "slot": f"[{sp_name}+{stack_base_offset + i * ptr_size:#x}]",
                "kind": "stack",
                "slot_address": hex(slot_ea),
            }
            if raw is None:
                entry["value"] = None
                entry["readable"] = False
                entry["note"] = "stack slot unreadable"
            else:
                entry.update(_dbg_describe_pointer(raw, depth, 32))
            arguments.append(entry)
    elif stack_slots:
        result["stack_note"] = f"{sp_name.upper()} unavailable; stack arguments were not read."

    result["arguments"] = arguments
    result["arguments_total"] = len(arguments)
    result["truncated"] = False
    return result



























_KB_NETNODE_NAME = "$ mcp.knowledge.v1"
_KB_BLOB_TAG = "M"












_KB_SLOT_IDX = 0                            
_KB_SLOT_START = {1: 0x10, 2: 0x40000000}   
_KB_SCHEMA_VERSION = 1
_KB_BINARY_KEYWORDS = ("binary", "global", "module", "*")
_KB_CONFIDENCE_LEVELS = ("verified", "strong", "inferred", "guess")
_KB_CONFIDENCE_RANK = {"verified": 4, "strong": 3, "inferred": 2, "guess": 1}
_KB_CONFIDENCE_HELP = (
    "verified = proven by execution/emulation; "
    "strong = corroborated by hard signal (FLIRT/Lumina/PDB symbol, distinctive string or constant, observed runtime args); "
    "inferred = reasoned from decompilation and call context, never executed; "
    "guess = unproven hypothesis"
)
_KB_MAX_SUMMARY = 400
_KB_MAX_DETAIL = 20000
_KB_MAX_EVIDENCE = 4000
_KB_MAX_TAGS = 16

def _kb_now_iso() -> str:
    import datetime as _datetime
    return _datetime.datetime.now(_datetime.timezone.utc).replace(microsecond=0).isoformat()

def _kb_node(create: bool):
    import ida_netnode
    node = ida_netnode.netnode(_KB_NETNODE_NAME, 0, bool(create))
    if node.index() == ida_netnode.BADNODE:
        if create:
            raise IDAError("kb: failed to create the knowledge-base netnode in this IDB")
        return None
    return node

def _kb_read_blob() -> Optional[str]:
    node = _kb_node(False)
    if node is None:
        return None
    slot = int(node.altval(_KB_SLOT_IDX) or 0)
    if slot not in _KB_SLOT_START:
        return None
    raw = node.getblob(_KB_SLOT_START[slot], _KB_BLOB_TAG)
    if raw is None:
        raise IDAError(f"kb: storage is corrupt, the committed slot {slot} holds no blob; refusing to read")
    try:
        return bytes(raw).decode("utf-8", errors="strict")
    except Exception as e:
        raise IDAError(f"kb: storage is corrupt, blob is not valid UTF-8 ({e}); refusing to read")

def _kb_write_blob(text: str) -> None:
    node = _kb_node(True)
    
    
    
    data = text.encode("utf-8", errors="replace")
    if not data:
        raise IDAError("kb: refusing to write an empty knowledge-base blob")
    active = int(node.altval(_KB_SLOT_IDX) or 0)
    target = 2 if active == 1 else 1
    start = _KB_SLOT_START[target]
    if not node.setblob(data, start, _KB_BLOB_TAG):
        raise IDAError("kb: netnode setblob failed; the previously stored knowledge base is unchanged")
    check = node.getblob(start, _KB_BLOB_TAG)
    if check is None or bytes(check) != data:
        try:
            node.delblob(start, _KB_BLOB_TAG)
        except Exception:
            pass
        raise IDAError(
            "kb: the netnode write did not read back byte-identical; the previously stored "
            "knowledge base is unchanged"
        )
    node.altset(_KB_SLOT_IDX, target)   
    if active in _KB_SLOT_START:
        try:
            node.delblob(_KB_SLOT_START[active], _KB_BLOB_TAG)
        except Exception:
            pass

def _kb_new_doc() -> dict:
    now = _kb_now_iso()
    def _hash(f):
        try:
            return f().hex()
        except Exception:
            return ""
    return {
        "version": _KB_SCHEMA_VERSION,
        "module": idaapi.get_root_filename() or "",
        "sha256": _hash(ida_nalt.retrieve_input_file_sha256),
        "imagebase": int(idaapi.get_imagebase()),
        "created": now,
        "updated": now,
        "entries": [],
    }

def _kb_apply_rebase(doc: dict) -> int:
    current = int(idaapi.get_imagebase())
    old = doc.get("imagebase")
    try:
        old = parse_address(old) if isinstance(old, str) else int(old)
    except Exception:
        old = current
    delta = current - old
    if delta:
        for entry in doc.get("entries", []):
            if isinstance(entry.get("ea"), int):
                entry["ea"] = entry["ea"] + delta
        doc["rebased_from"] = hex(old)
    doc["imagebase"] = current
    return delta

def _kb_load() -> dict:
    text = _kb_read_blob()
    if text is None:
        return _kb_new_doc()
    try:
        doc = json.loads(text)
    except Exception as e:
        raise IDAError(f"kb: stored JSON is unreadable ({e}); refusing to modify the store so nothing is lost")
    if not isinstance(doc, dict) or not isinstance(doc.get("entries"), list):
        raise IDAError("kb: stored document has an unexpected shape; refusing to modify the store so nothing is lost")
    doc.setdefault("version", _KB_SCHEMA_VERSION)
    doc.setdefault("module", idaapi.get_root_filename() or "")
    doc.setdefault("created", _kb_now_iso())
    _kb_apply_rebase(doc)
    return doc

def _kb_save(doc: dict) -> None:
    doc["updated"] = _kb_now_iso()
    doc["imagebase"] = int(idaapi.get_imagebase())
    doc["version"] = _KB_SCHEMA_VERSION
    try:
        text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    except Exception as e:
        raise IDAError(f"kb: refusing to write a document that is not JSON-serializable ({e})")
    _kb_write_blob(text)

def _kb_save_and_verify(doc: dict, entry_ids: list) -> list:
    _kb_save(doc)
    reloaded = _kb_load()
    by_id = {e.get("id"): e for e in reloaded.get("entries", [])}
    confirmed = []
    for entry_id in entry_ids:
        found = by_id.get(entry_id)
        if found is None:
            raise IDAError(f"kb: entry {entry_id} was written but could not be read back; the store may be damaged")
        confirmed.append(found)
    return confirmed

def _kb_func_name(fn) -> str:
    try:
        return fn.get_name()
    except AttributeError:
        return ida_funcs.get_func_name(fn.start_ea) or ""

def _kb_norm_confidence(value, param_name: str) -> str:
    if value is None or not str(value).strip():
        raise IDAError(f"kb: '{param_name}' is required. Use one of {list(_KB_CONFIDENCE_LEVELS)}. {_KB_CONFIDENCE_HELP}")
    level = str(value).strip().lower()
    if level not in _KB_CONFIDENCE_LEVELS:
        raise IDAError(f"kb: invalid {param_name} '{value}'. Use one of {list(_KB_CONFIDENCE_LEVELS)}. {_KB_CONFIDENCE_HELP}")
    return level

def _kb_rank(level) -> int:
    return _KB_CONFIDENCE_RANK.get(str(level).strip().lower(), 0)

def _kb_norm_tags(tags) -> list:
    if tags is None:
        return []
    if isinstance(tags, str):
        raw = [t for t in tags.replace(";", ",").split(",")]
    elif isinstance(tags, (list, tuple)):
        raw = [str(t) for t in tags]
    else:
        raise IDAError("kb: 'tags' must be a comma-separated string")
    out = []
    for tag in raw:
        tag = tag.strip().lower()
        if not tag:
            continue
        if len(tag) > 40:
            raise IDAError(f"kb: tag '{tag[:40]}...' is longer than 40 characters")
        if tag not in out:
            out.append(tag)
    if len(out) > _KB_MAX_TAGS:
        raise IDAError(f"kb: at most {_KB_MAX_TAGS} tags per entry, got {len(out)}")
    return out

def _kb_resolve_target(target) -> tuple:
    if target is None or not str(target).strip():
        raise IDAError("kb: 'target' is required: a function address, a function name, or the literal 'binary' for a binary-scope note")
    text = str(target).strip()
    if text.lower() in _KB_BINARY_KEYWORDS:
        return ("binary", None, None)
    ea = None
    try:
        ea = parse_address(text)
    except IDAError:
        ea = None
    if ea is None:
        resolved = ida_name.get_name_ea(idaapi.BADADDR, text)
        if resolved == idaapi.BADADDR:
            raise IDAError(f"kb: cannot resolve target '{target}' to an address or a known name (use 'binary' for a binary-scope note)")
        ea = resolved
    fn = idaapi.get_func(ea)
    if fn is None:
        name = idc.get_name(ea) or ""
        return ("function", int(ea), name)
    return ("function", int(fn.start_ea), _kb_func_name(fn))

def _kb_make_id(scope: str, ea, summary: str) -> str:
    seed = f"{scope}|{ea}|{summary.strip().lower()}|{_kb_now_iso()}"
    return "kb_" + hashlib.sha1(seed.encode("utf-8", errors="replace")).hexdigest()[:16]

def _kb_find(doc: dict, scope: str, ea, summary: str) -> Optional[dict]:
    needle = summary.strip().lower()
    for entry in doc.get("entries", []):
        if entry.get("scope") != scope:
            continue
        if scope == "function" and entry.get("ea") != ea:
            continue
        if str(entry.get("summary", "")).strip().lower() == needle:
            return entry
    return None

def _kb_entry_view(entry: dict) -> dict:
    view = dict(entry)
    view.pop("ea", None)
    if entry.get("scope") == "function" and isinstance(entry.get("ea"), int):
        ea = entry["ea"]
        view["address"] = hex(ea)
        stored_name = entry.get("func_name") or ""
        fn = idaapi.get_func(ea)
        if fn is not None:
            current = _kb_func_name(fn)
            view["current_name"] = current
            proto = get_prototype(fn)
            if proto:
                view["prototype"] = proto
        else:
            current = idc.get_name(ea) or ""
            view["current_name"] = current or None
            if stored_name:
                alt = ida_name.get_name_ea(idaapi.BADADDR, stored_name)
                if alt != idaapi.BADADDR and alt != ea:
                    view["relocated_to"] = hex(alt)
        if stored_name and current and stored_name != current:
            view["renamed"] = {"recorded_as": stored_name, "now": current}
    else:
        view["address"] = None
        view["scope"] = "binary"
    return view

def _kb_index_by_ea(doc: dict) -> dict:
    index: dict = {}
    for entry in doc.get("entries", []):
        if entry.get("scope") == "function" and isinstance(entry.get("ea"), int):
            index.setdefault(entry["ea"], []).append(entry)
    return index

def _kb_binary_notes(doc: dict) -> list:
    return [e for e in doc.get("entries", []) if e.get("scope") != "function"]

def _kb_sort_key(entry: dict) -> tuple:
    ea = entry.get("ea")
    return (-_kb_rank(entry.get("confidence")), 0 if ea is None else 1, ea if isinstance(ea, int) else -1)

def _kb_validate_new(summary, detail, evidence) -> tuple:
    if summary is None or not str(summary).strip():
        raise IDAError("kb: 'summary' is required and must be a short one-line statement of the fact")
    summary_text = str(summary).strip()
    if len(summary_text) > _KB_MAX_SUMMARY:
        raise IDAError(f"kb: 'summary' is {len(summary_text)} characters, limit is {_KB_MAX_SUMMARY}; put the long form in 'detail'")
    if evidence is None or not str(evidence).strip():
        raise IDAError("kb: 'evidence' is required. State what actually supports this claim (emulation result, signature name, string/constant, caller argument, decompiler line). An entry without evidence is indistinguishable from a hallucination")
    evidence_text = str(evidence).strip()
    if len(evidence_text) > _KB_MAX_EVIDENCE:
        raise IDAError(f"kb: 'evidence' is {len(evidence_text)} characters, limit is {_KB_MAX_EVIDENCE}")
    detail_text = None
    if detail is not None and str(detail).strip():
        detail_text = str(detail).strip()
        if len(detail_text) > _KB_MAX_DETAIL:
            raise IDAError(f"kb: 'detail' is {len(detail_text)} characters, limit is {_KB_MAX_DETAIL}")
    return (summary_text, detail_text, evidence_text)

def _kb_downgrade_warning(old_level: str, new_level: str, old_evidence) -> str:
    return (
        f"WARNING - CONFIDENCE DOWNGRADE: an existing '{old_level}' entry was overwritten by a '{new_level}' entry. "
        f"The stronger claim and its evidence are gone from the active record. Previous evidence was: "
        f"{str(old_evidence or '(none recorded)')[:400]}. Do NOT treat the new entry as established fact, "
        f"and re-verify before relying on it."
    )

def _kb_matches_text(entry: dict, needle: str) -> bool:
    haystack = " ".join([
        str(entry.get("summary", "")),
        str(entry.get("detail") or ""),
        str(entry.get("evidence") or ""),
        str(entry.get("func_name") or ""),
        " ".join(entry.get("tags") or []),
    ]).lower()
    return needle in haystack

def _kb_markdown(doc: dict, entries: list) -> str:
    meta = get_metadata.__wrapped__() if hasattr(get_metadata, "__wrapped__") else None
    lines = []
    lines.append(f"# Knowledge Base - {doc.get('module') or 'unknown module'}")
    lines.append("")
    lines.append(f"- Exported: {_kb_now_iso()}")
    lines.append(f"- Module: `{doc.get('module') or ''}`")
    lines.append(f"- SHA256: `{doc.get('sha256') or ''}`")
    lines.append(f"- Image base: `{hex(int(doc.get('imagebase') or 0))}`")
    if meta:
        lines.append(f"- Input path: `{meta.get('path', '')}`")
        lines.append(f"- Image size: `{meta.get('size', '')}`")
    lines.append(f"- Entries: {len(entries)}")
    breakdown = {level: 0 for level in _KB_CONFIDENCE_LEVELS}
    for entry in entries:
        level = str(entry.get("confidence", "")).lower()
        if level in breakdown:
            breakdown[level] += 1
    lines.append("- Confidence breakdown: " + ", ".join(f"{k}={breakdown[k]}" for k in _KB_CONFIDENCE_LEVELS))
    lines.append("")
    lines.append("> Confidence legend: " + _KB_CONFIDENCE_HELP)
    lines.append("")

    binary_notes = [e for e in entries if e.get("scope") != "function"]
    if binary_notes:
        lines.append("## Binary-scope notes")
        lines.append("")
        for entry in sorted(binary_notes, key=_kb_sort_key):
            lines.append(f"### {entry.get('summary', '')}")
            lines.append("")
            lines.append(f"- Confidence: **{entry.get('confidence', '')}**")
            lines.append(f"- Evidence: {entry.get('evidence', '')}")
            if entry.get("tags"):
                lines.append(f"- Tags: {', '.join(entry['tags'])}")
            lines.append(f"- Updated: {entry.get('updated', '')}")
            if entry.get("detail"):
                lines.append("")
                lines.append(str(entry["detail"]))
            lines.append("")

    func_entries = [e for e in entries if e.get("scope") == "function"]
    if func_entries:
        lines.append("## Functions")
        lines.append("")
        for entry in sorted(func_entries, key=_kb_sort_key):
            view = _kb_entry_view(entry)
            name = view.get("current_name") or entry.get("func_name") or "?"
            lines.append(f"### {view.get('address')} `{name}`")
            lines.append("")
            if view.get("prototype"):
                lines.append(f"- Prototype: `{view['prototype']}`")
            if view.get("renamed"):
                lines.append(f"- Recorded under the earlier name `{view['renamed']['recorded_as']}`")
            lines.append(f"- What it does: {entry.get('summary', '')}")
            lines.append(f"- Confidence: **{entry.get('confidence', '')}**")
            lines.append(f"- Evidence: {entry.get('evidence', '')}")
            if entry.get("tags"):
                lines.append(f"- Tags: {', '.join(entry['tags'])}")
            lines.append(f"- Updated: {entry.get('updated', '')}")
            if entry.get("detail"):
                lines.append("")
                lines.append(str(entry["detail"]))
            lines.append("")
    return "\n".join(lines) + "\n"

def _kb_import_entry_target(raw: dict) -> tuple:
    scope = str(raw.get("scope") or ("function" if (raw.get("address") or raw.get("ea") is not None) else "binary")).lower()
    if scope != "function":
        return ("binary", None, None)
    address = raw.get("address")
    if address is None and raw.get("ea") is not None:
        address = raw.get("ea")
    name = raw.get("func_name") or raw.get("current_name") or ""
    ea = None
    if address is not None:
        try:
            ea = parse_address(address) if isinstance(address, str) else int(address)
        except Exception:
            ea = None
    if ea is not None and idaapi.get_func(ea) is None and name:
        alt = ida_name.get_name_ea(idaapi.BADADDR, name)
        if alt != idaapi.BADADDR:
            ea = alt
    if ea is None and name:
        alt = ida_name.get_name_ea(idaapi.BADADDR, name)
        if alt != idaapi.BADADDR:
            ea = alt
    if ea is None:
        raise IDAError("entry has no resolvable address or name")
    fn = idaapi.get_func(ea)
    if fn is not None:
        return ("function", int(fn.start_ea), _kb_func_name(fn))
    return ("function", int(ea), name or (idc.get_name(ea) or ""))

@jsonrpc
@idawrite
def kb_note(
    target: Annotated[str, "Function address (e.g. '0x140001000'), function name, or the literal 'binary' for a fact about the whole binary that is not tied to any address"],
    summary: Annotated[str, "One-line statement of the fact, e.g. 'decrypts the config blob with RC4 using the key at 0x14002A000'. This is the upsert key together with the target"],
    confidence: Annotated[str, "One of: verified (proven by execution/emulation), strong (FLIRT/Lumina/PDB symbol, distinctive string or constant, observed runtime arguments), inferred (reasoned from decompilation and call context, not executed), guess (unproven hypothesis). Be honest: recording a guess as 'inferred' is how a hallucination becomes fact three functions later"],
    evidence: Annotated[str, "Required. What actually supports the claim - emulation output, the matched signature name, the exact string or constant seen, the caller argument observed, the decompiler line number. Never leave this vague"],
    detail: Annotated[Optional[str], "Optional long-form notes: argument semantics, return values, side effects, structure layouts, caveats"],
    tags: Annotated[Optional[str], "Optional comma-separated tags, e.g. 'crypto,config,vmprotect'. Used later by kb_query"],
) -> dict:
    summary_text, detail_text, evidence_text = _kb_validate_new(summary, detail, evidence)
    level = _kb_norm_confidence(confidence, "confidence")
    tag_list = _kb_norm_tags(tags)
    scope, ea, name = _kb_resolve_target(target)

    doc = _kb_load()
    now = _kb_now_iso()
    existing = _kb_find(doc, scope, ea, summary_text)

    replaced = None
    warning = None
    downgrade = False
    if existing is not None:
        old_level = str(existing.get("confidence", "")).lower()
        replaced = {
            "confidence": old_level,
            "evidence": existing.get("evidence"),
            "updated": existing.get("updated"),
        }
        if _kb_rank(level) < _kb_rank(old_level):
            downgrade = True
            warning = _kb_downgrade_warning(old_level, level, existing.get("evidence"))
        history = existing.get("history")
        if not isinstance(history, list):
            history = []
        history.append({
            "timestamp": now,
            "action": "overwritten",
            "from_confidence": old_level,
            "to_confidence": level,
            "previous_evidence": existing.get("evidence"),
        })
        existing["history"] = history[-32:]
        existing["summary"] = summary_text
        existing["detail"] = detail_text
        existing["confidence"] = level
        existing["evidence"] = evidence_text
        existing["tags"] = tag_list or existing.get("tags") or []
        existing["func_name"] = name
        existing["updated"] = now
        entry = existing
        action = "updated"
    else:
        entry = {
            "id": _kb_make_id(scope, ea, summary_text),
            "scope": scope,
            "ea": ea,
            "func_name": name,
            "summary": summary_text,
            "detail": detail_text,
            "confidence": level,
            "evidence": evidence_text,
            "tags": tag_list,
            "created": now,
            "updated": now,
            "history": [],
        }
        doc["entries"].append(entry)
        action = "created"

    confirmed = _kb_save_and_verify(doc, [entry["id"]])[0]
    result = {
        "action": action,
        "stored": _kb_entry_view(confirmed),
        "replaced": replaced,
        "confidence_downgrade": downgrade,
        "total_entries": len(doc["entries"]),
        "readback_confirmed": True,
    }
    if warning:
        result["warning"] = warning
    return result

@jsonrpc
@idaread
def kb_query(
    target: Annotated[Optional[str], "Function address or name to look up, or 'binary' for binary-scope notes only. Omit to search across everything"],
    tag: Annotated[Optional[str], "Only return entries carrying this tag (case-insensitive)"],
    min_confidence: Annotated[Optional[str], "Only return entries at or above this level: verified > strong > inferred > guess. Use 'strong' when you need facts you can rely on"],
    text: Annotated[Optional[str], "Free-text substring matched case-insensitively against summary, detail, evidence, recorded name and tags"],
    include_binary_notes: Annotated[Optional[bool], "When a 'target' is given, also include binary-scope notes in the result (default false)"],
    limit: Annotated[Optional[int], "Maximum entries to return (default 100, max 1000). Results are sorted strongest-confidence first"],
) -> dict:
    doc = _kb_load()
    entries = list(doc.get("entries", []))

    filters: dict = {}
    if target is not None and str(target).strip():
        scope, ea, _name = _kb_resolve_target(target)
        filters["target"] = str(target).strip()
        if scope == "binary":
            entries = [e for e in entries if e.get("scope") != "function"]
        else:
            filters["resolved_address"] = hex(ea)
            keep = [e for e in entries if e.get("scope") == "function" and e.get("ea") == ea]
            if include_binary_notes:
                keep = keep + _kb_binary_notes(doc)
            entries = keep

    if tag is not None and str(tag).strip():
        needle = str(tag).strip().lower()
        filters["tag"] = needle
        entries = [e for e in entries if needle in [str(t).lower() for t in (e.get("tags") or [])]]

    if min_confidence is not None and str(min_confidence).strip():
        level = _kb_norm_confidence(min_confidence, "min_confidence")
        filters["min_confidence"] = level
        floor = _kb_rank(level)
        entries = [e for e in entries if _kb_rank(e.get("confidence")) >= floor]

    if text is not None and str(text).strip():
        needle = str(text).strip().lower()
        filters["text"] = needle
        entries = [e for e in entries if _kb_matches_text(e, needle)]

    total = len(entries)
    cap = 100 if limit is None else max(1, min(1000, int(limit)))
    entries.sort(key=_kb_sort_key)
    entries = entries[:cap]

    return {
        "count": len(entries),
        "total_matched": total,
        "truncated": total > len(entries),
        "filters": filters,
        "confidence_legend": _KB_CONFIDENCE_HELP,
        "entries": [_kb_entry_view(e) for e in entries],
    }

@jsonrpc
@idaread
def kb_context(
    address: Annotated[str, "Address inside (or the start of) the function you are about to analyze"],
    max_neighbors: Annotated[Optional[int], "Maximum callers and maximum callees to include (default 20 each, max 100)"],
) -> dict:
    ea = parse_address(address)
    fn = idaapi.get_func(ea)
    if fn is None:
        raise IDAError(f"No function found at address {hex(ea)}")
    func_ea = int(fn.start_ea)
    cap = 20 if max_neighbors is None else max(1, min(100, int(max_neighbors)))

    doc = _kb_load()
    index = _kb_index_by_ea(doc)

    def _entries_for(target_ea: int) -> list:
        found = sorted(index.get(target_ea, []), key=_kb_sort_key)
        return [_kb_entry_view(e) for e in found]

    own = _entries_for(func_ea)
    unknown_neighbors = []

    all_callers = _callers_for(func_ea)
    all_callees = _callees_for(func_ea)

    callers_out = []
    for caller in all_callers[:cap]:
        caller_ea = parse_address(caller["address"])
        caller_fn = idaapi.get_func(caller_ea)
        caller_start = int(caller_fn.start_ea) if caller_fn is not None else caller_ea
        known = _entries_for(caller_start)
        callers_out.append({
            "address": hex(caller_start),
            "name": caller.get("name"),
            "known": known,
        })
        if not known:
            unknown_neighbors.append({"address": hex(caller_start), "name": caller.get("name"), "relation": "caller"})

    callees_out = []
    for callee in all_callees[:cap]:
        callee_ea = parse_address(callee["address"])
        callee_fn = idaapi.get_func(callee_ea)
        callee_start = int(callee_fn.start_ea) if callee_fn is not None else callee_ea
        known = _entries_for(callee_start)
        callees_out.append({
            "address": hex(callee_start),
            "name": callee.get("name"),
            "type": callee.get("type"),
            "call_site": callee.get("call_site"),
            "known": known,
        })
        if not known and callee.get("type") == "internal":
            unknown_neighbors.append({"address": hex(callee_start), "name": callee.get("name"), "relation": "callee"})

    binary_notes = [_kb_entry_view(e) for e in sorted(_kb_binary_notes(doc), key=_kb_sort_key)]
    prototype = get_prototype(fn)

    return {
        "function": {
            "address": hex(func_ea),
            "name": _kb_func_name(fn),
            "size": hex(fn.end_ea - fn.start_ea),
            "prototype": prototype,
        },
        "known_about_this_function": own,
        "is_unknown": len(own) == 0,
        "callers": callers_out,
        "callers_total": len(all_callers),
        "callers_truncated": len(all_callers) > len(callers_out),
        "callees": callees_out,
        "callees_total": len(all_callees),
        "callees_truncated": len(all_callees) > len(callees_out),
        "max_neighbors": cap,
        "binary_notes": binary_notes,
        "unknown_neighbors": unknown_neighbors,
        "unknown_neighbors_partial": len(all_callers) > len(callers_out) or len(all_callees) > len(callees_out),
        "confidence_legend": _KB_CONFIDENCE_HELP,
        "briefing": (
            f"{len(own)} fact(s) recorded for this function, "
            f"{sum(len(c['known']) for c in callers_out)} across {len(callers_out)} of {len(all_callers)} caller(s), "
            f"{sum(len(c['known']) for c in callees_out)} across {len(callees_out)} of {len(all_callees)} callee(s), "
            f"{len(binary_notes)} binary-scope note(s), "
            f"{len(unknown_neighbors)} adjacent function(s) still completely unknown."
            + (
                f" NOTE: only {cap} caller(s)/callee(s) were examined (max_neighbors);"
                " unknown_neighbors is therefore incomplete."
                if (len(all_callers) > len(callers_out) or len(all_callees) > len(callees_out))
                else ""
            )
        ),
    }

@jsonrpc
@idaread
def kb_export(
    path: Annotated[str, "Filesystem path for the markdown file, e.g. 'C:/work/FUNCTIONS.md'. A machine-readable .json sidecar is written next to it for kb_import"],
    min_confidence: Annotated[Optional[str], "Only export entries at or above this level (verified > strong > inferred > guess). Omit to export everything"],
    inline_limit: Annotated[Optional[int], "Return the markdown inline in the response when it is at most this many characters (default 20000, max 100000). Set to 0 to never inline"],
) -> dict:
    if path is None or not str(path).strip():
        raise IDAError("kb_export: 'path' is required")
    md_path = os.path.abspath(str(path).strip())

    doc = _kb_load()
    entries = list(doc.get("entries", []))
    if min_confidence is not None and str(min_confidence).strip():
        floor = _kb_rank(_kb_norm_confidence(min_confidence, "min_confidence"))
        entries = [e for e in entries if _kb_rank(e.get("confidence")) >= floor]
    entries.sort(key=_kb_sort_key)

    markdown = _kb_markdown(doc, entries)
    payload = {
        "version": doc.get("version", _KB_SCHEMA_VERSION),
        "module": doc.get("module"),
        "sha256": doc.get("sha256"),
        "imagebase": hex(int(doc.get("imagebase") or 0)),
        "exported": _kb_now_iso(),
        "entries": [_kb_entry_view(e) for e in entries],
    }
    json_path = (md_path[:-3] + ".json") if md_path.lower().endswith(".md") else (md_path + ".json")

    directory = os.path.dirname(md_path)
    if directory and not os.path.isdir(directory):
        try:
            os.makedirs(directory, exist_ok=True)
        except Exception as e:
            raise IDAError(f"kb_export: cannot create directory '{directory}': {e}")
    try:
        with open(md_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(markdown)
        with open(json_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(payload, f, ensure_ascii=False, indent=1)
    except Exception as e:
        raise IDAError(f"kb_export: write failed: {e}")

    cap = 20000 if inline_limit is None else max(0, min(100000, int(inline_limit)))
    result = {
        "markdown_path": md_path,
        "json_path": json_path,
        "entries_written": len(entries),
        "markdown_bytes": len(markdown.encode("utf-8")),
        "sorted_by": "confidence desc, then address asc",
    }
    if cap and len(markdown) <= cap:
        result["markdown"] = markdown
    else:
        result["markdown"] = None
        result["note"] = f"markdown is {len(markdown)} characters, above the inline limit of {cap}; read it from markdown_path"
    return result

@jsonrpc
@idawrite
def kb_import(
    json_text: Annotated[Optional[str], "The exported JSON as text. Fragile over MCP transport for anything multi-line - prefer json_b64"],
    json_b64: Annotated[Optional[str], "Base64-encoded UTF-8 of the exported JSON. Use this for anything larger than a couple of entries; it bypasses JSON string-escape mangling in the MCP client. Wins over json_text if both are given"],
    overwrite_policy: Annotated[Optional[str], "'confidence' (default) only overwrites an existing entry when the imported confidence is equal or higher; 'always' overwrites regardless. A 'verified' entry is NEVER replaced by anything weaker under either policy"],
) -> dict:
    import base64 as _base64
    payload_text = None
    if json_b64 is not None and str(json_b64).strip():
        try:
            payload_text = _base64.b64decode(str(json_b64), validate=False).decode("utf-8", errors="strict")
        except Exception as e:
            raise IDAError(f"kb_import: json_b64 decode failed: {e}")
    elif json_text is not None and str(json_text).strip():
        payload_text = str(json_text)
    if payload_text is None:
        raise IDAError("kb_import: provide 'json_text' or (preferably) 'json_b64'")

    try:
        payload = json.loads(payload_text)
    except Exception as e:
        raise IDAError(f"kb_import: payload is not valid JSON ({e}); nothing was imported")
    if isinstance(payload, dict):
        raw_entries = payload.get("entries")
    elif isinstance(payload, list):
        raw_entries = payload
    else:
        raise IDAError("kb_import: payload must be an export object with an 'entries' list, or a bare list of entries")
    if not isinstance(raw_entries, list):
        raise IDAError("kb_import: payload has no 'entries' list; nothing was imported")

    policy = "confidence"
    if overwrite_policy is not None and str(overwrite_policy).strip():
        policy = str(overwrite_policy).strip().lower()
        if policy not in ("confidence", "always"):
            raise IDAError("kb_import: 'overwrite_policy' must be 'confidence' or 'always'")

    doc = _kb_load()
    now = _kb_now_iso()
    report = []
    touched_ids = []
    counts = {"accepted": 0, "merged": 0, "rejected": 0, "downgraded": 0}
    downgrade_warnings = []

    for position, raw in enumerate(raw_entries):
        label = f"#{position}"
        if not isinstance(raw, dict):
            report.append({"entry": label, "status": "rejected", "reason": "not a JSON object"})
            counts["rejected"] += 1
            continue
        label = str(raw.get("summary") or label)[:120]
        try:
            summary_text, detail_text, evidence_text = _kb_validate_new(
                raw.get("summary"), raw.get("detail"), raw.get("evidence"))
            level = _kb_norm_confidence(raw.get("confidence"), "confidence")
            tag_list = _kb_norm_tags(raw.get("tags"))
            scope, ea, name = _kb_import_entry_target(raw)
        except IDAError as e:
            report.append({"entry": label, "status": "rejected", "reason": e.message})
            counts["rejected"] += 1
            continue
        except Exception as e:
            report.append({"entry": label, "status": "rejected", "reason": f"{type(e).__name__}: {e}"})
            counts["rejected"] += 1
            continue

        existing = _kb_find(doc, scope, ea, summary_text)
        if existing is not None:
            old_level = str(existing.get("confidence", "")).lower()
            if old_level == "verified" and _kb_rank(level) < 4:
                report.append({
                    "entry": label,
                    "status": "rejected",
                    "address": hex(ea) if ea is not None else None,
                    "reason": f"local entry is 'verified'; refusing to weaken it with an imported '{level}' entry",
                })
                counts["rejected"] += 1
                continue
            if policy == "confidence" and _kb_rank(level) < _kb_rank(old_level):
                report.append({
                    "entry": label,
                    "status": "rejected",
                    "address": hex(ea) if ea is not None else None,
                    "reason": f"local entry is '{old_level}', imported is '{level}'; overwrite_policy='confidence' keeps the stronger local entry",
                })
                counts["rejected"] += 1
                continue
            history = existing.get("history")
            if not isinstance(history, list):
                history = []
            history.append({
                "timestamp": now,
                "action": "imported",
                "from_confidence": old_level,
                "to_confidence": level,
                "previous_evidence": existing.get("evidence"),
            })
            merged_tags = list(existing.get("tags") or [])
            for t in tag_list:
                if t not in merged_tags:
                    merged_tags.append(t)
            existing["history"] = history[-32:]
            existing["detail"] = detail_text if detail_text else existing.get("detail")
            existing["confidence"] = level
            existing["evidence"] = evidence_text
            existing["tags"] = merged_tags[:_KB_MAX_TAGS]
            existing["func_name"] = name
            existing["updated"] = now
            touched_ids.append(existing["id"])
            
            
            
            entry_downgrade = _kb_rank(level) < _kb_rank(old_level)
            merged_report = {
                "entry": label,
                "status": "merged",
                "address": hex(ea) if ea is not None else None,
                "confidence": level,
                "previous_confidence": old_level,
                "downgrade": entry_downgrade,
            }
            if entry_downgrade:
                counts["downgraded"] += 1
                merged_report["warning"] = _kb_downgrade_warning(old_level, level, history[-1].get("previous_evidence"))
                downgrade_warnings.append(f"{label}: '{old_level}' -> '{level}'")
            report.append(merged_report)
            counts["merged"] += 1
        else:
            entry = {
                "id": _kb_make_id(scope, ea, summary_text),
                "scope": scope,
                "ea": ea,
                "func_name": name,
                "summary": summary_text,
                "detail": detail_text,
                "confidence": level,
                "evidence": evidence_text,
                "tags": tag_list,
                "created": raw.get("created") or now,
                "updated": now,
                "history": [{"timestamp": now, "action": "imported", "to_confidence": level}],
            }
            doc["entries"].append(entry)
            touched_ids.append(entry["id"])
            report.append({
                "entry": label,
                "status": "accepted",
                "address": hex(ea) if ea is not None else None,
                "confidence": level,
            })
            counts["accepted"] += 1

    if touched_ids:
        _kb_save_and_verify(doc, touched_ids)

    result = {
        "submitted": len(raw_entries),
        "accepted": counts["accepted"],
        "merged": counts["merged"],
        "rejected": counts["rejected"],
        "downgraded": counts["downgraded"],
        "overwrite_policy": policy,
        "total_entries": len(doc.get("entries", [])),
        "readback_confirmed": bool(touched_ids),
        "report": report,
    }
    if downgrade_warnings:
        result["warning"] = (
            f"WARNING - CONFIDENCE DOWNGRADE: {counts['downgraded']} local entry/entries were replaced by "
            f"WEAKER imported ones because overwrite_policy='always'. The stronger claims and their evidence "
            f"are gone from the active record (they remain in each entry's history). Affected: "
            + "; ".join(downgrade_warnings[:20])
        )
    return result

@jsonrpc
@idaread
def kb_stats(
    top_n: Annotated[Optional[int], "How many unknown functions to list in the work queue, ranked by caller count (default 20, max 200)"],
    max_functions: Annotated[Optional[int], "Safety cap on how many functions to scan in large databases (default 20000)"],
) -> dict:
    cap_top = 20 if top_n is None else max(1, min(200, int(top_n)))
    cap_funcs = 20000 if max_functions is None else max(1, min(500000, int(max_functions)))

    doc = _kb_load()
    index = _kb_index_by_ea(doc)
    binary_notes = _kb_binary_notes(doc)

    total_functions = 0
    known_functions = 0
    unknown = []
    by_confidence = {level: 0 for level in _KB_CONFIDENCE_LEVELS}
    scanned_all = True

    for ea in idautils.Functions():
        if total_functions >= cap_funcs:
            scanned_all = False
            break
        total_functions += 1
        found = index.get(int(ea))
        if found:
            known_functions += 1
            best = max(_kb_rank(e.get("confidence")) for e in found)
            for level, rank in _KB_CONFIDENCE_RANK.items():
                if rank == best:
                    by_confidence[level] += 1
                    break
            continue
        callers = 0
        for _ref in idautils.CodeRefsTo(ea, 0):
            callers += 1
        fn = idaapi.get_func(ea)
        flags = fn.flags if fn is not None else 0
        unknown.append({
            "address": hex(int(ea)),
            "name": ida_funcs.get_func_name(ea) or "",
            "callers": callers,
            "size": hex(int(fn.end_ea - fn.start_ea)) if fn is not None else "0x0",
            "thunk": bool(flags & ida_funcs.FUNC_THUNK),
            "library": bool(flags & ida_funcs.FUNC_LIB),
        })

    
    
    
    unknown.sort(key=lambda item: (-item["callers"], int(item["address"], 16)))
    unknown_entries_count = len([e for e in doc.get("entries", []) if e.get("scope") == "function"])

    return {
        "module": doc.get("module"),
        "total_functions": total_functions,
        "functions_with_knowledge": known_functions,
        "functions_unknown": len(unknown),
        "coverage_percent": round((known_functions * 100.0 / total_functions), 2) if total_functions else 0.0,
        "functions_by_best_confidence": by_confidence,
        "total_entries": len(doc.get("entries", [])),
        "function_entries": unknown_entries_count,
        "binary_notes": len(binary_notes),
        "scanned_all_functions": scanned_all,
        "top_unknown_functions": unknown[:cap_top],
        "next_step": "Pick the highest-caller entry from top_unknown_functions, run kb_context on it, then record findings with kb_note.",
    }

@jsonrpc
@idawrite
def kb_promote(
    target: Annotated[str, "Function address or name the entry belongs to, or 'binary' for a binary-scope note"],
    summary: Annotated[str, "The stored summary of the entry to change. An exact match wins; otherwise a case-insensitive substring is accepted as long as it matches exactly one entry"],
    new_confidence: Annotated[str, "The new level: verified, strong, inferred or guess. Promoting to 'verified' means you actually executed or emulated it and the behaviour matched"],
    new_evidence: Annotated[str, "Required. The NEW evidence that justifies the change - e.g. 'emulate_range over 0x140001000-0x1400010F4 with input \"abc\" returned 0x352441C2, matches CRC32'. The previous evidence is preserved in the entry history"],
) -> dict:
    if summary is None or not str(summary).strip():
        raise IDAError("kb_promote: 'summary' is required to identify the entry to change")
    if new_evidence is None or not str(new_evidence).strip():
        raise IDAError("kb_promote: 'new_evidence' is required. A confidence change with no new evidence is not a confidence change")
    evidence_text = str(new_evidence).strip()
    if len(evidence_text) > _KB_MAX_EVIDENCE:
        raise IDAError(f"kb_promote: 'new_evidence' is {len(evidence_text)} characters, limit is {_KB_MAX_EVIDENCE}")
    level = _kb_norm_confidence(new_confidence, "new_confidence")
    scope, ea, name = _kb_resolve_target(target)

    doc = _kb_load()
    needle = str(summary).strip().lower()
    candidates = []
    for entry in doc.get("entries", []):
        if entry.get("scope") != scope:
            continue
        if scope == "function" and entry.get("ea") != ea:
            continue
        candidates.append(entry)
    if not candidates:
        where = "binary scope" if scope == "binary" else hex(ea)
        raise IDAError(f"kb_promote: no knowledge entries recorded for {where}; use kb_note to create one first")

    exact = [e for e in candidates if str(e.get("summary", "")).strip().lower() == needle]
    matches = exact if exact else [e for e in candidates if needle in str(e.get("summary", "")).lower()]
    if not matches:
        raise IDAError(
            "kb_promote: no entry matches that summary. Recorded summaries here: "
            + "; ".join(str(e.get("summary", ""))[:80] for e in candidates[:10])
        )
    if len(matches) > 1:
        raise IDAError(
            "kb_promote: summary is ambiguous, it matches "
            + str(len(matches))
            + " entries: "
            + "; ".join(str(e.get("summary", ""))[:80] for e in matches[:10])
        )

    entry = matches[0]
    old_level = str(entry.get("confidence", "")).lower()
    now = _kb_now_iso()
    history = entry.get("history")
    if not isinstance(history, list):
        history = []
    history.append({
        "timestamp": now,
        "action": "confidence_change",
        "from_confidence": old_level,
        "to_confidence": level,
        "previous_evidence": entry.get("evidence"),
        "new_evidence": evidence_text,
    })
    entry["history"] = history[-32:]
    entry["confidence"] = level
    entry["evidence"] = evidence_text
    entry["func_name"] = name if scope == "function" else entry.get("func_name")
    entry["updated"] = now

    confirmed = _kb_save_and_verify(doc, [entry["id"]])[0]
    downgrade = _kb_rank(level) < _kb_rank(old_level)
    result = {
        "previous_confidence": old_level,
        "new_confidence": level,
        "unchanged": old_level == level,
        "downgrade": downgrade,
        "entry": _kb_entry_view(confirmed),
        "readback_confirmed": True,
    }
    if downgrade:
        result["warning"] = _kb_downgrade_warning(old_level, level, history[-1].get("previous_evidence"))
    return result
















































_VM_NATIVE_STACK_REGS = {"rsp", "esp", "sp", "rbp", "ebp", "bp"}

def _vm_mreg_name(mreg, size) -> str:
    try:
        n = ida_hexrays.get_mreg_name(int(mreg), int(size) if size else 8)
        if n:
            return n if isinstance(n, str) else n.decode("utf-8", errors="replace")
    except Exception:
        pass
    return "mreg%d" % int(mreg)

def _vm_to_signed(value: int, size: int) -> int:
    bits = (size or 8) * 8
    if bits <= 0 or bits > 64:
        bits = 64
    mask = (1 << bits) - 1
    v = int(value) & mask
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

def _vm_const_of(mop):
    if not mop:
        return None
    try:
        mop_n = getattr(ida_hexrays, "mop_n", None)
        if mop_n is None or mop.t != mop_n:
            return None
        return (int(mop.nnn.value), int(mop.size or 8))
    except Exception:
        return None

def _vm_decompose_ptr(mop) -> dict:
    out = {"kind": "other", "base": None, "base_mreg": None, "disp": None,
           "expr": _mop_to_string(mop)}
    if not mop:
        out["kind"] = "none"
        return out
    mop_r = getattr(ida_hexrays, "mop_r", None)
    mop_n = getattr(ida_hexrays, "mop_n", None)
    mop_S = getattr(ida_hexrays, "mop_S", None)
    mop_v = getattr(ida_hexrays, "mop_v", None)
    mop_a = getattr(ida_hexrays, "mop_a", None)
    mop_d = getattr(ida_hexrays, "mop_d", None)
    try:
        t = mop.t
    except Exception:
        return out
    try:
        if mop_r is not None and t == mop_r:
            out.update({"kind": "reg", "base": _vm_mreg_name(mop.r, mop.size),
                        "base_mreg": int(mop.r), "disp": 0})
            return out
        if mop_n is not None and t == mop_n:
            out.update({"kind": "const", "disp": int(mop.nnn.value)})
            return out
        if mop_S is not None and t == mop_S:
            off = None
            try:
                off = int(mop.s.off)
            except Exception:
                pass
            out.update({"kind": "stack", "base": "<stack_frame>", "disp": off})
            return out
        if mop_v is not None and t == mop_v:
            out.update({"kind": "global", "base": "<global>", "disp": int(mop.g)})
            return out
        if mop_a is not None and t == mop_a:
            out["kind"] = "address_of"
            return out
        if mop_d is not None and t == mop_d:
            sub = mop.d
            op = int(sub.opcode)
            m_add = getattr(ida_hexrays, "m_add", None)
            m_sub = getattr(ida_hexrays, "m_sub", None)
            
            for wrap in ("m_xdu", "m_xds", "m_low", "m_high", "m_mov"):
                w = getattr(ida_hexrays, wrap, None)
                if w is not None and op == w:
                    inner = _vm_decompose_ptr(sub.l)
                    inner["expr"] = out["expr"]
                    return inner
            if m_add is not None and op == m_add or (m_sub is not None and op == m_sub):
                sign = -1 if (m_sub is not None and op == m_sub) else 1
                lc = _vm_const_of(sub.l)
                rc = _vm_const_of(sub.r)
                lr = mop_r is not None and sub.l.t == mop_r
                rr = mop_r is not None and sub.r.t == mop_r
                if lr and rc is not None:
                    out.update({"kind": "reg_disp",
                                "base": _vm_mreg_name(sub.l.r, sub.l.size),
                                "base_mreg": int(sub.l.r),
                                "disp": sign * _vm_to_signed(rc[0], rc[1])})
                    return out
                if rr and lc is not None and sign == 1:
                    out.update({"kind": "reg_disp",
                                "base": _vm_mreg_name(sub.r.r, sub.r.size),
                                "base_mreg": int(sub.r.r),
                                "disp": _vm_to_signed(lc[0], lc[1])})
                    return out
                if lr and rr:
                    out.update({"kind": "reg_index",
                                "base": _vm_mreg_name(sub.l.r, sub.l.size),
                                "base_mreg": int(sub.l.r), "disp": None})
                    return out
    except Exception:
        pass
    return out

def _vm_gen_microcode_for_range(start: int, end: int):
    range_ctor = getattr(idaapi, "range_t", None)
    if range_ctor is None:
        return None, None, "idaapi.range_t unavailable in this IDA build"
    attempts: list = []
    for key in ("GLBOPT1", "LOCOPT", "PREOPTIMIZED", "GENERATED"):
        mmat_const = getattr(ida_hexrays, _MMAT_BY_NAME.get(key, ""), None)
        if mmat_const is None:
            continue
        try:
            hf = ida_hexrays.hexrays_failure_t()
            mbr = ida_hexrays.mba_ranges_t()
            mbr.ranges.push_back(range_ctor(start, end))
            mba = ida_hexrays.gen_microcode(mbr, hf, None, ida_hexrays.DECOMP_NO_WAIT, mmat_const)
            if mba:
                return mba, key, "snippet microcode at MMAT_%s" % key
            attempts.append("%s: %s" % (key, _hf_describe(hf)))
        except Exception as e:
            attempts.append("%s: %s: %s" % (key, type(e).__name__, e))
    return None, None, ("; ".join(attempts) if attempts else "snippet microcode failed")

def _vm_mba_for_handler(handler_ea: int):
    func = idaapi.get_func(handler_ea)
    if func and func.start_ea == handler_ea:
        mba, key, msg = _gen_microcode_with_fallback(func, "GLBOPT1")
        if mba:
            return mba, key, msg, "function"
        first_err = msg
    else:
        first_err = "no function starts at handler EA"
    end = _walk_block_end(handler_ea)
    if end <= handler_ea:
        return None, None, first_err, "none"
    mba, key, msg = _vm_gen_microcode_for_range(handler_ea, end)
    if mba:
        return mba, key, msg, "snippet"
    return None, None, "%s | %s" % (first_err, msg), "none"

def _vm_iter_minsns(mba, budget: int):
    count = 0
    for i in range(mba.qty):
        blk = mba.get_mblock(i)
        if not blk:
            continue
        curr = blk.head
        while curr is not None:
            if count >= budget:
                return
            count += 1
            yield i, curr
            try:
                curr = curr.next
            except Exception:
                break

def _vm_opcode_category(opcode: int) -> str:
    table = getattr(_vm_opcode_category, "_table", None)
    if table is None:
        groups = {
            "arith": ["m_add", "m_sub", "m_mul", "m_udiv", "m_sdiv", "m_umod", "m_smod", "m_neg"],
            "logic": ["m_or", "m_and", "m_xor", "m_bnot", "m_lnot"],
            "shift": ["m_shl", "m_shr", "m_sar"],
            "compare": ["m_setz", "m_setnz", "m_setae", "m_setb", "m_seta", "m_setbe",
                        "m_setg", "m_setge", "m_setl", "m_setle", "m_seto", "m_sets",
                        "m_setp", "m_cfadd", "m_ofadd", "m_cfshl", "m_cfshr"],
            "branch": ["m_jcnd", "m_jnz", "m_jz", "m_jae", "m_jb", "m_ja", "m_jbe",
                       "m_jg", "m_jge", "m_jl", "m_jle", "m_jtbl", "m_ijmp", "m_goto"],
            "memory": ["m_ldx", "m_stx", "m_ldc"],
            "call": ["m_call", "m_icall"],
            "ret": ["m_ret"],
            "stack": ["m_push", "m_pop"],
            "move": ["m_mov", "m_xds", "m_xdu", "m_low", "m_high"],
            "float": ["m_fadd", "m_fsub", "m_fmul", "m_fdiv", "m_fneg",
                      "m_f2i", "m_f2u", "m_i2f", "m_u2f", "m_f2f"],
            "other": ["m_nop", "m_und", "m_ext", "m_stx2", "m_und2"],
        }
        table = {}
        for label, names in groups.items():
            for n in names:
                v = getattr(ida_hexrays, n, None)
                if v is not None:
                    table[int(v)] = label
        _vm_opcode_category._table = table  
    return table.get(int(opcode), "other")

def _vm_opcode_name(opcode: int) -> str:
    names = getattr(_vm_opcode_name, "_names", None)
    if names is None:
        names = {}
        for attr in dir(ida_hexrays):
            if attr.startswith("m_"):
                try:
                    v = getattr(ida_hexrays, attr)
                except Exception:
                    continue
                if isinstance(v, int) and int(v) not in names:
                    names[int(v)] = attr
        _vm_opcode_name._names = names  
    return names.get(int(opcode), "op%d" % int(opcode))

def _vm_resolve_dispatcher(address_ea: int) -> dict:
    result = {"dispatcher": None, "table_ea": None, "handlers": [], "handler_indices": [],
              "table_entry_format": None, "table_holes": 0, "table_truncated": False,
              "resolution": "none", "notes": []}
    func = idaapi.get_func(address_ea)
    cands: list = []
    if func:
        cands = _analyze_dispatcher_in_function(func)
    if cands:
        
        
        
        
        
        
        primary = max(cands, key=lambda c: (int(c.get("handler_count") or 0),
                                            1 if c.get("table_ea") else 0))
        result["dispatcher"] = primary
        result["resolution"] = "dispatcher_found_in_containing_function"
        if len(cands) > 1:
            result["notes"].append(
                "%d dispatcher candidate(s) in this function; selected %s with %d handler(s). "
                "Other candidates: %s"
                % (len(cands), primary.get("dispatcher_ea"),
                   int(primary.get("handler_count") or 0),
                   [c.get("dispatcher_ea") for c in cands if c is not primary][:8]))
        if primary.get("table_ea"):
            t = parse_address(primary["table_ea"])
            raw, meta = _validate_handler_table_ex(t, max_entries=1024, min_required=4)
            result["table_ea"] = t
            result["handlers"] = [parse_address(h) for h in raw if h]
            
            
            
            result["handler_indices"] = [i for i, h in enumerate(raw) if h]
            result["table_entry_format"] = meta.get("entry_format")
            result["table_holes"] = int(meta.get("holes", 0) or 0)
            result["table_truncated"] = bool(meta.get("truncated"))
            if result["table_holes"]:
                result["notes"].append(
                    "handler table has %d empty slot(s); reported handler indices are TRUE "
                    "table indices and are therefore not contiguous." % result["table_holes"])
            if result["table_truncated"]:
                result["notes"].append(
                    "handler table decoding stopped early (unreadable entry, too many "
                    "consecutive holes, or the 1024-entry read window) - the real table "
                    "may be longer than reported.")
        return result
    
    try:
        op_type = idc.get_operand_type(address_ea, 0)
    except Exception:
        op_type = -1
    if op_type in (idaapi.o_mem, idaapi.o_displ):
        t = idc.get_operand_value(address_ea, 0)
        raw, meta = _validate_handler_table_ex(t, max_entries=1024, min_required=4)
        if any(raw):
            result["table_ea"] = t
            result["handlers"] = [parse_address(h) for h in raw if h]
            result["handler_indices"] = [i for i, h in enumerate(raw) if h]
            result["table_entry_format"] = meta.get("entry_format")
            result["table_holes"] = int(meta.get("holes", 0) or 0)
            result["table_truncated"] = bool(meta.get("truncated"))
            result["resolution"] = "table_read_directly_at_supplied_ea"
            return result
    result["notes"].append(
        "No dispatcher/handler table resolved. Handler-table entries may be encrypted or "
        "image-base-relative rather than absolute VAs; _validate_handler_table only accepts "
        "absolute VAs pointing into executable segments.")
    return result




def _vm_collect_handler_memory_profile(handler_ea: int, budget: int) -> dict:
    prof = {
        "ea": hex(handler_ea), "analyzed": False, "error": None, "source": "none",
        "maturity": None,
        "loads": [], "stores": [],
        "self_add_regs": {},      
        "stack_refs": 0, "global_refs": 0,
        "insn_seen": 0, "truncated": False,
    }
    mba, key, msg, source = _vm_mba_for_handler(handler_ea)
    if not mba:
        prof["error"] = msg
        return prof
    prof["analyzed"] = True
    prof["source"] = source
    prof["maturity"] = key

    m_ldx = getattr(ida_hexrays, "m_ldx", None)
    m_stx = getattr(ida_hexrays, "m_stx", None)
    m_add = getattr(ida_hexrays, "m_add", None)
    m_sub = getattr(ida_hexrays, "m_sub", None)
    mop_r = getattr(ida_hexrays, "mop_r", None)

    seen = 0
    for _blk, insn in _vm_iter_minsns(mba, budget):
        seen += 1
        try:
            op = int(insn.opcode)
            if m_ldx is not None and op == m_ldx:
                d = _vm_decompose_ptr(insn.r)
                d["size"] = int(insn.d.size) if insn.d else 0
                d["ea"] = hex(insn.ea) if insn.ea != idaapi.BADADDR else None
                prof["loads"].append(d)
                if d["kind"] == "stack" or (d["base"] or "") in _VM_NATIVE_STACK_REGS:
                    prof["stack_refs"] += 1
                if d["kind"] == "global":
                    prof["global_refs"] += 1
            elif m_stx is not None and op == m_stx:
                d = _vm_decompose_ptr(insn.d)
                d["size"] = int(insn.l.size) if insn.l else 0
                d["ea"] = hex(insn.ea) if insn.ea != idaapi.BADADDR else None
                prof["stores"].append(d)
                if d["kind"] == "stack" or (d["base"] or "") in _VM_NATIVE_STACK_REGS:
                    prof["stack_refs"] += 1
                if d["kind"] == "global":
                    prof["global_refs"] += 1
            elif (m_add is not None and op == m_add) or (m_sub is not None and op == m_sub):
                
                if (mop_r is not None and insn.d is not None and insn.d.t == mop_r
                        and insn.l is not None and insn.l.t == mop_r
                        and int(insn.d.r) == int(insn.l.r)):
                    c = _vm_const_of(insn.r)
                    if c is not None:
                        name = _vm_mreg_name(insn.d.r, insn.d.size)
                        delta = _vm_to_signed(c[0], c[1])
                        if m_sub is not None and op == m_sub:
                            delta = -delta
                        prof["self_add_regs"].setdefault(name, []).append(delta)
        except Exception:
            continue
    prof["insn_seen"] = seen
    prof["truncated"] = seen >= budget
    return prof

def _vm_confidence(agree: int, total: int, floor_hits: int = 2) -> str:
    if total <= 0 or agree < floor_hits:
        return "low"
    ratio = agree / float(total)
    if ratio >= 0.75 and agree >= 4:
        return "high"
    if ratio >= 0.5 and agree >= 3:
        return "medium"
    return "low"

@idaread
def vm_context_infer(
    address: Annotated[str, "EA of a VM dispatcher, VM entry, or any EA inside the function that contains them"],
    sample_handlers: Annotated[Optional[int], "How many handlers to sample from the handler table (default 12, hard max 64). Higher = better inference, slower."],
    instruction_budget: Annotated[Optional[int], "Max microcode instructions to walk per handler before marking it truncated (default 4000)"],
) -> dict:
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("Hex-Rays decompiler not available")
    ea = parse_address(address)
    cap = min(64, max(1, int(sample_handlers or 12)))
    budget = max(200, int(instruction_budget or 4000))

    resolved = _vm_resolve_dispatcher(ea)
    handlers_all = resolved["handlers"]
    notes = list(resolved["notes"])

    if not handlers_all:
        return {
            "input_ea": hex(ea),
            "resolution": resolved["resolution"],
            "dispatcher": resolved["dispatcher"],
            "handlers_total": 0,
            "handlers_sampled": 0,
            "analyzable": False,
            "notes": notes + ["Cannot infer VM context without handlers. Try dispatcher_find "
                              "first, pass the dispatcher EA it reports, or use vm_entry_scan."],
            "vm_context_register": None,
            "vip_register": None,
            "register_file": [],
            "protector_layout": {"verdict": "unknown", "confidence": "low", "evidence": []},
            "truncated": False,
        }

    sample = handlers_all[:cap]
    profiles: list = []
    failed: list = []
    truncated_any = False
    for h in sample:
        p = _vm_collect_handler_memory_profile(h, budget)
        if p["analyzed"]:
            profiles.append(p)
            truncated_any = truncated_any or p["truncated"]
        else:
            failed.append({"ea": hex(h), "error": p["error"]})

    analyzed_n = len(profiles)

    
    
    
    base_stats: dict = {}
    for p in profiles:
        for kind in ("loads", "stores"):
            for d in p[kind]:
                b = d.get("base")
                if not b or d.get("kind") not in ("reg", "reg_disp"):
                    continue
                st = base_stats.setdefault(b, {
                    "handlers": set(), "offsets": {}, "loads": 0, "stores": 0,
                    "sizes": {}, "examples": []})
                st["handlers"].add(p["ea"])
                st[kind] += 1
                off = d.get("disp")
                if off is not None:
                    st["offsets"].setdefault(off, {"loads": 0, "stores": 0, "sizes": {}})
                    st["offsets"][off][kind] += 1
                    sz = int(d.get("size") or 0)
                    if sz:
                        st["offsets"][off]["sizes"][sz] = st["offsets"][off]["sizes"].get(sz, 0) + 1
                        st["sizes"][sz] = st["sizes"].get(sz, 0) + 1
                if len(st["examples"]) < 6 and d.get("ea"):
                    st["examples"].append({"ea": d["ea"], "expr": d.get("expr"), "op": kind[:-1]})

    ctx_ranked: list = []
    for b, st in base_stats.items():
        distinct_offsets = len(st["offsets"])
        hcount = len(st["handlers"])
        rw = 1 if (st["loads"] > 0 and st["stores"] > 0) else 0
        score = (distinct_offsets * 2) + (hcount * 3) + (rw * 6)
        ctx_ranked.append((score, b, st, distinct_offsets, hcount, rw))
    ctx_ranked.sort(key=lambda x: (-x[0], x[1]))

    vm_ctx = None
    if ctx_ranked:
        score, bname, st, distinct_offsets, hcount, rw = ctx_ranked[0]
        evidence = [
            "base register '%s' is the pointer base of %d load(s) and %d store(s) across %d/%d "
            "analyzable handlers" % (bname, st["loads"], st["stores"], hcount, analyzed_n),
            "%d DISTINCT constant displacements observed off '%s' - a spread of fixed offsets "
            "read and written by many short handlers is the signature of a virtual register file"
            % (distinct_offsets, bname),
        ]
        if rw:
            evidence.append("'%s' is used for BOTH loads and stores (a register file is read AND written)" % bname)
        else:
            evidence.append("WEAKNESS: '%s' was only used for %s - a pure-read base is more "
                            "consistent with a bytecode/key stream than a register file"
                            % (bname, "loads" if st["loads"] else "stores"))
        for ex in st["examples"][:4]:
            evidence.append("example %s @ %s : %s" % (ex["op"], ex["ea"], ex["expr"]))
        runner_up = ctx_ranked[1][1] if len(ctx_ranked) > 1 else None
        conf = _vm_confidence(hcount, analyzed_n)
        if distinct_offsets < 3:
            conf = "low"
            evidence.append("CONFIDENCE CAPPED: fewer than 3 distinct offsets - not enough to "
                            "distinguish a register file from an ordinary struct access")
        vm_ctx = {
            "register": bname,
            "confidence": conf,
            "handlers_supporting": hcount,
            "handlers_analyzed": analyzed_n,
            "distinct_offsets": distinct_offsets,
            "loads": st["loads"],
            "stores": st["stores"],
            "runner_up_register": runner_up,
            "evidence": evidence,
        }

    
    
    
    
    vip_stats: dict = {}
    for p in profiles:
        load_bases = set(d.get("base") for d in p["loads"]
                         if d.get("kind") in ("reg", "reg_disp") and d.get("base"))
        for reg, deltas in p["self_add_regs"].items():
            small = [d for d in deltas if 0 < abs(d) <= 16]
            if not small:
                continue
            vs = vip_stats.setdefault(reg, {"handlers": set(), "deltas": {}, "as_load_base": 0,
                                            "small_loads": 0, "examples": []})
            vs["handlers"].add(p["ea"])
            for d in small:
                vs["deltas"][d] = vs["deltas"].get(d, 0) + 1
            if reg in load_bases:
                vs["as_load_base"] += 1
        for d in p["loads"]:
            b = d.get("base")
            if b and b in vip_stats and int(d.get("size") or 0) in (1, 2, 4):
                vip_stats[b]["small_loads"] += 1
                if len(vip_stats[b]["examples"]) < 4 and d.get("ea"):
                    vip_stats[b]["examples"].append({"ea": d["ea"], "expr": d.get("expr"),
                                                    "size": d.get("size")})

    vip = None
    if vip_stats:
        ranked = sorted(vip_stats.items(),
                        key=lambda kv: (-(len(kv[1]["handlers"]) * 4 + kv[1]["as_load_base"] * 3
                                          + kv[1]["small_loads"]), kv[0]))
        reg, vs = ranked[0]
        deltas = sorted(vs["deltas"].items(), key=lambda kv: -kv[1])
        evidence = [
            "register '%s' is self-incremented by a small constant in %d/%d analyzable handlers "
            "(deltas seen: %s) - this is the VIP advance"
            % (reg, len(vs["handlers"]), analyzed_n,
               ", ".join("%+d x%d" % (d, c) for d, c in deltas[:6])),
        ]
        if vs["as_load_base"]:
            evidence.append("'%s' is ALSO the base of loads in %d handler(s) - it is dereferenced, "
                            "not just a counter" % (reg, vs["as_load_base"]))
        else:
            evidence.append("WEAKNESS: '%s' was never observed as a load base in the sample - an "
                            "incremented register that is never dereferenced could be a loop "
                            "counter rather than a VIP" % reg)
        if vs["small_loads"]:
            evidence.append("%d load(s) through '%s' are 1/2/4 bytes wide - consistent with "
                            "fetching opcode bytes / operands from a bytecode stream"
                            % (vs["small_loads"], reg))
        for ex in vs["examples"][:3]:
            evidence.append("example fetch @ %s : %s (size %s)" % (ex["ea"], ex["expr"], ex["size"]))
        conf = _vm_confidence(len(vs["handlers"]), analyzed_n)
        if not vs["as_load_base"]:
            conf = "low"
        if vm_ctx and vm_ctx["register"] == reg:
            conf = "low"
            evidence.append("CONFIDENCE CAPPED: same register was also ranked #1 as the VM context "
                            "pointer; the two roles cannot be separated from this sample")
        vip = {
            "register": reg,
            "confidence": conf,
            "handlers_supporting": len(vs["handlers"]),
            "handlers_analyzed": analyzed_n,
            "increment_deltas": [{"delta": d, "count": c} for d, c in deltas[:8]],
            "evidence": evidence,
        }

    
    register_file: list = []
    if vm_ctx:
        st = base_stats.get(vm_ctx["register"], {"offsets": {}})
        for off in sorted(st["offsets"].keys()):
            o = st["offsets"][off]
            sizes = sorted(o["sizes"].items(), key=lambda kv: -kv[1])
            register_file.append({
                "offset": off,
                "offset_hex": hex(off) if off >= 0 else "-" + hex(-off),
                "reads": o["loads"],
                "writes": o["stores"],
                "access_sizes": [{"size": s, "count": c} for s, c in sizes],
                "role_hint": ("read_write_slot" if o["loads"] and o["stores"]
                              else ("read_only_slot" if o["loads"] else "write_only_slot")),
            })

    
    stack_refs = sum(p["stack_refs"] for p in profiles)
    global_refs = sum(p["global_refs"] for p in profiles)
    layout_evidence: list = []
    ctx_is_stack_derived = False
    if vm_ctx:
        
        host = idaapi.get_func(ea)
        if host:
            scanned = 0
            for iea in idautils.FuncItems(host.start_ea):
                scanned += 1
                if scanned > 4000:
                    layout_evidence.append("host-function scan for 'mov ctx, rsp' truncated at 4000 insns")
                    break
                mnem = (idc.print_insn_mnem(iea) or "").lower()
                if mnem not in ("mov", "lea"):
                    continue
                op0 = (idc.print_operand(iea, 0) or "").lower()
                op1 = (idc.print_operand(iea, 1) or "").lower()
                if vm_ctx["register"].lower() in op0 and any(r in op1 for r in ("rsp", "esp", "rbp", "ebp")):
                    ctx_is_stack_derived = True
                    layout_evidence.append(
                        "@%s: '%s %s, %s' initializes the inferred VM context register from the "
                        "native stack pointer" % (hex(iea), mnem, op0, op1))
                    break
    if stack_refs:
        layout_evidence.append("%d handler memory reference(s) resolve to native-stack operands "
                               "(stack frame slots or rsp/rbp bases)" % stack_refs)
    if global_refs:
        layout_evidence.append("%d handler memory reference(s) resolve to fixed globals inside the "
                               "image" % global_refs)

    verdict = "unknown"
    layout_conf = "low"
    if ctx_is_stack_derived and stack_refs >= global_refs:
        verdict = "vmprotect_style_native_stack_context"
        layout_conf = "medium" if analyzed_n >= 4 else "low"
    elif global_refs > stack_refs * 2 and global_refs >= 4:
        verdict = "themida_style_in_binary_context"
        layout_conf = "medium" if analyzed_n >= 4 else "low"
    elif stack_refs > global_refs * 2 and stack_refs >= 4:
        verdict = "vmprotect_style_native_stack_context"
        layout_conf = "low"
    if verdict == "unknown":
        layout_evidence.append("Evidence does not clearly favor either layout. Do NOT assume the "
                               "VMProtect native-stack layout is universal - Themida keeps the VM "
                               "context inside the binary, which is what allows it to nest "
                               "virtualization.")

    return {
        "input_ea": hex(ea),
        "resolution": resolved["resolution"],
        "dispatcher": resolved["dispatcher"],
        "handler_table_ea": hex(resolved["table_ea"]) if resolved["table_ea"] else None,
        "handlers_total": len(handlers_all),
        "handlers_sampled": len(sample),
        "handlers_analyzed": analyzed_n,
        "handlers_failed": failed,
        "analyzable": analyzed_n > 0,
        "partial": bool(failed) or len(sample) < len(handlers_all),
        "truncated": truncated_any or len(sample) < len(handlers_all),
        "vm_context_register": vm_ctx,
        "vip_register": vip,
        "register_file": register_file,
        "register_file_note": ("Offsets are constant displacements off the inferred VM context "
                               "register, aggregated across handlers. An offset appearing in only "
                               "one handler is weak evidence."),
        "base_register_ranking": [
            {"register": b, "score": s, "handlers": len(st["handlers"]),
             "distinct_offsets": do, "loads": st["loads"], "stores": st["stores"]}
            for s, b, st, do, _hc, _rw in ctx_ranked[:6]
        ],
        "protector_layout": {
            "verdict": verdict,
            "confidence": layout_conf,
            "native_stack_references": stack_refs,
            "in_image_global_references": global_refs,
            "evidence": layout_evidence,
        },
        "notes": notes + [
            "ALL fields here are inferences derived from a SAMPLE of handlers. Confirm the VM "
            "context and VIP registers dynamically (breakpoint the dispatcher, inspect registers) "
            "before building a devirtualizer on them.",
        ],
    }




def _vm_handler_fingerprint_from_asm(start: int, end: int) -> dict:
    cats: dict = {}
    mnems: dict = {}
    stack_touch = 0
    insn_count = 0
    ea = start
    while ea < end and ea != idaapi.BADADDR and insn_count < 512:
        m = (idc.print_insn_mnem(ea) or "").lower()
        if m:
            insn_count += 1
            mnems[m] = mnems.get(m, 0) + 1
            if m in ("add", "sub", "inc", "dec", "neg", "mul", "imul", "div", "idiv", "adc", "sbb"):
                cats["arith"] = cats.get("arith", 0) + 1
            elif m in ("xor", "or", "and", "not", "test"):
                cats["logic"] = cats.get("logic", 0) + 1
            elif m in ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr", "sal"):
                cats["shift"] = cats.get("shift", 0) + 1
            elif m in ("cmp", "test"):
                cats["compare"] = cats.get("compare", 0) + 1
            elif m in ("push", "pop", "pushfq", "popfq", "pushf", "popf"):
                cats["stack"] = cats.get("stack", 0) + 1
                stack_touch += 1
            elif m in ("mov", "movzx", "movsx", "movsxd", "lea", "xchg"):
                cats["move"] = cats.get("move", 0) + 1
            elif m.startswith("j"):
                cats["branch"] = cats.get("branch", 0) + 1
            elif m in ("call",):
                cats["call"] = cats.get("call", 0) + 1
            elif m in ("ret", "retn"):
                cats["ret"] = cats.get("ret", 0) + 1
        for n in range(3):
            try:
                if idc.get_operand_type(ea, n) == idaapi.o_void:
                    break
                txt = (idc.print_operand(ea, n) or "").lower()
                if any(r in txt for r in ("rsp", "esp", "rbp", "ebp")):
                    stack_touch += 1
            except Exception:
                break
        nxt = idc.next_head(ea, end)
        if nxt == idaapi.BADADDR or nxt <= ea:
            break
        ea = nxt
    return {"categories": cats, "mnemonics": mnems, "stack_touches": stack_touch,
            "instruction_count": insn_count}

@idaread
def handler_semantics(
    dispatcher_address: Annotated[str, "EA of the VM dispatcher (or a function/EA that contains it)"],
    vm_context_register: Annotated[Optional[str], "Inferred VM context pointer register from vm_context_infer (e.g. 'rbx'). If null, the tool re-derives the dominant base register itself and says so."],
    vip_register: Annotated[Optional[str], "Inferred VIP register from vm_context_infer (e.g. 'rsi'). Required for reliable branch-handler detection; if null, VIP-write detection is reported as unavailable."],
    max_handlers: Annotated[Optional[int], "Cap on handlers to fingerprint (default 64, hard max 512). Exceeding the table size sets truncated=true."],
    instruction_budget: Annotated[Optional[int], "Max microcode instructions walked per handler (default 3000)"],
) -> dict:
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("Hex-Rays decompiler not available")
    ea = parse_address(dispatcher_address)
    cap = min(512, max(1, int(max_handlers or 64)))
    budget = max(200, int(instruction_budget or 3000))

    resolved = _vm_resolve_dispatcher(ea)
    handlers_all = resolved["handlers"]
    if not handlers_all:
        raise IDAError("handler_semantics: no handler table resolved from %s (%s). Run "
                       "dispatcher_find / vm_entry_scan first, or the table entries are not "
                       "absolute VAs (encrypted / RVA / image-base-relative)."
                       % (hex(ea), "; ".join(resolved["notes"]) or "no notes"))

    sample = handlers_all[:cap]
    
    
    
    
    table_indices = (resolved.get("handler_indices") or list(range(len(handlers_all))))[:cap]
    ctx_reg = (vm_context_register or "").strip().lower() or None
    vip_reg = (vip_register or "").strip().lower() or None
    ctx_reg_derived = False

    
    if ctx_reg is None:
        tally: dict = {}
        for h in sample[:16]:
            p = _vm_collect_handler_memory_profile(h, budget)
            if not p["analyzed"]:
                continue
            for kind in ("loads", "stores"):
                for d in p[kind]:
                    b = (d.get("base") or "").lower()
                    if b and d.get("kind") in ("reg", "reg_disp"):
                        tally[b] = tally.get(b, 0) + 1
        if tally:
            ctx_reg = max(tally.items(), key=lambda kv: kv[1])[0]
            ctx_reg_derived = True

    m_ldx = getattr(ida_hexrays, "m_ldx", None)
    m_stx = getattr(ida_hexrays, "m_stx", None)
    mop_r = getattr(ida_hexrays, "mop_r", None)

    out_handlers: list = []
    ok_n = 0
    fallback_n = 0
    dead_n = 0
    truncated_any = False

    for idx, h in enumerate(sample):
        hfunc = idaapi.get_func(h)
        if hfunc and hfunc.start_ea == h:
            start, end = hfunc.start_ea, hfunc.end_ea
        else:
            start, end = h, _walk_block_end(h)
        size = max(0, end - start)

        entry: dict = {
            "index": (table_indices[idx] if idx < len(table_indices) else idx),
            "sample_position": idx,
            "ea": hex(start),
            "size": size,
            "is_function": bool(hfunc and hfunc.start_ea == h),
        }

        mba, key, msg, source = _vm_mba_for_handler(h)
        if not mba:
            asm = _vm_handler_fingerprint_from_asm(start, end)
            if asm["instruction_count"] == 0:
                dead_n += 1
                entry.update({
                    "analysis_source": "none",
                    "analyzable": False,
                    "error": msg,
                    "confidence": "none",
                })
                out_handlers.append(entry)
                continue
            fallback_n += 1
            entry.update({
                "analysis_source": "disassembly_fallback",
                "analyzable": True,
                "microcode_error": msg,
                "instruction_count": asm["instruction_count"],
                "operations": asm["categories"],
                "top_mnemonics": sorted(asm["mnemonics"].items(), key=lambda kv: -kv[1])[:8],
                "touches_native_stack": asm["stack_touches"] > 0,
                "native_stack_refs": asm["stack_touches"],
                "context_loads": None,
                "context_stores": None,
                "context_offsets": None,
                "writes_vip": None,
                "confidence": "low",
                "caveat": ("Microcode generation failed; this fingerprint is from raw "
                           "disassembly. VM-context offsets and VIP writes are NOT available "
                           "at this level - do not classify this handler as a branch handler "
                           "from this row alone."),
            })
            out_handlers.append(entry)
            continue

        ok_n += 1
        cats: dict = {}
        opnames: dict = {}
        ctx_loads = 0
        ctx_stores = 0
        ctx_offsets: dict = {}
        other_loads = 0
        other_stores = 0
        stack_refs = 0
        global_refs = 0
        vip_writes: list = []
        seen = 0
        for _blk, insn in _vm_iter_minsns(mba, budget):
            seen += 1
            try:
                op = int(insn.opcode)
                cat = _vm_opcode_category(op)
                cats[cat] = cats.get(cat, 0) + 1
                nm = _vm_opcode_name(op)
                opnames[nm] = opnames.get(nm, 0) + 1

                if m_ldx is not None and op == m_ldx:
                    d = _vm_decompose_ptr(insn.r)
                    b = (d.get("base") or "").lower()
                    if ctx_reg and b == ctx_reg and d.get("disp") is not None:
                        ctx_loads += 1
                        o = ctx_offsets.setdefault(d["disp"], {"r": 0, "w": 0})
                        o["r"] += 1
                    else:
                        other_loads += 1
                    if d.get("kind") == "stack" or b in _VM_NATIVE_STACK_REGS:
                        stack_refs += 1
                    if d.get("kind") == "global":
                        global_refs += 1
                elif m_stx is not None and op == m_stx:
                    d = _vm_decompose_ptr(insn.d)
                    b = (d.get("base") or "").lower()
                    if ctx_reg and b == ctx_reg and d.get("disp") is not None:
                        ctx_stores += 1
                        o = ctx_offsets.setdefault(d["disp"], {"r": 0, "w": 0})
                        o["w"] += 1
                    else:
                        other_stores += 1
                    if d.get("kind") == "stack" or b in _VM_NATIVE_STACK_REGS:
                        stack_refs += 1
                    if d.get("kind") == "global":
                        global_refs += 1

                
                
                if vip_reg and mop_r is not None and insn.d is not None:
                    try:
                        if insn.d.t == mop_r and _vm_mreg_name(insn.d.r, insn.d.size).lower() == vip_reg:
                            m_add = getattr(ida_hexrays, "m_add", None)
                            is_simple_advance = False
                            if m_add is not None and op == m_add and insn.l is not None:
                                if insn.l.t == mop_r and int(insn.l.r) == int(insn.d.r):
                                    c = _vm_const_of(insn.r)
                                    if c is not None and abs(_vm_to_signed(c[0], c[1])) <= 16:
                                        is_simple_advance = True
                            if not is_simple_advance:
                                vip_writes.append({
                                    "ea": hex(insn.ea) if insn.ea != idaapi.BADADDR else None,
                                    "op": nm,
                                    "value_expr": _mop_to_string(insn.l),
                                })
                    except Exception:
                        pass
            except Exception:
                continue

        truncated_h = seen >= budget
        truncated_any = truncated_any or truncated_h

        asm_count = 0
        w = start
        while w < end and w != idaapi.BADADDR and asm_count < 512:
            asm_count += 1
            nxt = idc.next_head(w, end)
            if nxt == idaapi.BADADDR or nxt <= w:
                break
            w = nxt

        entry.update({
            "analysis_source": "microcode_%s" % source,
            "analyzable": True,
            "maturity": key,
            "instruction_count": asm_count,
            "microcode_insns": seen,
            "truncated": truncated_h,
            "operations": cats,
            "top_micro_ops": sorted(opnames.items(), key=lambda kv: -kv[1])[:8],
            "context_register_used": ctx_reg,
            "context_loads": ctx_loads,
            "context_stores": ctx_stores,
            "context_offsets": [
                {"offset": o, "offset_hex": (hex(o) if o >= 0 else "-" + hex(-o)),
                 "reads": v["r"], "writes": v["w"]}
                for o, v in sorted(ctx_offsets.items())
            ],
            "non_context_loads": other_loads,
            "non_context_stores": other_stores,
            "touches_native_stack": stack_refs > 0,
            "native_stack_refs": stack_refs,
            "in_image_global_refs": global_refs,
            "writes_vip": (len(vip_writes) > 0) if vip_reg else None,
            "vip_writes": vip_writes if vip_reg else None,
            "confidence": "medium" if (ctx_reg and not truncated_h) else "low",
        })
        if not vip_reg:
            entry["vip_note"] = ("vip_register was not supplied - branch-handler detection is "
                                 "UNAVAILABLE for this handler, not negative.")
        if ctx_reg_derived:
            entry["context_register_note"] = ("vm_context_register was not supplied; '%s' was "
                                              "derived as the dominant base over the first 16 "
                                              "handlers. This is a guess." % ctx_reg)
        out_handlers.append(entry)

    return {
        "dispatcher_address": hex(ea),
        "resolution": resolved["resolution"],
        "handler_table_ea": hex(resolved["table_ea"]) if resolved["table_ea"] else None,
        "handlers_total": len(handlers_all),
        "handler_table_entry_format": resolved.get("table_entry_format"),
        "handler_table_holes": resolved.get("table_holes", 0),
        "handler_table_truncated": resolved.get("table_truncated", False),
        "index_note": ("`index` is the handler's TRUE index in the dispatcher table (empty "
                       "table slots keep their index, so the sequence can have gaps); "
                       "`sample_position` is its position in this reply."),
        "handlers_reported": len(out_handlers),
        "microcode_ok": ok_n,
        "disassembly_fallback": fallback_n,
        "unanalyzable": dead_n,
        "truncated": truncated_any or len(sample) < len(handlers_all),
        "vm_context_register": ctx_reg,
        "vm_context_register_source": ("caller" if vm_context_register else
                                       ("derived" if ctx_reg_derived else "unknown")),
        "vip_register": vip_reg,
        "handlers": out_handlers,
        "classification_guidance": [
            "This tool deliberately does NOT name handlers. Classify from the fingerprint:",
            "2 context reads + 1 context write + operations.arith -> candidate VM_ADD/VM_SUB",
            "1 context read + 1 native-stack store (or push) -> candidate VM_PUSH",
            "1 native-stack load + 1 context write -> candidate VM_POP",
            "writes_vip == true with a non-constant value -> candidate VM_JMP / VM_JCC",
            "operations.compare > 0 plus a context write -> candidate VM_CMP / flag handler",
            "a single wide load whose base is neither the context nor the stack -> candidate "
            "VM_LOAD (memory read of the guest address space)",
            "Rows with analysis_source == disassembly_fallback have NULL context/VIP fields; "
            "absence there is missing data, not evidence of absence.",
        ],
    }




def _vm_region_bounds(ea: int) -> tuple:
    seg = idaapi.getseg(ea)
    if not seg:
        return (None, None, None)
    return (seg.start_ea, seg.end_ea, idaapi.get_segm_name(seg) or "<noname>")

def _vm_xref_profile(ea: int, cap: int = 64) -> dict:
    refs: list = []
    truncated = False
    n = 0
    try:
        for x in idautils.XrefsTo(ea):
            n += 1
            if n > cap:
                truncated = True
                break
            f = idaapi.get_func(x.frm)
            refs.append({
                "from": hex(x.frm),
                "is_code": bool(x.iscode),
                "function": hex(f.start_ea) if f else None,
                "function_name": (ida_funcs.get_func_name(f.start_ea) if f else None),
            })
    except Exception:
        pass
    return {"count": n, "refs": refs[:cap], "truncated": truncated}

@idaread
def vm_bytecode_locate(
    address: Annotated[str, "EA of the VM dispatcher / VM entry whose bytecode stream should be located"],
    vip_register: Annotated[Optional[str], "VIP register from vm_context_infer (e.g. 'rsi'). If null, this tool runs its own reduced inference and lowers confidence accordingly."],
    window_size: Annotated[Optional[int], "Bytes to sample when computing candidate entropy (default 4096, hard max 65536)"],
    max_candidates: Annotated[Optional[int], "Max candidate regions to return (default 8, hard max 32)"],
) -> dict:
    ea = parse_address(address)
    win = min(65536, max(256, int(window_size or 4096)))
    cap = min(32, max(1, int(max_candidates or 8)))

    reasons: list = []
    vip = (vip_register or "").strip().lower() or None
    vip_source = "caller"
    if vip is None:
        vip_source = "self_inferred"
        
        
        try:
            _inner = getattr(vm_context_infer, "__wrapped__", None)
            inferred = _inner(address, 8, 2000) if _inner else None
        except Exception:
            inferred = None
        if isinstance(inferred, dict) and inferred.get("vip_register"):
            vip = (inferred["vip_register"]["register"] or "").lower()
            reasons.append("VIP register '%s' self-inferred (confidence %s); caller did not supply one."
                           % (vip, inferred["vip_register"].get("confidence")))
        else:
            vip_source = "unavailable"
            reasons.append("No VIP register supplied and none could be inferred. Candidates below "
                           "come only from the generic data-reference sweep and are WEAK.")

    host = idaapi.get_func(ea)
    candidates: dict = {}   
    scan_truncated = False

    
    if vip and host:
        
        for anchor in (ea, host.start_ea):
            try:
                val, ev_ea = _trace_arg_back(anchor, vip, max_back=80)
            except Exception:
                val, ev_ea = (None, None)
            if val and val not in (0, idaapi.BADADDR):
                candidates.setdefault(val, []).append(
                    "VIP init traced: instruction @%s loads '%s' with %s (backward def-use scan "
                    "from %s)" % (hex(ev_ea), vip, hex(val), hex(anchor)))
        if not candidates:
            reasons.append("Backward def-use scan for '%s' found no direct mov/lea immediate. The "
                           "VIP is likely computed (image-base relative, decrypted, or passed in "
                           "from the VM entry stub) - trace it from the VM entry instead, or "
                           "resolve it dynamically." % vip)

    
    if host:
        scanned = 0
        for iea in idautils.FuncItems(host.start_ea):
            scanned += 1
            if scanned > 8000:
                scan_truncated = True
                break
            try:
                for x in idautils.DataRefsFrom(iea):
                    seg = idaapi.getseg(x)
                    if not seg or (seg.perm & idaapi.SEGPERM_EXEC):
                        continue
                    candidates.setdefault(x, []).append(
                        "data reference from VM code @%s -> %s (non-executable segment '%s')"
                        % (hex(iea), hex(x), idaapi.get_segm_name(seg) or "?"))
            except Exception:
                continue
    else:
        reasons.append("No function contains %s; only explicitly traced candidates are reported."
                       % hex(ea))

    
    out: list = []
    for target, evidence in candidates.items():
        seg_start, seg_end, seg_name = _vm_region_bounds(target)
        if seg_start is None:
            continue
        seg = idaapi.getseg(target)
        if seg and (seg.perm & idaapi.SEGPERM_EXEC):
            
            continue
        avail = max(0, seg_end - target)
        take = min(win, avail)
        data = ida_bytes.get_bytes(target, take) or b""
        ent = _shannon_entropy(data)
        xp = _vm_xref_profile(target)

        vm_only = False
        if host and xp["count"]:
            in_host = sum(1 for r in xp["refs"]
                          if r["function"] and parse_address(r["function"]) == host.start_ea)
            vm_only = in_host == len(xp["refs"]) and not xp["truncated"]

        score = 0
        ev = list(evidence)
        if any("VIP init traced" in e for e in evidence):
            score += 40
        ent_r = round(ent, 4)
        if ent >= 7.0:
            score += 25
            ev.append("entropy %.4f over %d sampled bytes - near-random, consistent with "
                      "encrypted or densely packed bytecode" % (ent, take))
        elif ent >= 5.5:
            score += 12
            ev.append("entropy %.4f over %d sampled bytes - elevated, consistent with bytecode "
                      "but also with compressed/packed data" % (ent, take))
        else:
            ev.append("entropy %.4f over %d sampled bytes - LOW. Plain bytecode CAN be low-entropy, "
                      "but so can ordinary .data; this is weak either way" % (ent, take))
        if vm_only:
            score += 25
            ev.append("referenced ONLY from the VM function %s (%d xref(s)) - a private stream, "
                      "not shared program data"
                      % (hex(host.start_ea), xp["count"]))
        elif xp["count"] > 8:
            score -= 10
            ev.append("referenced from %d site(s)%s - broadly shared data is unlikely to be a "
                      "bytecode stream" % (xp["count"], " (list truncated)" if xp["truncated"] else ""))
        if avail < 64:
            score -= 20
            ev.append("only %d bytes remain to the end of segment '%s' - too small to hold a "
                      "meaningful bytecode program" % (avail, seg_name))

        s = _read_string_at(target, 32)
        if s and len(s) >= 6 and s.isprintable():
            score -= 15
            ev.append("target decodes as the printable string %r - most likely a string literal, "
                      "not bytecode" % s[:32])

        if score >= 55:
            conf = "high"
        elif score >= 30:
            conf = "medium"
        else:
            conf = "low"

        out.append({
            "address": hex(target),
            "segment": seg_name,
            "segment_range": [hex(seg_start), hex(seg_end)],
            "bytes_to_segment_end": avail,
            "sampled_bytes": take,
            "entropy": ent_r,
            "first_bytes_hex": data[:32].hex(),
            "xref_count": xp["count"],
            "xrefs_truncated": xp["truncated"],
            "referenced_only_from_vm_function": vm_only,
            "score": score,
            "confidence": conf,
            "evidence": ev,
        })

    out.sort(key=lambda c: -c["score"])
    truncated = scan_truncated or len(out) > cap
    out = out[:cap]

    if not out:
        reasons.append("No validated candidate regions. Under VMProtect 3.x the bytecode pointer is "
                       "usually loaded relative to the image base and then decrypted, and under "
                       "Themida the stream may be produced only at runtime - in both cases a static "
                       "trace legitimately finds nothing and dynamic analysis is required.")

    return {
        "input_ea": hex(ea),
        "vm_function": hex(host.start_ea) if host else None,
        "vip_register": vip,
        "vip_register_source": vip_source,
        "candidates_found": len(out),
        "candidates": out,
        "truncated": truncated,
        "reasons": reasons,
        "note": ("Candidates are RANKED INFERENCES. The score is a heuristic combination of "
                 "VIP-trace provenance, entropy, and reference locality; only the VIP-trace "
                 "component is causal, the rest is circumstantial."),
    }




_VM_CMP_SEMANTICS = {
    
    "m_jz":  ("eq", lambda l, r: l == r),
    "m_jnz": ("ne", lambda l, r: l != r),
    "m_jae": ("uge", None),
    "m_jb":  ("ult", None),
    "m_ja":  ("ugt", None),
    "m_jbe": ("ule", None),
    "m_jg":  ("sgt", None),
    "m_jge": ("sge", None),
    "m_jl":  ("slt", None),
    "m_jle": ("sle", None),
}

def _vm_eval_relation(kind: str, lv: int, rv: int, size: int):
    mask = (1 << ((size or 8) * 8)) - 1
    lu, ru = lv & mask, rv & mask
    ls, rs = _vm_to_signed(lv, size), _vm_to_signed(rv, size)
    return {
        "eq": lu == ru, "ne": lu != ru,
        "uge": lu >= ru, "ult": lu < ru, "ugt": lu > ru, "ule": lu <= ru,
        "sgt": ls > rs, "sge": ls >= rs, "slt": ls < rs, "sle": ls <= rs,
    }.get(kind)

def _vm_same_register(a, b) -> bool:
    mop_r = getattr(ida_hexrays, "mop_r", None)
    if mop_r is None or a is None or b is None:
        return False
    try:
        return (a.t == mop_r and b.t == mop_r and int(a.r) == int(b.r)
                and int(a.size) == int(b.size) and int(a.size) > 0)
    except Exception:
        return False

def _vm_intrablock_const(blk, upto_insn, mop) -> tuple:
    mop_r = getattr(ida_hexrays, "mop_r", None)
    m_mov = getattr(ida_hexrays, "m_mov", None)
    if mop_r is None or m_mov is None or mop is None:
        return (None, None, None)
    try:
        if mop.t != mop_r:
            return (None, None, None)
        target = int(mop.r)
    except Exception:
        return (None, None, None)
    found = None
    curr = blk.head
    steps = 0
    while curr is not None and curr is not upto_insn and steps < 2000:
        steps += 1
        try:
            d = curr.d
            if d is not None and d.t == mop_r and int(d.r) == target:
                c = _vm_const_of(curr.l) if int(curr.opcode) == m_mov else None
                found = (c[0], c[1], curr.ea) if c else None
        except Exception:
            found = None
        try:
            curr = curr.next
        except Exception:
            break
    if found and found[0] is not None:
        return found
    return (None, None, None)

@idaread
def opaque_predicate_scan(
    address: Annotated[str, "Address of the function to scan (any EA within it)"],
    maturity: Annotated[Optional[str], "Microcode maturity: GENERATED | PREOPTIMIZED | LOCOPT | CALLS | GLBOPT1 | GLBOPT2 | GLBOPT3 | LVARS (default GLBOPT1 - low enough that Hex-Rays has not already folded the predicate away, high enough that junk is gone)"],
    max_branches: Annotated[Optional[int], "Max conditional branches to report (default 64, hard max 512)"],
    instruction_budget: Annotated[Optional[int], "Max microcode instructions to walk (default 20000)"],
) -> dict:
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("Hex-Rays decompiler not available")
    ea = parse_address(address)
    func = idaapi.get_func(ea)
    if not func:
        raise IDAError("No function at %s" % hex(ea))

    mat_key = (maturity or "GLBOPT1").upper().replace("MMAT_", "")
    if mat_key not in _MMAT_BY_NAME:
        raise IDAError("Unknown maturity '%s'. Choose: %s" % (maturity, sorted(_MMAT_BY_NAME.keys())))

    mba, used_key, chain_msg = _gen_microcode_with_fallback(func, mat_key)
    if not mba:
        raise IDAError("opaque_predicate_scan failed: %s" % chain_msg)

    cap = min(512, max(1, int(max_branches or 64)))
    budget = max(1000, int(instruction_budget or 20000))

    m_jcnd = getattr(ida_hexrays, "m_jcnd", None)
    branch_ops = {}
    for name in _VM_CMP_SEMANTICS:
        v = getattr(ida_hexrays, name, None)
        if v is not None:
            branch_ops[int(v)] = name
    set_ops = {}
    for name, kind in (("m_setz", "eq"), ("m_setnz", "ne"), ("m_setae", "uge"), ("m_setb", "ult"),
                       ("m_seta", "ugt"), ("m_setbe", "ule"), ("m_setg", "sgt"), ("m_setge", "sge"),
                       ("m_setl", "slt"), ("m_setle", "sle")):
        v = getattr(ida_hexrays, name, None)
        if v is not None:
            set_ops[int(v)] = (name, kind)

    findings: list = []
    total_branches = 0
    undecided = 0
    seen = 0
    truncated = False

    for i in range(mba.qty):
        blk = mba.get_mblock(i)
        if not blk:
            continue
        curr = blk.head
        while curr is not None:
            if seen >= budget:
                truncated = True
                break
            seen += 1
            try:
                op = int(curr.opcode)
                is_cond = op in branch_ops or (m_jcnd is not None and op == m_jcnd)
                if not is_cond:
                    curr = curr.next
                    continue
                total_branches += 1

                
                kind = None
                lm = rm = None
                opname = _vm_opcode_name(op)
                if op in branch_ops:
                    kind = _VM_CMP_SEMANTICS[branch_ops[op]][0]
                    lm, rm = curr.l, curr.r
                elif m_jcnd is not None and op == m_jcnd:
                    mop_d = getattr(ida_hexrays, "mop_d", None)
                    c = _vm_const_of(curr.l)
                    if c is not None:
                        kind, lm, rm = "ne", curr.l, None
                    elif mop_d is not None and curr.l is not None and curr.l.t == mop_d:
                        sub = curr.l.d
                        sop = int(sub.opcode)
                        if sop in set_ops:
                            opname = "m_jcnd(%s)" % set_ops[sop][0]
                            kind = set_ops[sop][1]
                            lm, rm = sub.l, sub.r
                        else:
                            kind = None
                    else:
                        kind = None

                cond_expr = "%s %s, %s" % (opname, _mop_to_string(curr.l), _mop_to_string(curr.r))
                base = {
                    "ea": hex(curr.ea) if curr.ea != idaapi.BADADDR else None,
                    "block": i,
                    "opcode": opname,
                    "condition": cond_expr,
                }

                decided = None

                
                if kind is not None and lm is not None:
                    lc = _vm_const_of(lm)
                    if rm is None and kind == "ne":
                        if lc is not None:
                            taken = lc[0] != 0
                            decided = {
                                "determination": "always_taken" if taken else "never_taken",
                                "confidence": "certain",
                                "reasoning": ["m_jcnd condition is the literal constant %s; a "
                                              "constant condition is decided by the microcode "
                                              "itself, no context needed" % hex(lc[0])],
                            }
                    else:
                        rc = _vm_const_of(rm)
                        if lc is not None and rc is not None:
                            size = max(lc[1], rc[1]) or 8
                            res = _vm_eval_relation(kind, lc[0], rc[0], size)
                            if res is not None:
                                decided = {
                                    "determination": "always_taken" if res else "never_taken",
                                    "confidence": "certain",
                                    "reasoning": ["both operands are microcode constants: %s %s %s "
                                                  "(width %d bytes) evaluates to %s"
                                                  % (hex(lc[0]), kind, hex(rc[0]), size, res)],
                                }
                        
                        elif _vm_same_register(lm, rm):
                            res = {"eq": True, "ne": False, "uge": True, "ule": True,
                                   "sge": True, "sle": True, "ult": False, "ugt": False,
                                   "slt": False, "sgt": False}.get(kind)
                            if res is not None:
                                decided = {
                                    "determination": "always_taken" if res else "never_taken",
                                    "confidence": "certain",
                                    "reasoning": ["both operands are the SAME microregister '%s' of "
                                                  "the same width, evaluated at the same program "
                                                  "point, so they are necessarily equal; relation "
                                                  "'%s' is therefore %s regardless of the value"
                                                  % (_vm_mreg_name(lm.r, lm.size), kind, res)],
                                }
                        else:
                            
                            mask_size = None
                            for m in (lm, rm):
                                try:
                                    if m is not None and int(m.size) > 0:
                                        mask_size = int(m.size)
                                        break
                                except Exception:
                                    pass
                            umax = ((1 << ((mask_size or 8) * 8)) - 1) if mask_size else None
                            if rc is not None and rc[0] == 0 and kind in ("ult", "uge"):
                                res = (kind == "uge")
                                decided = {
                                    "determination": "always_taken" if res else "never_taken",
                                    "confidence": "certain",
                                    "reasoning": ["right operand is the constant 0 and the relation "
                                                  "is UNSIGNED '%s'; no unsigned value is < 0 and "
                                                  "every unsigned value is >= 0, so this is a "
                                                  "tautology/contradiction independent of the left "
                                                  "operand" % kind],
                                }
                            elif lc is not None and lc[0] == 0 and kind in ("ugt", "ule"):
                                res = (kind == "ule")
                                decided = {
                                    "determination": "always_taken" if res else "never_taken",
                                    "confidence": "certain",
                                    "reasoning": ["left operand is the constant 0 with UNSIGNED "
                                                  "relation '%s'; 0 is <= every unsigned value and "
                                                  "> none" % kind],
                                }
                            elif (umax is not None and rc is not None and rc[0] == umax
                                  and kind in ("ule", "ugt")):
                                res = (kind == "ule")
                                decided = {
                                    "determination": "always_taken" if res else "never_taken",
                                    "confidence": "certain",
                                    "reasoning": ["right operand is the unsigned maximum %s for a "
                                                  "%d-byte operand with relation '%s'; every "
                                                  "unsigned value is <= UMAX and none is > UMAX"
                                                  % (hex(umax), mask_size, kind)],
                                }

                        
                        if decided is None and kind is not None:
                            lv = lc if lc is not None else None
                            rv = rc if rc is not None else None
                            l_def = r_def = None
                            if lv is None:
                                v, s, d_ea = _vm_intrablock_const(blk, curr, lm)
                                if v is not None:
                                    lv, l_def = (v, s), d_ea
                            if rv is None:
                                v, s, d_ea = _vm_intrablock_const(blk, curr, rm)
                                if v is not None:
                                    rv, r_def = (v, s), d_ea
                            if lv is not None and rv is not None and (l_def or r_def):
                                size = max(lv[1] or 8, rv[1] or 8)
                                res = _vm_eval_relation(kind, lv[0], rv[0], size)
                                if res is not None:
                                    why = ["resolved by INTRA-BLOCK constant propagation: %s %s %s "
                                           "-> %s" % (hex(lv[0]), kind, hex(rv[0]), res)]
                                    if l_def:
                                        why.append("left operand defined by a constant move @%s in "
                                                   "the same block with no later redefinition"
                                                   % hex(l_def))
                                    if r_def:
                                        why.append("right operand defined by a constant move @%s in "
                                                   "the same block with no later redefinition"
                                                   % hex(r_def))
                                    why.append("LIMITATION: no cross-block dataflow, no aliasing "
                                               "analysis, no call-clobber modelling - hence "
                                               "'likely', not 'certain'")
                                    decided = {
                                        "determination": "always_taken" if res else "never_taken",
                                        "confidence": "likely",
                                        "reasoning": why,
                                    }

                if decided is not None:
                    base.update(decided)
                    base["maturity"] = used_key
                    findings.append(base)
                    if len(findings) >= cap:
                        truncated = True
                        break
                else:
                    undecided += 1
            except Exception:
                undecided += 1
            try:
                curr = curr.next
            except Exception:
                break
        if truncated:
            break

    return {
        "function_address": hex(func.start_ea),
        "function_name": ida_funcs.get_func_name(func.start_ea) or "<unnamed>",
        "maturity": used_key,
        "maturity_requested": mat_key,
        "maturity_fallback": chain_msg,
        "conditional_branches_seen": total_branches,
        "opaque_predicates_found": len(findings),
        "certain_count": sum(1 for f in findings if f["confidence"] == "certain"),
        "likely_count": sum(1 for f in findings if f["confidence"] == "likely"),
        "undecided_branches": undecided,
        "microcode_insns_walked": seen,
        "truncated": truncated,
        "predicates": findings,
        "note": ("Undecided branches are NOT opaque-predicate candidates - they are simply branches "
                 "this tool could not decide. Raising `maturity` (e.g. GLBOPT3) lets Hex-Rays fold "
                 "more predicates away before the scan, which reduces findings; lowering it to "
                 "GENERATED shows predicates the optimizer would have erased but adds noise."),
    }




_PROTECTOR_SECTION_SIGS = {
    "vmprotect": [".vmp0", ".vmp1", ".vmp2", ".vmp3", "vmp0", "vmp1", ".vmp"],
    "themida_winlicense": [".themida", "themida", ".winlice", "winlice", ".wlic"],
    "upx": ["upx0", "upx1", "upx2", ".upx0", ".upx1"],
    "aspack": [".aspack", ".adata"],
    "enigma": [".enigma1", ".enigma2"],
    "obsidium": [".obsidiu"],
    "petite": [".petite"],
    "molebox": [".mbox"],
    "armadillo": [".pdata_a", ".text1"],
}

_ANTIDEBUG_IMPORTS = {
    "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
    "ntsetinformationthread", "outputdebugstringa", "outputdebugstringw",
    "ntquerysysteminformation", "debugactiveprocess", "continuedebugevent",
    "getthreadcontext", "setthreadcontext", "ntcontinue", "zwqueryinformationprocess",
}

def _vm_section_profile(sample_cap: int = 262144) -> list:
    out: list = []
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if not seg:
            continue
        name = idaapi.get_segm_name(seg) or "<noname>"
        size = seg.end_ea - seg.start_ea
        take = min(sample_cap, max(0, size))
        data = ida_bytes.get_bytes(seg.start_ea, take) or b""
        out.append({
            "name": name,
            "start": hex(seg.start_ea),
            "end": hex(seg.end_ea),
            "size": size,
            "readable": bool(seg.perm & idaapi.SEGPERM_READ),
            "writable": bool(seg.perm & idaapi.SEGPERM_WRITE),
            "executable": bool(seg.perm & idaapi.SEGPERM_EXEC),
            "entropy": round(_shannon_entropy(data), 4),
            "entropy_sampled_bytes": len(data),
        })
    return out

def _vm_import_shape(cap: int = 4096) -> dict:
    modules: dict = {}
    total = 0
    antidebug: list = []
    truncated = False
    try:
        nmods = idaapi.get_import_module_qty()
    except Exception:
        return {"module_count": 0, "import_count": 0, "modules": {}, "antidebug": [],
                "truncated": False, "error": "import table not readable"}
    for i in range(nmods):
        mname = idaapi.get_import_module_name(i) or "<unknown>"
        names: list = []

        def _cb(ea, name, ordinal):
            nonlocal total, truncated
            total += 1
            if total > cap:
                truncated = True
                return False
            if name:
                names.append(name)
                if name.lower() in _ANTIDEBUG_IMPORTS:
                    antidebug.append("%s!%s @ %s" % (mname, name, hex(ea)))
            return True

        try:
            idaapi.enum_import_names(i, _cb)
        except Exception:
            pass
        modules[mname] = len(names)
    return {"module_count": nmods, "import_count": total, "modules": modules,
            "antidebug": antidebug, "truncated": truncated}

def _vm_entry_stub_shape(max_insns: int = 24) -> dict:
    try:
        start = idaapi.inf_get_start_ea()
    except Exception:
        start = idc.get_inf_attr(idc.INF_START_EA)
    if start in (0, idaapi.BADADDR, None):
        return {"entry_ea": None, "error": "no entry point recorded"}
    seg = idaapi.getseg(start)
    lines: list = []
    ea = start
    for _ in range(max_insns):
        if ea == idaapi.BADADDR:
            break
        txt = idc.generate_disasm_line(ea, 0)
        lines.append({"ea": hex(ea), "text": ida_lines.tag_remove(txt) if txt else ""})
        nxt = idc.next_head(ea, idaapi.BADADDR)
        if nxt == idaapi.BADADDR or nxt <= ea:
            break
        ea = nxt
    raw = ida_bytes.get_bytes(start, 32) or b""
    return {
        "entry_ea": hex(start),
        "entry_segment": (idaapi.get_segm_name(seg) if seg else None),
        "first_bytes_hex": raw.hex(),
        "disassembly": lines,
    }

def _vm_tls_artifacts() -> dict:
    callbacks: list = []
    has_tls_seg = False
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if seg and (idaapi.get_segm_name(seg) or "").lower().startswith(".tls"):
            has_tls_seg = True
    try:
        for ea, name in idautils.Names():
            if "tlscallback" in name.lower().replace("_", ""):
                callbacks.append({"ea": hex(ea), "name": name})
                if len(callbacks) >= 32:
                    break
    except Exception:
        pass
    return {"tls_segment_present": has_tls_seg, "named_tls_callbacks": callbacks,
            "method": "segment name + IDA symbol naming only; PE TLS directory not parsed"}

@idaread
def detect_protector(
    include_entropy_profile: Annotated[Optional[bool], "Include the full per-section entropy profile in the output (default true). Set false for a smaller reply."],
    max_string_hits: Annotated[Optional[int], "Max protector-related string matches to report (default 24, hard max 128)"],
) -> dict:
    str_cap = min(128, max(1, int(max_string_hits or 24)))
    want_entropy = True if include_entropy_profile is None else bool(include_entropy_profile)

    sections = _vm_section_profile()
    imports = _vm_import_shape()
    entry = _vm_entry_stub_shape()
    tls = _vm_tls_artifacts()

    evidence: list = []
    scores: dict = {}

    
    sec_names = [s["name"].lower() for s in sections]
    for prot, sigs in _PROTECTOR_SECTION_SIGS.items():
        hits = [n for n in sec_names if any(n == sig or n.startswith(sig) for sig in sigs)]
        if hits:
            scores[prot] = scores.get(prot, 0) + 50 + 10 * len(hits)
            evidence.append({"kind": "section_name", "protector": prot, "weight": "strong",
                             "detail": "section(s) %s match the %s naming convention"
                                       % (hits, prot)})

    
    high_entropy_exec = [s for s in sections if s["executable"] and s["entropy"] >= 7.0]
    writable_exec = [s for s in sections if s["executable"] and s["writable"]]
    if high_entropy_exec:
        evidence.append({"kind": "entropy", "protector": None, "weight": "moderate",
                         "detail": "executable section(s) %s have entropy >= 7.0, indicating "
                                   "packed/encrypted or virtualized code"
                                   % [s["name"] for s in high_entropy_exec]})
    if writable_exec:
        evidence.append({"kind": "section_flags", "protector": None, "weight": "moderate",
                         "detail": "section(s) %s are BOTH writable and executable - self-modifying "
                                   "or runtime-decrypted code"
                                   % [s["name"] for s in writable_exec]})

    
    if imports.get("import_count", 0) and imports["import_count"] < 20:
        evidence.append({"kind": "import_table", "protector": None, "weight": "moderate",
                         "detail": "only %d import(s) across %d module(s) - a stripped import table "
                                   "is characteristic of protectors that resolve APIs at runtime "
                                   "(VMProtect import protection, Themida API wrapping)"
                                   % (imports["import_count"], imports["module_count"])})
        scores["vmprotect"] = scores.get("vmprotect", 0) + 8
        scores["themida_winlicense"] = scores.get("themida_winlicense", 0) + 8
    if imports.get("antidebug"):
        evidence.append({"kind": "antidebug_imports", "protector": None, "weight": "moderate",
                         "detail": "anti-debug related imports present: %s"
                                   % imports["antidebug"][:12]})

    
    if entry.get("entry_ea"):
        eseg = (entry.get("entry_segment") or "").lower()
        for prot, sigs in _PROTECTOR_SECTION_SIGS.items():
            if any(eseg == s or eseg.startswith(s) for s in sigs):
                scores[prot] = scores.get(prot, 0) + 30
                evidence.append({"kind": "entry_point", "protector": prot, "weight": "strong",
                                 "detail": "the PE entry point %s lies inside section '%s', i.e. "
                                           "execution starts in protector code, not in the original "
                                           "program" % (entry["entry_ea"], entry.get("entry_segment"))})
        first = (entry.get("disassembly") or [{}])[0].get("text", "").lower()
        if first.startswith("push"):
            evidence.append({"kind": "entry_shape", "protector": None, "weight": "weak",
                             "detail": "entry stub begins with '%s' - a push-then-transfer entry is "
                                       "consistent with a VM entry stub but is also completely "
                                       "ordinary code; weak on its own" % first})
        if first.startswith("jmp") or first.startswith("call"):
            evidence.append({"kind": "entry_shape", "protector": None, "weight": "weak",
                             "detail": "entry stub begins with '%s' - immediate transfer away from "
                                       "the entry point" % first})

    
    string_hits: list = []
    string_prot_hits: dict = {}
    needles = [
        ("vmprotect", "vmprotect"), ("vmp", "vmprotect"),
        ("themida", "themida_winlicense"), ("winlicense", "themida_winlicense"),
        ("oreans", "themida_winlicense"), ("securengine", "themida_winlicense"),
        ("upx!", "upx"), ("enigma", "enigma"), ("obsidium", "obsidium"),
        ("aspack", "aspack"), ("armadillo", "armadillo"),
    ]
    try:
        count = 0
        for s in idautils.Strings():
            count += 1
            if count > 20000 or len(string_hits) >= str_cap:
                break
            try:
                txt = str(s)
            except Exception:
                continue
            low = txt.lower()
            for needle, prot in needles:
                if needle in low:
                    string_hits.append({"ea": hex(s.ea), "text": txt[:96], "matches": prot})
                    
                    
                    
                    
                    
                    _n = string_prot_hits.get(prot, 0)
                    scores[prot] = scores.get(prot, 0) + (20 if _n == 0 else (5 if _n < 4 else 0))
                    string_prot_hits[prot] = _n + 1
                    break
    except Exception:
        pass
    for h in string_hits[:str_cap]:
        evidence.append({"kind": "string", "protector": h["matches"], "weight": "strong",
                         "detail": "string at %s: %r" % (h["ea"], h["text"])})

    
    if tls["tls_segment_present"] or tls["named_tls_callbacks"]:
        evidence.append({"kind": "tls", "protector": None, "weight": "moderate",
                         "detail": "TLS present (segment=%s, named callbacks=%d) - protectors use "
                                   "TLS callbacks to run anti-debug code before the entry point"
                                   % (tls["tls_segment_present"], len(tls["named_tls_callbacks"]))})

    
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    verdict = "unknown"
    confidence = "low"
    version_estimate = "unknown"
    version_reasoning: list = []

    if ranked and ranked[0][1] >= 50:
        verdict = ranked[0][0]
        top = ranked[0][1]
        second = ranked[1][1] if len(ranked) > 1 else 0
        
        
        
        
        kinds = {e["kind"] for e in evidence if e.get("protector") == verdict}
        if top >= 80 and top >= second * 2 and len(kinds) >= 2:
            confidence = "high"
        elif top >= 50:
            confidence = "medium"
        if len(kinds) < 2:
            version_reasoning.append(
                "CONFIDENCE CAPPED at '%s': every piece of evidence attributed to '%s' is of "
                "a single kind (%s). Two independent evidence kinds are required for 'high'."
                % (confidence, verdict, sorted(kinds) or ["none"]))
    elif ranked and ranked[0][1] >= 25:
        verdict = ranked[0][0]
        confidence = "low"

    if verdict == "vmprotect":
        vmp_secs = [n for n in sec_names if n.startswith(".vmp") or n.startswith("vmp")]
        if len(vmp_secs) >= 2:
            version_estimate = "VMProtect 2.x-3.x"
            version_reasoning.append("%d vmp* sections (%s). Multiple vmp sections have been used "
                                     "since 2.x; section naming alone cannot separate 3.0 from 3.8."
                                     % (len(vmp_secs), vmp_secs))
        else:
            version_estimate = "VMProtect (major version undetermined)"
            version_reasoning.append("only %d vmp* section found" % len(vmp_secs))
        if imports.get("import_count", 0) < 20:
            version_reasoning.append("stripped imports are consistent with 3.x import protection "
                                     "being enabled, but the same option exists in 2.x")
        version_reasoning.append("HONEST LIMIT: an exact VMProtect minor version cannot be "
                                 "determined from these static artifacts. Version-specific "
                                 "determination requires matching the VM entry/handler byte "
                                 "patterns against a version corpus this tool does not carry.")
    elif verdict == "themida_winlicense":
        version_estimate = "Themida / WinLicense 2.x-3.x"
        version_reasoning.append("Oreans section/string signature present. Themida 2.x and 3.x "
                                 "share section naming; distinguishing them statically requires "
                                 "VM-macro fingerprints not implemented here.")

    
    packed_signals = bool(high_entropy_exec) or bool(writable_exec) or verdict in (
        "vmprotect", "themida_winlicense", "upx", "aspack", "enigma", "obsidium", "armadillo")
    if verdict == "unknown":
        workflow = ("VERDICT UNKNOWN. Do not assume a protector. Next: review the evidence list "
                    "above, check the entry point stub manually, and run vm_entry_scan / "
                    "dispatcher_find - if they find nothing either, the binary may simply be "
                    "unprotected or protected by something outside this tool's signature set.")
    elif packed_signals:
        workflow = (
            "1) DO NOT attempt static devirtualization on this IDB as-is: executable sections are "
            "high-entropy/writable, so the code you see is not the code that runs. "
            "2) Run the process and DUMP it after the protector's unpacking stage (Scylla / "
            "x64dbg dump + IAT rebuild), then load the dump into a fresh IDB. "
            "3) On the dumped IDB run vm_entry_scan to get the work list of virtualized routines "
            "and their RVAs. "
            "4) For each entry, dispatcher_find -> vm_context_infer -> handler_semantics -> "
            "vm_bytecode_locate. "
            "5) Feed entry RVAs + bytecode region + handler table to an external devirtualizer "
            "(e.g. VMProtect-focused lifters) - this plugin produces the inputs, not the lift. "
            + ("NOTE (Themida): the VM context lives INSIDE the binary rather than on the native "
               "stack, and virtualization can be NESTED - expect handler_semantics to show "
               "in-image global references and expect a second dispatcher inside handlers."
               if verdict == "themida_winlicense" else
               "NOTE (VMProtect): expect the VM context and virtual stack on the NATIVE stack, so "
               "handler_semantics touching the native stack is the norm, not a signal."))
    else:
        workflow = ("Protector identified but no packing/self-modification signal found. Static "
                    "analysis on this IDB is probably valid. Proceed with vm_entry_scan -> "
                    "dispatcher_find -> vm_context_infer, but verify one handler dynamically "
                    "before trusting the static view.")

    result: dict = {
        "verdict": verdict,
        "confidence": confidence,
        "version_estimate": version_estimate,
        "version_reasoning": version_reasoning,
        "score_ranking": [{"protector": p, "score": s} for p, s in ranked],
        "evidence": evidence,
        "evidence_count": len(evidence),
        "entry_point": entry,
        "imports": imports,
        "tls": tls,
        "section_count": len(sections),
        "recommended_workflow": workflow,
        "note": ("Verdict is a weighted-evidence INFERENCE, not a signature-database match. "
                 "Section names can be renamed by the packer user; strings can be planted. "
                 "Weigh the individual evidence entries yourself - they are all listed above."),
    }
    if want_entropy:
        result["sections"] = sections
    else:
        result["sections_omitted"] = "include_entropy_profile=false"
    return result




def _vm_push_run_length(block_start: int, block_end: int, max_insns: int = 128) -> tuple:
    best = 0
    best_start = None
    cur = 0
    cur_start = None
    ea = block_start
    n = 0
    term_ea = None
    term_mnem = None
    while ea < block_end and ea != idaapi.BADADDR and n < max_insns:
        n += 1
        m = (idc.print_insn_mnem(ea) or "").lower()
        if m in ("push", "pushf", "pushfq", "pushfd", "pushad", "pusha"):
            if cur == 0:
                cur_start = ea
            cur += 1
            if cur > best:
                best, best_start = cur, cur_start
        else:
            cur = 0
            cur_start = None
            if m in ("jmp", "call", "ret", "retn"):
                term_ea, term_mnem = ea, m
        nxt = idc.next_head(ea, block_end)
        if nxt == idaapi.BADADDR or nxt <= ea:
            break
        ea = nxt
    return best, best_start, term_ea, term_mnem

def _vm_follow_to_dispatcher(start_ea: int, max_depth: int, disp_cache: dict,
                             max_steps: int = 64) -> tuple:
    path: list = []
    ea = start_ea
    hops = 0
    steps = 0
    seen_targets: set = set()
    while hops < max_depth and steps < max_steps:
        f = idaapi.get_func(ea)
        if f:
            key = f.start_ea
            if key not in disp_cache:
                try:
                    disp_cache[key] = _analyze_dispatcher_in_function(f)
                except Exception:
                    disp_cache[key] = []
            if disp_cache[key]:
                return disp_cache[key][0], path, False
        m = (idc.print_insn_mnem(ea) or "").lower()
        if m not in ("jmp", "call"):
            if m in ("ret", "retn", "iret", "iretq", "retf"):
                return None, path, False
            
            nxt = idc.next_head(ea, idaapi.BADADDR)
            if nxt == idaapi.BADADDR or nxt <= ea:
                return None, path, False
            steps += 1
            ea = nxt
            continue
        op_type = idc.get_operand_type(ea, 0)
        if op_type not in (idaapi.o_near, idaapi.o_far, idaapi.o_mem):
            return None, path, False
        tgt = idc.get_operand_value(ea, 0)
        if tgt in (0, idaapi.BADADDR) or tgt in seen_targets:
            return None, path, False
        seen_targets.add(tgt)
        path.append(hex(tgt))
        hops += 1
        ea = tgt
    return None, path, True

@idaread
def vm_entry_scan(
    function_address: Annotated[Optional[str], "Limit the scan to this function. If null, scans the whole database (bounded by max_functions)."],
    min_push_run: Annotated[Optional[int], "Minimum consecutive push/pushf instructions required to consider a block a VM entry stub (default 6). Lower = more candidates, more false positives."],
    max_results: Annotated[Optional[int], "Max VM entries to return (default 64, hard max 512)"],
    max_functions: Annotated[Optional[int], "Max functions to scan before reporting truncated=true (default 4000)"],
) -> dict:
    min_push = max(3, int(min_push_run or 6))
    cap = min(512, max(1, int(max_results or 64)))
    func_cap = max(1, int(max_functions or 4000))

    try:
        image_base = idaapi.get_imagebase()
    except Exception:
        image_base = 0

    if function_address:
        f = idaapi.get_func(parse_address(function_address))
        if not f:
            raise IDAError("No function at %s" % function_address)
        targets = [f.start_ea]
    else:
        targets = []
        for i, fea in enumerate(idautils.Functions()):
            if i >= func_cap:
                break
            targets.append(fea)

    functions_total = 0
    if function_address:
        
        
        
        functions_total = len(targets)
    else:
        try:
            functions_total = len(list(idautils.Functions()))
        except Exception:
            functions_total = len(targets)

    disp_cache: dict = {}
    confirmed: list = []
    unconfirmed: list = []
    scanned = 0
    truncated = len(targets) < functions_total

    for fea in targets:
        scanned += 1
        func = idaapi.get_func(fea)
        if not func:
            continue
        try:
            blocks = list(ida_gdl.FlowChart(func))
        except Exception:
            continue
        for blk in blocks:
            if len(confirmed) >= cap:
                truncated = True
                break
            run, run_start, term_ea, term_mnem = _vm_push_run_length(blk.start_ea, blk.end_ea)
            if run < min_push or run_start is None:
                continue
            entry_ea = run_start
            evidence = [
                "run of %d consecutive push/pushf instructions starting @%s - a VM entry stub "
                "spills the entire native register file onto the stack before entering the VM"
                % (run, hex(run_start)),
            ]
            if term_mnem:
                evidence.append("push run is followed by '%s' @%s (transfer out of the stub)"
                                % (term_mnem, hex(term_ea)))
            follow_from = term_ea if term_ea is not None else blk.end_ea
            dispatcher, path, depth_exhausted = _vm_follow_to_dispatcher(follow_from, 8, disp_cache)

            rec = {
                "entry_ea": hex(entry_ea),
                "entry_rva": hex(entry_ea - image_base) if image_base else None,
                "push_run_length": run,
                "block_ea": hex(blk.start_ea),
                "containing_function": hex(func.start_ea),
                "containing_function_name": ida_funcs.get_func_name(func.start_ea) or "<unnamed>",
                "transfer_path": path,
                "path_depth_exhausted": depth_exhausted,
                "evidence": evidence,
            }
            if dispatcher:
                rec["dispatcher"] = dispatcher
                rec["confidence"] = "high" if run >= 8 else "medium"
                rec["evidence"].append(
                    "transfer chain reaches dispatcher @%s in function %s (%s, %d handler(s) in "
                    "table) - this is the decisive evidence"
                    % (dispatcher.get("dispatcher_ea"), dispatcher.get("function_ea"),
                       dispatcher.get("dispatch_mode"), dispatcher.get("handler_count", 0)))
                confirmed.append(rec)
            else:
                rec["dispatcher"] = None
                rec["confidence"] = "low"
                rec["evidence"].append(
                    "NO dispatcher reached within 8 transfer hops / 64 straight-line "
                    "instructions%s. A long push run alone is NOT "
                    "a VM entry - ordinary prologues, SEH setup and callee-saved spills look the "
                    "same. Treat as unconfirmed."
                    % (" (depth budget exhausted)" if depth_exhausted else ""))
                if len(unconfirmed) < cap:
                    unconfirmed.append(rec)
                else:
                    truncated = True
        if len(confirmed) >= cap:
            truncated = True
            break

    return {
        "scope": ("function:%s" % function_address) if function_address else "database",
        "functions_scanned": scanned,
        "functions_total": functions_total,
        "min_push_run": min_push,
        "image_base": hex(image_base) if image_base else None,
        "confirmed_entries": len(confirmed),
        "unconfirmed_candidates": len(unconfirmed),
        "vm_entries": confirmed,
        "unconfirmed": unconfirmed,
        "truncated": truncated,
        "note": ("`vm_entries` are candidates whose push-run transfers into a function containing "
                 "an indirect-jump-in-a-loop dispatcher - strong but still an inference. "
                 "`unconfirmed` are push-run-only matches kept SEPARATE on purpose. Entries whose "
                 "dispatcher table is encrypted or image-base-relative will land in `unconfirmed` "
                 "because _validate_handler_table only accepts absolute VAs; a large "
                 "`unconfirmed` list on a known-protected binary is expected, not a bug."),
        "next_steps": [
            "Feed entry_rva values to an external devirtualizer as the virtualized-routine list.",
            "For each confirmed entry: vm_context_infer(entry_ea) -> handler_semantics(dispatcher) "
            "-> vm_bytecode_locate(dispatcher).",
            "Run detect_protector first if you have not - if the binary is still packed, these "
            "RVAs describe the packed image and will not match the runtime layout.",
        ],
    }







































def _undecorated(func):
    seen = 0
    while hasattr(func, "__wrapped__") and seen < 8:
        func = func.__wrapped__
        seen += 1
    return func

def _python_interpreter() -> dict:
    exe = sys.executable or ""
    base = os.path.basename(exe).lower()
    resolved = exe if base.startswith("python") else ""
    if not resolved:
        candidates = []
        if sys.platform == "win32":
            candidates.append(os.path.join(sys.base_prefix, "python.exe"))
            candidates.append(os.path.join(sys.prefix, "python.exe"))
        else:
            candidates.append(os.path.join(sys.base_prefix, "bin", "python3"))
            candidates.append(os.path.join(sys.prefix, "bin", "python3"))
        for cand in candidates:
            if cand and os.path.isfile(cand):
                resolved = cand
                break
    return {
        "sys_executable": exe,
        "resolved_interpreter": resolved or exe or "<unknown>",
        "resolution_is_certain": bool(resolved),
        "version": sys.version.split()[0],
        "version_full": sys.version.replace("\n", " "),
        "prefix": sys.prefix,
        "base_prefix": sys.base_prefix,
        "is_virtualenv": sys.prefix != sys.base_prefix,
        "bitness": 64 if sys.maxsize > 2 ** 32 else 32,
    }

def _pip_install_command(dist: str) -> str:
    info = _python_interpreter()
    return '"{0}" -m pip install {1}'.format(info["resolved_interpreter"], dist)

def _probe_module(module_name: str, dist_name: str) -> dict:
    import importlib
    out = {
        "module": module_name,
        "pip_distribution": dist_name,
        "installed": False,
        "verified_by": "import",
        "version": None,
        "location": None,
        "error": None,
    }
    try:
        mod = importlib.import_module(module_name)
    except Exception as exc:
        out["error"] = "{0}: {1}".format(type(exc).__name__, exc)
        out["pip_install"] = _pip_install_command(dist_name)
        return out
    out["installed"] = True
    out["location"] = getattr(mod, "__file__", None)
    version = None
    for attr in ("__version__", "VERSION", "version", "__VERSION__"):
        val = getattr(mod, attr, None)
        if isinstance(val, str):
            version = val
            break
        if isinstance(val, tuple):
            version = ".".join(str(x) for x in val)
            break
    if version is None:
        try:
            import importlib.metadata
            version = importlib.metadata.version(dist_name)
        except Exception:
            version = None
    out["version"] = version
    return out

def _probe_spec_only(module_name: str) -> dict:
    import importlib.util
    out = {"module": module_name, "verified_by": "importlib.util.find_spec (not imported)"}
    try:
        spec = importlib.util.find_spec(module_name)
    except Exception as exc:
        out["installed"] = False
        out["error"] = "{0}: {1}".format(type(exc).__name__, exc)
        return out
    out["installed"] = spec is not None
    out["location"] = getattr(spec, "origin", None) if spec is not None else None
    return out

def _ida_plugin_dirs() -> list:
    dirs = []
    try:
        import ida_diskio
        try:
            dirs.append(ida_diskio.idadir("plugins"))
        except Exception:
            pass
        try:
            dirs.append(os.path.join(ida_diskio.get_user_idadir(), "plugins"))
        except Exception:
            pass
    except Exception:
        pass
    try:
        dirs.append(idaapi.idadir("plugins"))
    except Exception:
        pass
    seen = []
    for d in dirs:
        if d and d not in seen and os.path.isdir(d):
            seen.append(d)
    return seen


_OPTIONAL_PLUGIN_CATALOG = {
    "d810": ("D-810", "Hex-Rays microcode deobfuscation (MBA, opaque predicates, OLLVM unflattening). Hotkey Ctrl-Shift-D. Bridged by d810_status / d810_run."),
    "D810.py": ("D-810 entry", "IDA plugin_t entry point for D-810."),
    "goomba.dll": ("goomba", "MBA (mixed boolean-arithmetic) simplification of Hex-Rays microcode."),
    "diaphora": ("Diaphora", "Binary diffing. Not exposed as an MCP tool."),
    "rtti.dll": ("RTTI parser", "C++ RTTI / vtable recovery."),
    "golang.dll": ("Golang loader", "Go type + function-name recovery from pclntab."),
    "swift.dll": ("Swift", "Swift metadata / demangling."),
    "rust.dll": ("Rust", "Rust symbol demangling."),
    "makesig.dll": ("makesig", "Generate FLIRT/IDA signatures from the current DB."),
    "patfind.dll": ("patfind", "Byte-pattern search helper."),
    "unpack.dll": ("unpack", "Generic unpacker helper."),
}

def _scan_optional_plugins() -> dict:
    found = {}
    dirs = _ida_plugin_dirs()
    for directory in dirs:
        try:
            entries = os.listdir(directory)
        except Exception:
            continue
        for entry in entries:
            key = entry if entry in _OPTIONAL_PLUGIN_CATALOG else None
            if key is None and entry.lower() in _OPTIONAL_PLUGIN_CATALOG:
                key = entry.lower()
            if key is None:
                continue
            label, purpose = _OPTIONAL_PLUGIN_CATALOG[key]
            found[key] = {
                "label": label,
                "purpose": purpose,
                "path": os.path.join(directory, entry),
                "evidence": "file exists on disk",
                "loaded_into_ida": "unknown (IDA does not expose a reliable per-plugin load state; D-810 is the exception, see d810_status)",
            }
    missing = []
    for key, (label, purpose) in _OPTIONAL_PLUGIN_CATALOG.items():
        if key not in found:
            missing.append({"name": key, "label": label, "purpose": purpose})
    return {
        "searched_directories": dirs,
        "present": found,
        "absent": missing,
        "note": "Presence is filesystem evidence only. A .dll here is not proof it initialised for this processor/database.",
    }

_HEXRAYS_DECOMPILER_MODULES = {
    "hexx64.dll": "x86-64",
    "hexrays.dll": "x86 (32-bit)",
    "hexarm.dll": "ARM32",
    "hexarm64.dll": "ARM64/AArch64",
    "hexmips.dll": "MIPS",
    "hexppc.dll": "PowerPC",
    "hexrv.dll": "RISC-V",
    "hexv850.dll": "V850/RH850",
    "hexarc.dll": "ARC",
}

def _hexrays_status() -> dict:
    out = {
        "active_for_current_database": False,
        "version": None,
        "current_processor": None,
        "is_64bit_database": None,
        "decompilers_on_disk": {},
        "error": None,
    }
    try:
        out["active_for_current_database"] = bool(ida_hexrays.init_hexrays_plugin())
    except Exception as exc:
        out["error"] = "{0}: {1}".format(type(exc).__name__, exc)
    try:
        getver = getattr(ida_hexrays, "get_hexrays_version", None)
        if getver is not None:
            out["version"] = str(getver())
    except Exception:
        pass
    try:
        out["current_processor"] = str(ida_ida.inf_get_procname())
    except Exception:
        try:
            out["current_processor"] = str(idaapi.get_inf_structure().procname)
        except Exception:
            pass
    try:
        out["is_64bit_database"] = bool(ida_ida.inf_is_64bit())
    except Exception:
        pass
    for directory in _ida_plugin_dirs():
        try:
            entries = os.listdir(directory)
        except Exception:
            continue
        for entry in entries:
            arch = _HEXRAYS_DECOMPILER_MODULES.get(entry.lower())
            if arch:
                out["decompilers_on_disk"][arch] = os.path.join(directory, entry)
    out["note"] = ("'decompilers_on_disk' lists licensed decompiler modules found on disk; "
                   "only 'active_for_current_database' is verified by an actual "
                   "init_hexrays_plugin() call for the processor of the OPEN database.")
    return out

def _lumina_status() -> dict:
    out = {
        "api_module_importable": False,
        "configured": "unknown",
        "evidence": [],
        "network_probe_performed": False,
    }
    try:
        import ida_lumina
        out["api_module_importable"] = True
        out["api_functions"] = [n for n in ("get_server_connection", "apply_metadata", "score_metadata")
                                if hasattr(ida_lumina, n)]
    except Exception as exc:
        out["api_module_error"] = "{0}: {1}".format(type(exc).__name__, exc)

    cfg_files = []
    try:
        import ida_diskio
        try:
            cfg_files.append(os.path.join(ida_diskio.idadir("cfg"), "ida.cfg"))
        except Exception:
            pass
        try:
            cfg_files.append(os.path.join(ida_diskio.get_user_idadir(), "cfg", "ida.cfg"))
        except Exception:
            pass
    except Exception:
        pass
    for path in cfg_files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", errors="replace") as handle:
                text = handle.read()
        except Exception:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("#"):
                continue
            if "LUMINA" in stripped.upper():
                out["evidence"].append({"source": path, "line": stripped[:200]})

    if sys.platform == "win32":
        try:
            import winreg
            for root, subkey in ((winreg.HKEY_CURRENT_USER, r"Software\Hex-Rays\IDA"),
                                 (winreg.HKEY_LOCAL_MACHINE, r"Software\Hex-Rays\IDA")):
                try:
                    with winreg.OpenKey(root, subkey) as key:
                        index = 0
                        while True:
                            try:
                                name, value, _ = winreg.EnumValue(key, index)
                            except OSError:
                                break
                            if "lumina" in name.lower():
                                out["evidence"].append({"source": subkey, "line": "{0}={1}".format(name, value)})
                            index += 1
                except OSError:
                    continue
        except Exception:
            pass

    if out["evidence"]:
        out["configured"] = True
    else:
        out["configured"] = False
        out["note"] = ("No LUMINA_* key found in ida.cfg or the registry. IDA still falls back to the "
                       "public Hex-Rays Lumina server when the licence enables it, so 'configured: false' "
                       "means 'no explicit local configuration', not 'Lumina cannot work'. "
                       "Confirm from the IDA UI: Lumina > 'Pull all metadata' (F12).")
    return out

def _segments_snapshot() -> list:
    import ida_segment
    out = []
    try:
        count = ida_segment.get_segm_qty()
    except Exception:
        return out
    for index in range(count):
        seg = ida_segment.getnseg(index)
        if seg is None:
            continue
        try:
            name = ida_segment.get_segm_name(seg)
        except Exception:
            name = "<unnamed>"
        out.append({
            "name": name,
            "start": seg.start_ea,
            "end": seg.end_ea,
            "size": seg.end_ea - seg.start_ea,
            "perm": int(getattr(seg, "perm", 0)),
        })
    return out

def _sample_bytes(start: int, end: int, budget: int) -> bytes:
    size = end - start
    if size <= 0:
        return b""
    if size <= budget:
        data = ida_bytes.get_bytes(start, size)
        return data if data else b""
    chunks = 16
    per_chunk = max(1, budget // chunks)
    step = size // chunks
    blob = bytearray()
    for index in range(chunks):
        ea = start + index * step
        data = ida_bytes.get_bytes(ea, min(per_chunk, end - ea))
        if data:
            blob += data
    return bytes(blob)

_PROTECTOR_SECTION_HINTS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".themida": "Themida/WinLicense", ".winlice": "Themida/WinLicense",
    ".aspack": "ASPack", ".adata": "ASProtect",
    ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    ".petite": "Petite", ".nsp0": "NsPack", ".nsp1": "NsPack",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".themida0": "Themida", ".boom": "Boomerang/packer",
    ".taz": "PESpin/TAZ", ".packed": "generic packer",
    ".textbss": "incremental-link stub (not a protector)",
}

def _detect_protector(segments: list) -> dict:
    hits = []
    for seg in segments:
        hint = _PROTECTOR_SECTION_HINTS.get(seg["name"].lower())
        if hint:
            hits.append({"section": seg["name"], "suspected": hint})
    return {"section_name_hits": hits, "detected": bool(hits)}

def _pseudocode_metrics(text) -> dict:
    if not text:
        return {"lines": 0, "chars": 0, "goto_count": 0, "label_count": 0,
                "while_true_count": 0, "obfuscation_score": 10 ** 9}
    lines = text.splitlines()
    goto_count = 0
    label_count = 0
    for line in lines:
        goto_count += line.count("goto ")
        stripped = line.strip()
        if stripped.endswith(":") and (stripped.startswith("LABEL_") or stripped.startswith("loc_")):
            label_count += 1
    while_true = text.count("while ( 1 )") + text.count("while (1)") + text.count("while(1)")
    return {
        "lines": len(lines),
        "chars": len(text),
        "goto_count": goto_count,
        "label_count": label_count,
        "while_true_count": while_true,
        "obfuscation_score": goto_count * 8 + label_count * 4 + while_true * 2 + len(lines),
    }

def _force_redecompile(ea: int) -> list:
    actions = []
    try:
        clear_all = getattr(ida_hexrays, "clear_cached_cfuncs", None)
        if clear_all is not None:
            clear_all()
            actions.append("clear_cached_cfuncs()")
    except Exception as exc:
        actions.append("clear_cached_cfuncs failed: {0}".format(exc))
    try:
        mark = getattr(ida_hexrays, "mark_cfunc_dirty", None)
        if mark is not None:
            try:
                mark(ea, False)
            except TypeError:
                mark(ea)
            actions.append("mark_cfunc_dirty({0})".format(hex(ea)))
    except Exception as exc:
        actions.append("mark_cfunc_dirty failed: {0}".format(exc))
    return actions




_D810_INSTALL_HINT = (
    "D-810 was not found. Expected the package directory 'd810' plus 'D810.py' inside an IDA "
    "plugins directory (e.g. <IDA>/plugins/d810). Install it from "
    "https://gitlab.com/eshard/d810 and restart IDA."
)

def _d810_import():
    last_error = None
    for attempt in range(2):
        try:
            import d810.conf as _d810_conf
            import d810.manager as _d810_manager
            import d810.log as _d810_log
            return _d810_conf, _d810_manager, _d810_log
        except Exception as exc:
            last_error = exc
            if attempt == 0:
                for directory in _ida_plugin_dirs():
                    if directory not in sys.path:
                        sys.path.append(directory)
                continue
    raise IDAError("{0} (import error: {1}: {2})".format(
        _D810_INSTALL_HINT, type(last_error).__name__, last_error))

def _d810_live_state():
    module = sys.modules.get("d810.manager")
    if module is None:
        return None
    return getattr(module, "d810_state", None)

def _d810_is_active(state) -> bool:
    if state is None:
        return False
    manager = getattr(state, "manager", None)
    if manager is None:
        return False
    return (getattr(manager, "instruction_optimizer", None) is not None
            and getattr(manager, "block_optimizer", None) is not None
            and getattr(manager, "hx_decompiler_hook", None) is not None)

def _d810_describe_rules(rules) -> list:
    out = []
    for rule in rules or []:
        try:
            out.append({
                "name": rule.name,
                "class": type(rule).__name__,
                "description": rule.description,
                "config": dict(getattr(rule, "config", {}) or {}),
            })
        except Exception:
            out.append({"name": str(rule), "class": type(rule).__name__,
                        "description": None, "config": {}})
    return out

def _d810_project_summary(project) -> dict:
    if project is None:
        return {}
    return {
        "path": getattr(project, "path", None),
        "name": os.path.basename(getattr(project, "path", "") or ""),
        "description": getattr(project, "description", None),
        "instruction_rules_declared": len(getattr(project, "ins_rules", []) or []),
        "block_rules_declared": len(getattr(project, "blk_rules", []) or []),
        "instruction_rules_enabled": [r.name for r in (getattr(project, "ins_rules", []) or [])
                                      if getattr(r, "is_activated", False)],
        "block_rules_enabled": [r.name for r in (getattr(project, "blk_rules", []) or [])
                                if getattr(r, "is_activated", False)],
        "additional_configuration": dict(getattr(project, "additional_configuration", {}) or {}),
    }

def _d810_resolve_project_index(state, configuration) -> int:
    projects = getattr(state, "projects", []) or []
    if not projects:
        raise IDAError("D-810 has no project configurations registered (check ~/.d810/options.json).")
    if configuration is None or str(configuration).strip() == "":
        index = getattr(state, "current_project_index", 0) or 0
        if index < 0 or index >= len(projects):
            index = 0
        return index
    wanted = str(configuration).strip().lower()
    names = [os.path.basename(getattr(p, "path", "") or "").lower() for p in projects]
    if wanted.isdigit():
        index = int(wanted)
        if 0 <= index < len(projects):
            return index
    for index, name in enumerate(names):
        if name == wanted or name == wanted + ".json":
            return index
    for index, name in enumerate(names):
        if wanted in name:
            return index
    raise IDAError("Unknown D-810 configuration {0!r}. Available: {1}".format(
        configuration, [os.path.basename(getattr(p, "path", "") or "") for p in projects]))

def _d810_get_or_create_state():
    state = _d810_live_state()
    if state is not None:
        return state, False
    conf_module, manager_module, log_module = _d810_import()
    if not ida_hexrays.init_hexrays_plugin():
        raise IDAError("D-810 requires the Hex-Rays decompiler, which is not available for this database.")
    try:
        configuration = conf_module.D810Configuration()
    except Exception as exc:
        raise IDAError("D-810 configuration could not be loaded ({0}: {1}). "
                       "Check ~/.d810/options.json.".format(type(exc).__name__, exc))
    try:
        log_dir = os.path.join(configuration.get("log_dir"), manager_module.D810_LOG_DIR_NAME)
        log_module.configure_loggers(log_dir)
    except Exception as exc:
        logger.warning("D-810 logger configuration failed: %s", exc)
    try:
        state = manager_module.D810State(configuration)
    except Exception as exc:
        raise IDAError("D-810 state could not be created ({0}: {1}). "
                       "Try loading the plugin once from the IDA UI (Ctrl-Shift-D) "
                       "to see its own error output.".format(type(exc).__name__, exc))
    return state, True

def _d810_rule_usage(state) -> dict:
    usage = {"instruction_optimizers": {}, "block_rules": {}}
    manager = getattr(state, "manager", None)
    if manager is None:
        return usage
    try:
        info = getattr(manager.instruction_optimizer, "optimizer_usage_info", {}) or {}
        usage["instruction_optimizers"] = {k: int(v) for k, v in info.items()}
    except Exception:
        pass
    try:
        info = getattr(manager.block_optimizer, "cfg_rules_usage_info", {}) or {}
        usage["block_rules"] = {k: len(v) for k, v in info.items() if v}
    except Exception:
        pass
    return usage

def _d810_apply(ea, configuration, restrict_to_function, keep_enabled) -> dict:
    warnings = []
    before_code, before_error = _safe_decompile(ea)

    state, created = _d810_get_or_create_state()
    was_active = _d810_is_active(state)
    index = _d810_resolve_project_index(state, configuration)

    try:
        state.load_project(index)
    except Exception as exc:
        raise IDAError("D-810 failed to load configuration index {0}: {1}: {2}".format(
            index, type(exc).__name__, exc))

    project = getattr(state, "current_project", None)
    saved_whitelist = None
    whitelist_applied = False
    effective_whitelist = None
    if project is not None:
        extra = getattr(project, "additional_configuration", None)
        if extra is None:
            extra = {}
            project.additional_configuration = extra
        
        
        
        
        
        
        
        if hasattr(project, "_mcp_original_whitelist"):
            saved_whitelist = project._mcp_original_whitelist
        else:
            saved_whitelist = extra.get("whitelisted_functions")
            try:
                project._mcp_original_whitelist = saved_whitelist
            except Exception:
                pass
        if saved_whitelist is None:
            extra.pop("whitelisted_functions", None)
        else:
            extra["whitelisted_functions"] = saved_whitelist
        if restrict_to_function:
            extra["whitelisted_functions"] = [hex(ea)]
            whitelist_applied = True
        effective_whitelist = extra.get("whitelisted_functions")

    try:
        state.start_d810()
    except Exception as exc:
        raise IDAError("D-810 failed to start ({0}: {1}). If the message mentions z3, "
                       "install it with: {2}".format(
                           type(exc).__name__, exc, _pip_install_command("z3-solver")))

    if not _d810_is_active(state):
        raise IDAError("D-810 start_d810() returned but its optimizers/Hex-Rays hook are not "
                       "installed - deobfuscation would silently do nothing.")

    cache_actions = _force_redecompile(ea)
    after_code, after_error = _safe_decompile(ea)
    usage = _d810_rule_usage(state)

    if not keep_enabled:
        try:
            state.stop_d810()
        except Exception as exc:
            warnings.append("stop_d810() failed: {0}".format(exc))
        if whitelist_applied and project is not None:
            if saved_whitelist is None:
                project.additional_configuration.pop("whitelisted_functions", None)
            else:
                project.additional_configuration["whitelisted_functions"] = saved_whitelist
        _force_redecompile(ea)

    if effective_whitelist is not None:
        _allowed = set()
        for _item in effective_whitelist:
            try:
                _allowed.add(int(_item, 16) if isinstance(_item, str) else int(_item))
            except Exception:
                pass
        if ea not in _allowed:
            warnings.append(
                "D-810 is whitelisted to {0}, which does NOT include {1}: no rule could fire "
                "on this function, so identical pseudocode here says nothing about the "
                "configuration. The whitelist comes from this project's "
                "additional_configuration.".format([hex(a) for a in sorted(_allowed)], hex(ea)))
    if after_error and not before_error:
        warnings.append("Decompilation SUCCEEDED before D-810 but FAILED after it "
                        "({0}). This configuration is harmful for this function.".format(after_error))
    if before_code is not None and after_code is not None and before_code == after_code:
        warnings.append("Pseudocode is byte-identical before and after: no D-810 rule changed "
                        "this function. Try another configuration or check rule_usage.")

    return {
        "available": True,
        "address": hex(ea),
        "state_created_by_this_call": created,
        "d810_active_before_call": was_active,
        "d810_active_now": _d810_is_active(state),
        "left_enabled": bool(keep_enabled),
        "configuration_index": index,
        "configuration": _d810_project_summary(project),
        "restricted_to_function": whitelist_applied,
        "effective_whitelist": effective_whitelist,
        "active_instruction_rules": [r["name"] for r in _d810_describe_rules(getattr(state, "current_ins_rules", []))],
        "active_block_rules": [r["name"] for r in _d810_describe_rules(getattr(state, "current_blk_rules", []))],
        "cache_actions": cache_actions,
        "pseudocode_before": before_code,
        "decompile_error_before": before_error,
        "pseudocode_after": after_code,
        "decompile_error_after": after_error,
        "changed": bool(before_code != after_code),
        "metrics_before": _pseudocode_metrics(before_code),
        "metrics_after": _pseudocode_metrics(after_code),
        "rule_usage": usage,
        "warnings": warnings,
    }




@jsonrpc
@idaread
def env_check() -> dict:
    interpreter = _python_interpreter()

    ida_info = {}
    try:
        ida_info["kernel_version"] = idaapi.get_kernel_version()
    except Exception as exc:
        ida_info["kernel_version"] = "unknown ({0})".format(exc)
    ida_info["parsed_major_minor"] = [ida_major, ida_minor]
    try:
        import ida_pro
        ida_info["sdk_version"] = getattr(ida_pro, "IDA_SDK_VERSION", None)
    except Exception:
        ida_info["sdk_version"] = None
    try:
        import ida_diskio
        ida_info["install_dir"] = ida_diskio.idadir("")
        ida_info["user_dir"] = ida_diskio.get_user_idadir()
    except Exception:
        pass
    try:
        ida_info["idb_path"] = idc.get_idb_path()
        ida_info["input_file"] = idaapi.get_input_file_path()
        ida_info["processor"] = str(ida_ida.inf_get_procname())
        ida_info["is_64bit"] = bool(ida_ida.inf_is_64bit())
    except Exception:
        pass
    try:
        ida_info["is_gui_session"] = bool(is_window_active()) or not idaapi.cvar.batch
    except Exception:
        ida_info["is_gui_session"] = None

    hexrays = _hexrays_status()

    packages = {
        "unicorn": _probe_module("unicorn", "unicorn"),
        "capstone": _probe_module("capstone", "capstone"),
        "triton": _probe_module("triton", "triton-library"),
        "z3": _probe_module("z3", "z3-solver"),
        "pefile": _probe_module("pefile", "pefile"),
    }
    packages["triton"]["pip_note"] = (
        "The symbolic-execution framework is distributed as 'triton-library' on PyPI. "
        "'pip install triton' installs OpenAI's unrelated GPU compiler - do not use it.")

    idalib = _probe_spec_only("idapro")
    idalib["purpose"] = "Headless IDA (run analysis without the GUI, drive IDA from a plain python script)."
    if not idalib.get("installed"):
        idalib["how_to_install"] = (
            'Not a PyPI package. Activate the binding shipped with IDA: '
            '"{0}" "<IDA install dir>/idalib/python/py-activate-idalib.py"'.format(
                interpreter["resolved_interpreter"]))
        idalib["blocks"] = ["headless/batch operation of this MCP server (GUI IDA session required)"]

    
    impact = {
        "unicorn": ["emulate_range (raises 'Unicorn engine not installed' on EVERY call)"],
        "capstone": [],
        "triton": [],
        "z3": ["d810_run / deobfuscate_function: D-810's z3-based instruction rules (Z3_RULES) "
               "are silently skipped, so MBA and opaque-predicate simplification is weaker"],
        "pefile": [],
        "idapro": ["headless operation (no MCP tool requires it while IDA's GUI is running)"],
    }
    no_tool_notes = {
        "capstone": "No MCP tool requires capstone; IDA disassembles natively. Only needed for standalone disassembly outside IDA.",
        "triton": "No MCP tool requires triton today; it would only matter if a symbolic-execution tool is added.",
        "pefile": "No MCP tool requires pefile; IDA parses PE headers itself. Useful only for out-of-IDA PE inspection.",
    }

    missing = []
    install_commands = []
    for name, info in packages.items():
        if info.get("installed"):
            continue
        entry = {
            "component": name,
            "kind": "python package",
            "pip_install": _pip_install_command(info["pip_distribution"]),
            "broken_tools": impact.get(name, []),
        }
        if not entry["broken_tools"]:
            entry["broken_tools_note"] = no_tool_notes.get(name, "No MCP tool depends on this.")
        missing.append(entry)
        install_commands.append(entry["pip_install"])
    if not idalib.get("installed"):
        missing.append({
            "component": "idapro (idalib)",
            "kind": "IDA binding",
            "pip_install": idalib.get("how_to_install"),
            "broken_tools": impact["idapro"],
        })

    broken_tools = {}
    for entry in missing:
        for tool in entry.get("broken_tools", []):
            broken_tools.setdefault(tool, []).append(entry["component"])

    plugins = _scan_optional_plugins()
    lumina = _lumina_status()

    d810_present = "d810" in plugins["present"]
    d810_state = _d810_live_state()
    d810_summary = {
        "package_on_disk": d810_present,
        "state_constructed_in_this_session": d810_state is not None,
        "optimizers_active": _d810_is_active(d810_state),
        "bridged_by": ["d810_status", "d810_run", "deobfuscate_function"],
    }
    if d810_present and not packages["z3"]["installed"]:
        d810_summary["degraded"] = ("z3 is missing: D-810 loads but its z3 rule set is disabled. "
                                    "Install with: " + _pip_install_command("z3-solver"))

    
    
    
    
    healthy = (hexrays["active_for_current_database"] and not broken_tools)
    summary_lines = []
    summary_lines.append("Hex-Rays: {0}".format(
        "ACTIVE for this database" if hexrays["active_for_current_database"] else "NOT AVAILABLE for this database"))
    summary_lines.append("Python: {0} ({1}-bit) at {2}".format(
        interpreter["version"], interpreter["bitness"], interpreter["resolved_interpreter"]))
    if missing:
        summary_lines.append("MISSING: " + ", ".join(entry["component"] for entry in missing))
    else:
        summary_lines.append("All probed optional dependencies are installed.")
    if broken_tools:
        summary_lines.append("NON-FUNCTIONAL TOOLS: " + "; ".join(sorted(broken_tools)))
    summary_lines.append("D-810 bridge: {0}".format(
        "available on disk" if d810_present else "NOT installed"))

    return {
        "healthy": bool(healthy),
        "summary": summary_lines,
        "ida": ida_info,
        "python": interpreter,
        "hexrays": hexrays,
        "python_packages": packages,
        "idalib": idalib,
        "d810": d810_summary,
        "optional_plugins": plugins,
        "lumina": lumina,
        "missing_dependencies": missing,
        "non_functional_tools": broken_tools,
        "install_commands": install_commands,
        "verification_policy": ("Every entry in python_packages was verified with a real import. "
                                "idalib was verified with find_spec only, because importing idapro "
                                "inside a running IDA GUI process is unsafe. Plugin entries are "
                                "filesystem evidence only and do not imply the plugin initialised."),
    }

@jsonrpc
@idaread
def d810_status() -> dict:
    result = {
        "installed": False,
        "state_present": False,
        "active": False,
        "hint": None,
    }
    plugins = _scan_optional_plugins()
    entry = plugins["present"].get("d810")
    result["package_path"] = entry["path"] if entry else None
    result["installed"] = entry is not None
    if not result["installed"]:
        result["hint"] = _D810_INSTALL_HINT
        return result

    state = _d810_live_state()
    if state is None:
        result["hint"] = ("D-810 is installed but has never been started in this IDA session. "
                          "Call d810_run to construct its state and enable it, or press "
                          "Ctrl-Shift-D in the IDA UI.")
        try:
            conf_module, _manager_module, _log_module = _d810_import()
            configuration = conf_module.D810Configuration()
            result["options_file"] = configuration.config_file
            result["options"] = {
                "log_dir": configuration.get("log_dir"),
                "generate_z3_code": configuration.get("generate_z3_code"),
                "dump_intermediate_microcode": configuration.get("dump_intermediate_microcode"),
                "last_project_index": configuration.get("last_project_index"),
                "configurations": list(configuration.get("configurations")),
            }
            result["available_configurations"] = list(configuration.get("configurations"))
        except IDAError as exc:
            result["configuration_error"] = exc.message
        except Exception as exc:
            result["configuration_error"] = "{0}: {1}".format(type(exc).__name__, exc)
        return result

    result["state_present"] = True
    result["active"] = _d810_is_active(state)
    manager = getattr(state, "manager", None)
    result["evidence"] = {
        "instruction_optimizer_installed": getattr(manager, "instruction_optimizer", None) is not None,
        "block_optimizer_installed": getattr(manager, "block_optimizer", None) is not None,
        "hexrays_decompilation_hook_installed": getattr(manager, "hx_decompiler_hook", None) is not None,
    }
    result["log_dir"] = getattr(state, "log_dir", None)
    try:
        configuration = state.d810_config
        result["options_file"] = configuration.config_file
        result["options"] = {
            "log_dir": configuration.get("log_dir"),
            "generate_z3_code": configuration.get("generate_z3_code"),
            "dump_intermediate_microcode": configuration.get("dump_intermediate_microcode"),
            "last_project_index": configuration.get("last_project_index"),
        }
    except Exception as exc:
        result["options_error"] = "{0}: {1}".format(type(exc).__name__, exc)

    result["current_configuration_index"] = getattr(state, "current_project_index", None)
    result["current_configuration"] = _d810_project_summary(getattr(state, "current_project", None))
    result["available_configurations"] = [
        {"index": index, "name": os.path.basename(getattr(p, "path", "") or ""),
         "description": getattr(p, "description", None)}
        for index, p in enumerate(getattr(state, "projects", []) or [])
    ]
    result["active_instruction_rules"] = _d810_describe_rules(getattr(state, "current_ins_rules", []))
    result["active_block_rules"] = _d810_describe_rules(getattr(state, "current_blk_rules", []))
    result["known_instruction_rule_count"] = len(getattr(state, "known_ins_rules", []) or [])
    result["known_block_rule_count"] = len(getattr(state, "known_blk_rules", []) or [])
    result["rule_usage_last_decompilation"] = _d810_rule_usage(state)

    z3_probe = _probe_module("z3", "z3-solver")
    result["z3"] = {
        "installed": z3_probe["installed"],
        "version": z3_probe["version"],
        "impact": None if z3_probe["installed"] else
        ("D-810's z3 rule set is disabled without z3; MBA / opaque-predicate simplification is "
         "weaker. Install with: " + _pip_install_command("z3-solver")),
    }
    if not result["active"]:
        result["hint"] = ("D-810 state exists but its optimizers are NOT installed - the next "
                          "decompilation will be unmodified. Call d810_run to enable it.")
    return result

@jsonrpc
@unsafe
@idawrite
def d810_run(
    address: Annotated[str, "Address of the function to deobfuscate and re-decompile"],
    configuration: Annotated[Optional[str], "D-810 configuration to load: a file name such as 'default_unflattening_ollvm.json' (the '.json' and a partial name are accepted), or a numeric index. If omitted, D-810's currently selected configuration is used."],
    restrict_to_function: Annotated[Optional[bool], "If true, install a whitelist so D-810's rules only run on this one function (in-memory only, the configuration file on disk is not modified). Default true - safer and much faster than optimizing the whole database."],
    keep_enabled: Annotated[Optional[bool], "If true (default), leave D-810 enabled after the call so later decompilations stay deobfuscated. If false, D-810 is stopped again and the decompiler is returned to its previous behaviour."],
) -> dict:
    ea = parse_address(address)
    func = idaapi.get_func(ea)
    if func is None:
        raise IDAError("No function at {0}. Use decompile_repair or deobfuscate_function "
                       "to define one first.".format(hex(ea)))
    ea = func.start_ea
    restrict = True if restrict_to_function is None else bool(restrict_to_function)
    keep = True if keep_enabled is None else bool(keep_enabled)
    return _d810_apply(ea, configuration, restrict, keep)

@idawrite
def deobfuscate_function(
    address: Annotated[str, "Address inside or at the start of the function to deobfuscate"],
    d810_configuration: Annotated[Optional[str], "D-810 configuration name to use for the D-810 stage, e.g. 'default_unflattening_ollvm.json'. If omitted, D-810's current selection is used."],
    use_d810: Annotated[Optional[bool], "Whether to attempt the D-810 stage at all (default true). Set false to stay strictly non-invasive to decompiler behaviour."],
    keep_d810_enabled: Annotated[Optional[bool], "Whether to leave D-810 enabled after the call (default false, so global decompiler behaviour is restored)."],
) -> dict:
    ea = parse_address(address)
    attempt_d810 = True if use_d810 is None else bool(use_d810)
    keep = False if keep_d810_enabled is None else bool(keep_d810_enabled)

    stages = []
    candidates = []

    
    code, error = _safe_decompile(ea)
    stages.append({
        "stage": "decompile",
        "attempted": True,
        "succeeded": code is not None,
        "error": error,
        "metrics": _pseudocode_metrics(code) if code is not None else None,
    })
    if code is not None:
        candidates.append(("decompile", code, _pseudocode_metrics(code)))

    resolved_ea = ea
    
    if code is None:
        try:
            repair = _undecorated(decompile_repair)(hex(ea))
        except Exception as exc:
            repair = {"success": False, "diagnostic": ["{0}: {1}".format(type(exc).__name__, exc)]}
        repaired_code = repair.get("pseudocode") if repair.get("success") else None
        stages.append({
            "stage": "decompile_repair",
            "attempted": True,
            "succeeded": bool(repair.get("success")),
            "diagnostic": repair.get("diagnostic"),
            "actions": repair.get("actions"),
            "repaired_address": repair.get("address"),
            "metrics": _pseudocode_metrics(repaired_code) if repaired_code else None,
        })
        if repaired_code:
            candidates.append(("decompile_repair", repaired_code, _pseudocode_metrics(repaired_code)))
            try:
                resolved_ea = parse_address(repair.get("address"))
            except Exception:
                resolved_ea = ea
    else:
        stages.append({
            "stage": "decompile_repair",
            "attempted": False,
            "succeeded": None,
            "reason": "skipped: plain decompilation already succeeded",
        })

    func = idaapi.get_func(resolved_ea)
    if func is not None:
        resolved_ea = func.start_ea

    
    if not attempt_d810:
        stages.append({"stage": "d810", "attempted": False, "succeeded": None,
                       "reason": "skipped: use_d810=false"})
    elif func is None:
        stages.append({"stage": "d810", "attempted": False, "succeeded": None,
                       "reason": "skipped: no function defined at {0}".format(hex(resolved_ea))})
    else:
        try:
            d810_result = _d810_apply(resolved_ea, d810_configuration, True, keep)
        except IDAError as exc:
            stages.append({"stage": "d810", "attempted": True, "succeeded": False,
                           "error": exc.message,
                           "note": "D-810 unavailable or failed to start; result below comes from earlier stages only."})
            d810_result = None
        except Exception as exc:
            stages.append({"stage": "d810", "attempted": True, "succeeded": False,
                           "error": "{0}: {1}".format(type(exc).__name__, exc)})
            d810_result = None
        if d810_result is not None:
            after = d810_result.get("pseudocode_after")
            stages.append({
                "stage": "d810",
                "attempted": True,
                "succeeded": after is not None,
                "error": d810_result.get("decompile_error_after"),
                "configuration": d810_result.get("configuration", {}).get("name"),
                "changed": d810_result.get("changed"),
                "rule_usage": d810_result.get("rule_usage"),
                "warnings": d810_result.get("warnings"),
                "metrics": d810_result.get("metrics_after"),
                "left_enabled": d810_result.get("left_enabled"),
            })
            if after is not None:
                candidates.append(("d810", after, d810_result["metrics_after"]))

    if not candidates:
        return {
            "success": False,
            "address": hex(ea),
            "resolved_address": hex(resolved_ea),
            "stages": stages,
            "best_stage": None,
            "pseudocode": None,
            "advice": ("Every stage failed. Fall back to disassemble_function, and check "
                       "env_check for a missing Hex-Rays licence or decompiler module."),
        }

    best_index = 0
    for index in range(1, len(candidates)):
        if candidates[index][2]["obfuscation_score"] < candidates[best_index][2]["obfuscation_score"]:
            best_index = index
    best_stage, best_code, best_metrics = candidates[best_index]

    return {
        "success": True,
        "address": hex(ea),
        "resolved_address": hex(resolved_ea),
        "stages": stages,
        "stages_succeeded": [name for name, _code, _metrics in candidates],
        "best_stage": best_stage,
        "best_metrics": best_metrics,
        "all_results": {name: {"metrics": metrics} for name, _code, metrics in candidates},
        "pseudocode": best_code,
    }

@idaread
def analysis_readiness(
    decompile_sample_size: Annotated[Optional[int], "How many functions to actually decompile when measuring the decompilation failure rate (default 150, max 2000). Larger is more accurate but slower - decompilation runs on IDA's UI thread."],
) -> dict:
    limit = 150 if decompile_sample_size is None else int(decompile_sample_size)
    limit = max(1, min(limit, 2000))

    all_eas = list(idautils.Functions())
    total = len(all_eas)
    named_user = 0
    auto_named = 0
    library = 0
    thunks = 0
    tiny = 0
    for ea in all_eas:
        try:
            flags = ida_bytes.get_flags(ea)
            if idaapi.has_user_name(flags):
                named_user += 1
            else:
                auto_named += 1
        except Exception:
            auto_named += 1
        func = idaapi.get_func(ea)
        if func is None:
            continue
        if func.flags & idaapi.FUNC_LIB:
            library += 1
        if func.flags & idaapi.FUNC_THUNK:
            thunks += 1
        if (func.end_ea - func.start_ea) < 8:
            tiny += 1

    hexrays_ok = False
    try:
        hexrays_ok = bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        hexrays_ok = False

    sample = []
    if total:
        step = max(1, total // limit)
        sample = all_eas[::step][:limit]
    failures = []
    failed = 0
    goto_heavy = 0
    attempted = 0
    budget_exhausted = False
    
    
    
    _decomp_deadline = time.time() + 60.0
    if hexrays_ok:
        for ea in sample:
            if attempted and time.time() > _decomp_deadline:
                budget_exhausted = True
                break
            attempted += 1
            code, error = _safe_decompile(ea)
            if code is None:
                failed += 1
                if len(failures) < 25:
                    failures.append({"address": hex(ea),
                                     "name": idaapi.get_func_name(ea),
                                     "error": error})
            else:
                metrics = _pseudocode_metrics(code)
                if metrics["goto_count"] >= 5 or metrics["while_true_count"] >= 2:
                    goto_heavy += 1
    sampled = attempted if hexrays_ok else 0
    failure_rate = (failed / sampled) if sampled else None
    goto_heavy_rate = (goto_heavy / sampled) if sampled else None

    signatures = {"applied": [], "count": 0, "api_available": True}
    try:
        qty_fn = getattr(ida_funcs, "get_idasgn_qty", None) or getattr(idaapi, "get_idasgn_qty", None)
        desc_fn = (getattr(ida_funcs, "get_idasgn_desc_with_matches", None)
                   or getattr(idaapi, "get_idasgn_desc_with_matches", None)
                   or getattr(ida_funcs, "get_idasgn_desc", None)
                   or getattr(idaapi, "get_idasgn_desc", None))
        if qty_fn is None:
            signatures["api_available"] = False
        else:
            count = int(qty_fn())
            signatures["count"] = count
            for index in range(count):
                try:
                    info = desc_fn(index) if desc_fn else None
                except Exception:
                    info = None
                signatures["applied"].append(str(info) if info is not None else "<signature #{0}>".format(index))
    except Exception as exc:
        signatures["api_available"] = False
        signatures["error"] = "{0}: {1}".format(type(exc).__name__, exc)
    signatures["library_functions_marked"] = library
    signatures["looks_applied"] = bool(signatures["count"] > 0 or library > 0)

    segments = _segments_snapshot()
    protector = _detect_protector(segments)
    entropy_budget = 512 * 1024
    per_segment = []
    blob = bytearray()
    for seg in segments:
        share = max(4096, entropy_budget // max(1, len(segments)))
        data = _sample_bytes(seg["start"], seg["end"], share)
        if not data:
            continue
        blob += data
        per_segment.append({
            "name": seg["name"],
            "size": seg["size"],
            "sampled_bytes": len(data),
            "entropy": round(_shannon_entropy(data), 3),
        })
    overall_entropy = round(_shannon_entropy(bytes(blob)), 3) if blob else None
    high_entropy_segments = [s for s in per_segment if s["entropy"] >= 7.2 and s["size"] >= 0x1000]

    imports = {"modules": [], "module_count": 0}
    try:
        module_count = ida_nalt.get_import_module_qty()
        imports["module_count"] = module_count
        total_imports = 0
        for index in range(module_count):
            name = ida_nalt.get_import_module_name(index)
            counter = [0]

            def _counting_callback(ea, symbol_name, ordinal, counter=counter):
                counter[0] += 1
                return True

            ida_nalt.enum_import_names(index, _counting_callback)
            total_imports += counter[0]
            imports["modules"].append({"name": name, "count": counter[0]})
        imports["total"] = total_imports
    except Exception as exc:
        imports["error"] = "{0}: {1}".format(type(exc).__name__, exc)

    d810_state = _d810_live_state()
    d810_available = "d810" in _scan_optional_plugins()["present"]

    
    steps = []

    def _add(priority, action, why, how):
        steps.append({"priority": priority, "action": action, "why": why, "how": how})

    if not hexrays_ok:
        _add("critical", "Get a working decompiler for this processor",
             "Without Hex-Rays there is no pseudocode to give an LLM at all.",
             "Run env_check and inspect hexrays.decompilers_on_disk / licence.")
    if protector["detected"]:
        _add("critical", "Unpack / unprotect the binary first ({0})".format(
            ", ".join(sorted({h["suspected"] for h in protector["section_name_hits"]}))),
             "Packed code is not the code that runs. Any LLM analysis of the packed image describes the stub, not the payload.",
             "Dump the unpacked image from memory (debugger + dbg_* tools), rebuild the IAT, then re-open the dump in IDA.")
    elif high_entropy_segments and (overall_entropy or 0) >= 7.0:
        _add("high", "Investigate high-entropy segments: {0}".format(
            ", ".join(s["name"] for s in high_entropy_segments)),
             "Entropy >= 7.2 over a large segment usually means packed, encrypted or compressed content rather than plain code.",
             "Check whether those segments are executable and referenced; if so, treat the binary as packed.")
    if imports.get("total") is not None and imports.get("total", 0) < 10 and total > 50:
        _add("high", "Recover the real import table",
             "Only {0} imports for {1} functions strongly suggests dynamic API resolution or a stripped/rebuilt IAT.".format(
                 imports.get("total"), total),
             "Use resolve_dynamic_call on GetProcAddress/LoadLibrary sites, then name the resulting pointers.")
    if failure_rate is not None and failure_rate > 0.02:
        _add("high", "Fix the {0:.0%} of functions that fail to decompile".format(failure_rate),
             "Failed decompilation means the LLM silently receives nothing for those functions.",
             "Run deobfuscate_function on the failing addresses (it chains decompile_repair and D-810).")
    if goto_heavy_rate is not None and goto_heavy_rate > 0.10:
        _add("high", "Remove control-flow obfuscation before LLM analysis ({0:.0%} of sampled functions are goto/while(1) heavy)".format(goto_heavy_rate),
             "Flattened control flow makes pseudocode unreadable; an LLM will describe the dispatcher, not the program.",
             ("Run d810_run with 'default_unflattening_ollvm.json' (or dispatcher_find first to confirm flattening)."
              if d810_available else
              "D-810 is not installed - install it, or fall back to dispatcher_find + manual patching."))
    if not signatures["looks_applied"]:
        _add("high", "Apply library signatures (FLIRT) before analysing",
             "Unresolved CRT/STL/vendor code makes up most of the function list and wastes LLM calls on code nobody wrote.",
             "IDA: File > Load file > FLIRT signature file (e.g. vc32rtf/vc64), then re-run analysis. makesig.dll can build signatures from a known-good build.")
    if total and (auto_named / total) > 0.8 and total > 100:
        _add("medium", "Name the high-value functions before bulk analysis ({0} of {1} still auto-named)".format(auto_named, total),
             "Named callers/callees give an LLM the context that makes a single function intelligible.",
             "Start from get_entry_points and list_strings_filter, name outward, and use rename_function as you go.")
    if tiny > 0:
        _add("low", "Review {0} suspiciously small (<8 byte) functions".format(tiny),
             "These are usually mis-created functions from bad flow analysis or obfuscated jump stubs.",
             "Use decompile_repair / manual boundary fixing.")
    if d810_available and d810_state is None:
        _add("low", "D-810 is installed but not started in this session",
             "Its microcode rules do nothing until enabled.",
             "Call d810_run (or d810_status first to list configurations).")
    if not steps:
        _add("none", "Database looks ready for LLM-assisted analysis",
             "No blocking obfuscation, decompilation or signature problem was detected.",
             "Proceed with decompile_function / function_profile.")

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    steps.sort(key=lambda s: order.get(s["priority"], 9))
    blocking = [s for s in steps if s["priority"] in ("critical", "high")]

    return {
        "ready_for_llm_analysis": not blocking,
        "verdict": ("READY - no blocking issue detected." if not blocking else
                    "NOT READY - {0} blocking issue(s): {1}".format(
                        len(blocking), "; ".join(s["action"] for s in blocking))),
        "functions": {
            "total": total,
            "user_named": named_user,
            "auto_named": auto_named,
            "auto_named_ratio": round(auto_named / total, 3) if total else None,
            "library_marked": library,
            "thunks": thunks,
            "suspiciously_small": tiny,
        },
        "decompilation": {
            "hexrays_available": hexrays_ok,
            "sampled": sampled,
            "failed": failed,
            "failure_rate": round(failure_rate, 4) if failure_rate is not None else None,
            "goto_heavy": goto_heavy,
            "goto_heavy_rate": round(goto_heavy_rate, 4) if goto_heavy_rate is not None else None,
            "failure_examples": failures,
            "requested_sample": len(sample),
            "time_budget_exhausted": budget_exhausted,
            "note": ("Sampled evenly across the function list; not exhaustive unless "
                     "sampled == total. All rates are computed over `sampled` (the number "
                     "actually decompiled). If time_budget_exhausted is true, the 60s "
                     "UI-thread budget stopped the sweep before `requested_sample` was "
                     "reached, so the rates rest on a smaller sample than requested."),
        },
        "signatures": signatures,
        "protector": protector,
        "entropy": {
            "overall": overall_entropy,
            "per_segment": per_segment,
            "high_entropy_segments": [s["name"] for s in high_entropy_segments],
            "interpretation": "8.0 = random. >=7.2 over a large segment suggests packing/encryption; ~6.0-6.5 is normal x86 code.",
        },
        "imports": imports,
        "d810": {"installed": d810_available, "started_this_session": d810_state is not None,
                 "active": _d810_is_active(d810_state)},
        "preparation_steps": steps,
        "blocking_steps": blocking,
    }
