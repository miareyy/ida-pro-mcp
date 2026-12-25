import os
import sys
import ast
import copy
import json
import time
import shutil
import builtins
import argparse
import tempfile
import threading
import contextlib
import http.client
from typing import Optional, Annotated
from urllib.parse import urlparse
from glob import glob











if "ida_idaapi" in sys.modules or "idaapi" in sys.modules:
    raise ImportError(
        "ida_pro_mcp.server is the MCP *client* half and must not be loaded inside IDA. "
        "IDA is trying to load it as a plugin because the ida_pro_mcp package sits in "
        "IDA's plugins directory. Only mcp-plugin.py belongs there -- move the package "
        "elsewhere and keep mcp-plugin.py (or a symlink to it) in plugins/. "
        "Recommended: apply the same guard to idalib_server.py and __main__.py."
    )

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from mcp.server.fastmcp import FastMCP
from pydantic import Field


mcp = FastMCP("ida-pro-mcp", log_level="ERROR")

jsonrpc_request_id = 1


STALE_TIMEOUT = 120

def _registry_dir() -> str:
    if sys.platform == "win32":
        base = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "ida-pro-mcp")
    else:
        base = os.path.join(os.path.expanduser("~"), ".ida-pro-mcp")
    return base

def _registry_path() -> str:
    return os.environ.get("IDA_PRO_MCP_REGISTRY") or os.path.join(_registry_dir(), "instances.json")

def _process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        if sys.platform == "win32":
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            ERROR_ACCESS_DENIED = 5
            k = ctypes.windll.kernel32
            h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not h:
                
                
                
                return k.GetLastError() == ERROR_ACCESS_DENIED
            try:
                code = ctypes.c_ulong()
                k.GetExitCodeProcess(h, ctypes.byref(code))
                return code.value == STILL_ACTIVE
            finally:
                k.CloseHandle(h)
        else:
            os.kill(pid, 0)
            return True
    except PermissionError:
        return True
    except (OSError, ProcessLookupError):
        return False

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

@contextlib.contextmanager
def _registry_lock(path: str):
    lock_path = path + ".lock"
    fd = None
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        
        
        yield
        return
    try:
        deadline = time.time() + 5.0
        if sys.platform == "win32":
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.time() > deadline:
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

def _valid_entry(e, now: int) -> bool:
    if not isinstance(e, dict):
        return False
    if not isinstance(e.get("id"), str) or not e["id"]:
        return False
    port = e.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not (0 < port < 65536):
        
        
        return False
    hb = e.get("last_heartbeat", 0)
    if not isinstance(hb, (int, float)) or isinstance(hb, bool):
        return False
    
    
    if now - int(hb) > STALE_TIMEOUT:
        return False
    try:
        pid = int(e.get("pid", 0))
    except (TypeError, ValueError):
        return False
    if not _process_alive(pid):
        return False
    
    
    
    want = e.get("proc_start")
    if isinstance(want, int) and not isinstance(want, bool):
        have = _process_start_time(pid)
        if have is not None and have != want:
            return False
    return True

def _load_registry() -> list:
    path = _registry_path()
    if not os.path.exists(path):
        return []
    try:
        with _registry_lock(path):
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    now = int(time.time())
    return [e for e in data if _valid_entry(e, now)]

def _redact(entry: dict) -> dict:
    out = dict(entry)
    if "auth_token" in out:
        out["auth_token"] = "<redacted>" if out["auth_token"] else None
    return out


default_instance_id: Optional[str] = None

forced_endpoint: Optional[tuple] = None  

def _resolve_endpoint(instance_id: Optional[str]) -> tuple:
    if forced_endpoint is not None:
        
        
        
        
        return (forced_endpoint[0], forced_endpoint[1], None,
                os.environ.get("IDA_PRO_MCP_TOKEN") or None)
    target_id = instance_id or default_instance_id
    instances = _load_registry()
    if not instances:
        raise Exception(
            "No running IDA MCP instances found. Open IDA Pro, then press Ctrl-Alt-M to start the MCP server."
        )
    if target_id:
        for e in instances:
            if e.get("id") == target_id:
                return (e.get("host", "127.0.0.1"), int(e["port"]), target_id, e.get("auth_token"))
        ids = ", ".join(e.get("id", "?") for e in instances)
        raise Exception(f"Instance id '{target_id}' not found. Available: [{ids}]")
    if len(instances) == 1:
        e = instances[0]
        return (e.get("host", "127.0.0.1"), int(e["port"]), e.get("id"), e.get("auth_token"))
    ids = ", ".join(f"{e.get('id','?')} ({e.get('module','?')})" for e in instances)
    raise Exception(
        f"Multiple IDA instances open: [{ids}]. Pass an instance_id parameter or call set_default_instance(id) first."
    )

_request_id_lock = threading.Lock()

def _next_request_id() -> int:
    global jsonrpc_request_id
    with _request_id_lock:
        jsonrpc_request_id += 1
        return jsonrpc_request_id

def make_jsonrpc_request(method: str, *params, instance_id: Optional[str] = None,
                        read_timeout: Optional[int] = None):
    host, port, _rid, auth_token = _resolve_endpoint(instance_id)
    if not auth_token:
        
        
        
        where = f"instance '{_rid}'" if _rid else f"{host}:{port}"
        raise Exception(
            f"No authentication token available for {where}. The IDA plugin publishes a "
            f"per-session token in the instance registry; an entry without one means IDA is "
            f"running an mcp-plugin.py from before the token was introduced. Re-run "
            f"`python -m ida_pro_mcp --install` and restart IDA. (For --ida-rpc, set "
            f"IDA_PRO_MCP_TOKEN.)"
        )
    
    
    
    if read_timeout is None:
        try:
            read_timeout = int(os.environ.get("IDA_PRO_MCP_HTTP_TIMEOUT", "600"))
        except ValueError:
            read_timeout = 600
    
    
    
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(read_timeout)
    except Exception as e:
        raise Exception(f"Failed to connect to IDA plugin at {host}:{port}: {e}")
    request = {
        "jsonrpc": "2.0",
        "method": method,
        "params": list(params),
        "id": _next_request_id(),
    }

    try:
        _headers = {
            "Content-Type": "application/json",
            "X-IDA-MCP-Token": auth_token,
        }
        conn.request("POST", "/mcp", json.dumps(request), _headers)
        response = conn.getresponse()
        raw = response.read()
        
        
        
        
        if response.status != 200:
            snippet = raw[:200].decode("utf-8", "replace")
            raise Exception(
                f"IDA plugin at {host}:{port} returned HTTP {response.status} {response.reason}: {snippet}"
            )
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            snippet = raw[:200].decode("utf-8", "replace")
            raise Exception(
                f"{host}:{port} did not answer with JSON -- the registry entry may be stale and "
                f"the port owned by an unrelated process. First bytes: {snippet!r}"
            )
        if not isinstance(data, dict):
            raise Exception(f"Malformed JSON-RPC response from {host}:{port}: expected an object, got {type(data).__name__}")

        
        
        
        err = data.get("error")
        if err is not None:
            if not isinstance(err, dict):
                raise Exception(f"JSON-RPC error (malformed error object): {err!r}")
            code = err.get("code", "?")
            message = err.get("message", "(no message)")
            pretty = f"JSON-RPC error {code}: {message}"
            extra = err.get("data")
            if extra is not None:
                pretty += "\n" + (extra if isinstance(extra, str) else json.dumps(extra, default=str))
            if code == -32097:
                pretty += (
                    "\nThe IDA plugin rejected this request's credential. Toggle the MCP plugin "
                    "in IDA (Ctrl-Alt-M off, then on) to publish a fresh token and retry."
                )
            raise Exception(pretty)
        if "result" not in data:
            raise Exception(f"Malformed JSON-RPC response from {host}:{port} (no 'result', no 'error'): {str(data)[:200]}")

        result = data["result"]
        
        if result is None:
            result = "success"
        return result
    finally:
        conn.close()

@mcp.tool(description='Check if the IDA plugin is running. Lists all active instances when no instance_id is given.')
def check_connection(
    instance_id: Annotated[Optional[str], Field(description="Target IDA instance id (optional if only one is open)")] = None,
) -> str:
    try:
        instances = _load_registry()
    except Exception as e:
        return f"Failed to read MCP registry: {e}"
    if not instances and forced_endpoint is None:
        shortcut = "Ctrl+Option+M" if sys.platform == "darwin" else "Ctrl+Alt+M"
        return f"Failed to connect to IDA Pro! Did you run Edit -> Plugins -> MCP ({shortcut}) to start the server?"
    
    
    
    
    probe = {"read_timeout": 15}
    if instance_id:
        
        
        try:
            pong = make_jsonrpc_request("ping", instance_id=instance_id, **probe)
        except Exception as e:
            return f"Failed to reach instance '{instance_id}': {e}"
        try:
            metadata = make_jsonrpc_request("get_metadata", instance_id=instance_id, **probe)
            return f"Successfully connected to IDA instance '{instance_id}' (open file: {metadata['module']})"
        except Exception:
            busy = "UI busy" if isinstance(pong, dict) and pong.get("ui_thread_busy") else "UI idle"
            return f"Instance '{instance_id}' is alive ({busy}) but get_metadata failed — check IDA analysis state."
    lines = [f"{len(instances)} IDA instance(s) discovered:"]
    for e in instances:
        try:
            pong = make_jsonrpc_request("ping", instance_id=e.get("id"), **probe)
        except Exception as exc:
            module = e.get("module", "?")
            lines.append(f"  - {e.get('id','?')}  port={e.get('port')}  module={module}  [unreachable ({exc})]")
            continue
        try:
            metadata = make_jsonrpc_request("get_metadata", instance_id=e.get("id"), **probe)
            module = metadata.get("module", "?") if isinstance(metadata, dict) else e.get("module", "?")
            status = "ok"
        except Exception:
            module = e.get("module", "?")
            status = "alive (UI busy)" if isinstance(pong, dict) and pong.get("ui_thread_busy") else "alive"
        lines.append(f"  - {e.get('id','?')}  port={e.get('port')}  module={module}  [{status}]")
    return "\n".join(lines)

@mcp.tool(description='List all currently running IDA Pro MCP instances (id, port, module, idb_path).')
def list_instances() -> list:
    
    
    
    
    return [_redact(e) for e in _load_registry()]

@mcp.tool(description='Sticky-route subsequent tool calls (without instance_id) to this instance for the current MCP session.')
def set_default_instance(
    instance_id: Annotated[str, Field(description="Instance id returned by list_instances(). Pass an empty string to clear.")],
) -> str:
    global default_instance_id
    if not instance_id:
        default_instance_id = None
        return "Default instance cleared"
    instances = _load_registry()
    if not any(e.get("id") == instance_id for e in instances):
        ids = ", ".join(e.get("id", "?") for e in instances) or "(none)"
        raise Exception(f"Unknown instance id '{instance_id}'. Available: [{ids}]")
    default_instance_id = instance_id
    return f"Default instance set to {instance_id}"



class ToolSkipped(Exception):
    pass


RESERVED_TOOL_NAMES = {
    "check_connection", "list_instances", "set_default_instance",
    "make_jsonrpc_request", "mcp", "Field", "T",
}




RESERVED_PARAM_NAMES = {
    "instance_id", "mcp", "Field", "make_jsonrpc_request",
    "Annotated", "Optional", "T", "self",
}

class MCPVisitor(ast.NodeVisitor):
    def __init__(self, filename: str = "<plugin>"):
        self.filename = filename
        self.types: dict[str, ast.ClassDef] = {}
        self.functions: dict[str, ast.FunctionDef] = {}
        self.descriptions: dict[str, str] = {}
        self.unsafe: list[str] = []
        self.skipped: list[tuple] = []

    def skip(self, name: str, lineno: int, reason: str):
        self.skipped.append((name, lineno, reason))
        print(f"[ida-pro-mcp] SKIPPING tool {name} ({self.filename}:{lineno}): {reason}",
              file=sys.stderr, flush=True)

    def visit_AsyncFunctionDef(self, node):
        
        
        if any(isinstance(d, ast.Name) and d.id == "jsonrpc" for d in node.decorator_list):
            self.skip(node.name, node.lineno,
                      "async def is not supported by the generator; declare the tool as a plain def")

    def visit_FunctionDef(self, node):
        is_tool = False
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Name):
                if decorator.id == "jsonrpc":
                    is_tool = True
                elif decorator.id == "unsafe":
                    self.unsafe.append(node.name)
        if not is_tool:
            return
        try:
            built, description = self._build_tool(node)
        except ToolSkipped as e:
            self.skip(node.name, node.lineno, str(e))
            return
        except Exception as e:
            self.skip(node.name, node.lineno,
                      f"unexpected generator failure: {type(e).__name__}: {e}")
            return
        self.functions[node.name] = built
        self.descriptions[node.name] = description

    def _build_tool(self, original: ast.FunctionDef):
        
        
        node = copy.deepcopy(original)
        if node.name in self.functions:
            raise ToolSkipped(
                f"duplicate tool name (already defined at {self.filename}:{self.functions[node.name].lineno})")
        if node.name in RESERVED_TOOL_NAMES:
            raise ToolSkipped(f"tool name is reserved by server.py; rename it")

        a = node.args
        
        
        
        if a.posonlyargs:
            raise ToolSkipped(
                "positional-only parameters (" + ", ".join(p.arg for p in a.posonlyargs) +
                ") are never forwarded to IDA; remove the '/' marker")
        if a.kwonlyargs:
            raise ToolSkipped(
                "keyword-only parameters (" + ", ".join(p.arg for p in a.kwonlyargs) +
                ") are never forwarded to IDA; remove the '*' marker")
        if a.vararg:
            raise ToolSkipped(f"*{a.vararg.arg} is never forwarded to IDA; use explicit parameters")
        if a.kwarg:
            raise ToolSkipped(f"**{a.kwarg.arg} is never forwarded to IDA; use explicit parameters")

        
        
        
        for d in a.defaults:
            try:
                ast.literal_eval(d)
            except (ValueError, SyntaxError, TypeError):
                raise ToolSkipped(
                    f"default value `{ast.unparse(d)}` is not a literal; the generated module "
                    f"cannot see names defined in mcp-plugin.py")

        seen = set()
        for i, arg in enumerate(a.args):
            arg_name = arg.arg
            if arg_name in seen:
                raise ToolSkipped(f"duplicate parameter '{arg_name}'")
            seen.add(arg_name)
            if arg_name in RESERVED_PARAM_NAMES:
                raise ToolSkipped(
                    f"parameter name '{arg_name}' is reserved (the generator appends its own "
                    f"'instance_id' to every tool)")
            arg_type = arg.annotation
            if arg_type is None:
                raise ToolSkipped(f"parameter '{arg_name}' has no type annotation")
            if isinstance(arg_type, ast.Subscript):
                if not isinstance(arg_type.value, ast.Name):
                    raise ToolSkipped(
                        f"parameter '{arg_name}': annotation must start with a bare `Annotated`, "
                        f"got `{ast.unparse(arg_type.value)}` (qualified forms like typing.Annotated "
                        f"are not supported)")
                if arg_type.value.id != "Annotated":
                    raise ToolSkipped(
                        f"parameter '{arg_name}': subscripted annotations must be "
                        f"Annotated[T, \"description\"], got `{arg_type.value.id}[...]`; wrap it, e.g. "
                        f"Annotated[{ast.unparse(arg_type)}, \"...\"]")
                if not isinstance(arg_type.slice, ast.Tuple):
                    raise ToolSkipped(
                        f"parameter '{arg_name}': Annotated needs exactly two elements "
                        f"(type and description), got `{ast.unparse(arg_type)}`")
                if len(arg_type.slice.elts) != 2:
                    raise ToolSkipped(
                        f"parameter '{arg_name}': Annotated needs exactly two elements "
                        f"(type and description), got {len(arg_type.slice.elts)}")
                annot_type = arg_type.slice.elts[0]
                annot_description = arg_type.slice.elts[1]
                if not isinstance(annot_description, ast.Constant):
                    raise ToolSkipped(
                        f"parameter '{arg_name}': the Annotated description must be a literal "
                        f"string, got `{ast.unparse(annot_description)}`")
                
                
                
                if not isinstance(annot_description.value, str):
                    raise ToolSkipped(
                        f"parameter '{arg_name}': the Annotated description must be a str, got "
                        f"{type(annot_description.value).__name__} ({annot_description.value!r})")
                node.args.args[i].annotation = ast.Subscript(
                                value=ast.Name(id="Annotated", ctx=ast.Load()),
                                slice=ast.Tuple(
                                    elts=[
                                    annot_type,
                                    ast.Call(
                                        func=ast.Name(id="Field", ctx=ast.Load()),
                                        args=[],
                                        keywords=[
                                        ast.keyword(
                                            arg="description",
                                            value=annot_description)])],
                                    ctx=ast.Load()),
                                ctx=ast.Load())
            elif isinstance(arg_type, ast.Name):
                pass
            else:
                raise ToolSkipped(
                    f"parameter '{arg_name}': unsupported annotation `{ast.unparse(arg_type)}` "
                    f"({type(arg_type).__name__}); use a bare name or Annotated[T, \"description\"]")

        
        
        description = TOOL_DESCRIPTIONS.get(node.name, node.name.replace("_", " "))
        new_body = []

        
        original_args = list(node.args.args)

        
        instance_id_annotation = ast.Subscript(
            value=ast.Name(id="Annotated", ctx=ast.Load()),
            slice=ast.Tuple(
                elts=[
                    ast.Subscript(
                        value=ast.Name(id="Optional", ctx=ast.Load()),
                        slice=ast.Name(id="str", ctx=ast.Load()),
                        ctx=ast.Load(),
                    ),
                    ast.Call(
                        func=ast.Name(id="Field", ctx=ast.Load()),
                        args=[],
                        keywords=[ast.keyword(
                            arg="description",
                            value=ast.Constant(value="Target IDA instance id from list_instances() (optional if only one open)"),
                        )],
                    ),
                ],
                ctx=ast.Load(),
            ),
            ctx=ast.Load(),
        )
        node.args.args.append(ast.arg(arg="instance_id", annotation=instance_id_annotation))
        node.args.defaults = list(node.args.defaults) + [ast.Constant(value=None)]

        
        call_args = [ast.Constant(value=node.name)]
        for arg in original_args:
            call_args.append(ast.Name(id=arg.arg, ctx=ast.Load()))
        call_keywords = [ast.keyword(
            arg="instance_id",
            value=ast.Name(id="instance_id", ctx=ast.Load()),
        )]

        new_body.append(ast.Return(
                        value=ast.Call(
                            func=ast.Name(id="make_jsonrpc_request", ctx=ast.Load()),
                            args=call_args,
                            keywords=call_keywords)))
        decorator_list = [
            ast.Call(
                func=ast.Attribute(
                    value=ast.Name(id="mcp", ctx=ast.Load()),
                    attr="tool",
                    ctx=ast.Load()),
                args=[],
                keywords=[ast.keyword(arg='description', value=ast.Constant(value=description))]
            )
        ]
        node_nobody = ast.FunctionDef(node.name, node.args, new_body, decorator_list, node.returns, node.type_comment, lineno=original.lineno, col_offset=original.col_offset)
        return node_nobody, description

    def visit_ClassDef(self, node):
        
        
        
        
        
        for base in node.bases:
            if isinstance(base, ast.Name):
                if base.id == "TypedDict" or base.id in self.types:
                    self.types[node.name] = node
                    return
            elif isinstance(base, ast.Attribute):
                
                if base.attr == "TypedDict":
                    self.types[node.name] = node
                    return
            elif isinstance(base, ast.Subscript):
                
                
                continue








GENERATED_PROLOGUE = '''import sys
import typing
from typing import (
    Annotated, Optional, Generic, TypeVar, Any, Union, Literal, Callable,
    Tuple, List, Dict, Set, FrozenSet, Sequence, Iterable, Mapping,
    MutableMapping, Iterator, Type, ClassVar, Final, NoReturn, overload,
)
try:
    from typing_extensions import TypedDict, NotRequired, Required, Never, Self
except ImportError:
    from typing import TypedDict, NotRequired, Required, Never, Self
from pydantic import Field

T = TypeVar("T")

'''

def _prologue_names(prologue: str) -> set:
    names = set()
    for stmt in ast.walk(ast.parse(prologue)):
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    names.add(t.id)
    return names

def _free_names(src: str, bound: set) -> set:
    used = set()
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            used.add(n.id)
    return used - bound

def assemble_generated_module(visitor: "MCPVisitor") -> str:
    allowed = set(dir(builtins)) | _prologue_names(GENERATED_PROLOGUE)
    allowed |= {"make_jsonrpc_request", "mcp", "Field"}

    parts = []
    type_names = set()
    for tname, tnode in list(visitor.types.items()):
        src = ast.unparse(tnode)
        undef = _free_names(src, allowed | type_names | {tname})
        if undef:
            visitor.skip(tname, tnode.lineno,
                         f"TypedDict references name(s) {sorted(undef)} that the generated module "
                         f"does not define (see CONTRACT.md R12/R13/R15); every tool returning it "
                         f"is skipped too")
            del visitor.types[tname]
            continue
        try:
            compile(src, "<typeddict>", "exec")
        except SyntaxError as e:
            visitor.skip(tname, tnode.lineno, f"generated TypedDict does not compile: {e.msg}")
            del visitor.types[tname]
            continue
        parts.append(src)
        type_names.add(tname)
    allowed |= type_names

    kept = {}
    for fname, fnode in visitor.functions.items():
        src = ast.unparse(fnode)
        bound = {p.arg for p in fnode.args.args}
        undef = _free_names(src, allowed | bound)
        if undef:
            visitor.skip(fname, fnode.lineno,
                         f"annotation references name(s) {sorted(undef)} that the generated module "
                         f"does not define; mcp-plugin.py imports them, the generated module does "
                         f"not (see CONTRACT.md R12)")
            continue
        try:
            compile(src, "<tool>", "exec")
        except SyntaxError as e:
            visitor.skip(fname, fnode.lineno, f"generated stub does not compile: {e.msg}")
            continue
        parts.append(src)
        kept[fname] = fnode
    visitor.functions = kept

    return GENERATED_PROLOGUE + "\n\n".join(parts) + "\n"

def _write_generated(path: str, text: str) -> None:
    data = text.encode("utf-8")
    try:
        with open(path, "rb") as f:
            if f.read() == data:
                return
    except FileNotFoundError:
        pass
    except OSError:
        pass
    directory = os.path.dirname(path) or "."
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".server_generated.", suffix=".tmp", dir=directory)
    except OSError as e:
        print(f"[ida-pro-mcp] could not write {path}: {e}", file=sys.stderr, flush=True)
        return
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except OSError as e:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        
        
        print(f"[ida-pro-mcp] could not write {path}: {e}", file=sys.stderr, flush=True)


SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
IDA_PLUGIN_PY = os.path.join(SCRIPT_DIR, "mcp-plugin.py")
GENERATED_PY = os.path.join(SCRIPT_DIR, "server_generated.py")






GENERATION_ERROR: Optional[str] = None
visitor = MCPVisitor(IDA_PLUGIN_PY)
TOOL_DESCRIPTIONS = {}

try:
    if not os.path.exists(IDA_PLUGIN_PY):
        raise RuntimeError(
            f"IDA plugin not found at {IDA_PLUGIN_PY} (did you move it?). "
            f"Re-run with --install to restore it."
        )
    with open(IDA_PLUGIN_PY, "r", encoding="utf-8") as f:
        plugin_source = f.read()
    try:
        plugin_module = ast.parse(plugin_source, IDA_PLUGIN_PY)
        for _statement in plugin_module.body:
            if isinstance(_statement, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'TOOL_DESCRIPTIONS' for t in _statement.targets):
                TOOL_DESCRIPTIONS = ast.literal_eval(_statement.value)
                break
    except SyntaxError as e:
        raise RuntimeError(f"{IDA_PLUGIN_PY}:{e.lineno}: {e.msg} -- mcp-plugin.py does not parse")
    visitor.visit(plugin_module)
    code = assemble_generated_module(visitor)
    _write_generated(GENERATED_PY, code)
    try:
        exec(compile(code, GENERATED_PY, "exec"))
    except Exception as e:
        
        
        visitor.functions = {}
        raise RuntimeError(f"generated module failed to execute: {type(e).__name__}: {e}")
except Exception as e:
    GENERATION_ERROR = str(e)
    print(f"[ida-pro-mcp] TOOL GENERATION FAILED: {GENERATION_ERROR}", file=sys.stderr, flush=True)

MCP_FUNCTIONS = ["check_connection"] + list(visitor.functions.keys())





UNSAFE_FUNCTIONS = []
SAFE_FUNCTIONS = MCP_FUNCTIONS

def generate_readme():
    print("README:")
    print(f"- `check_connection()`: Check if the IDA plugin is running.")
    def get_description(name: str):
        function = visitor.functions[name]
        signature = function.name + "("
        for i, arg in enumerate(function.args.args):
            if i > 0:
                signature += ", "
            signature += arg.arg
        signature += ")"
        
        
        
        raw = visitor.descriptions.get(function.name) or ""
        description = raw.strip().split("\n")[0].strip()
        if not description:
            description = "<no description>"
        if not description.endswith("."):
            description += "."
        return f"- `{signature}`: {description}"
    for safe_function in SAFE_FUNCTIONS:
        if safe_function != "check_connection":
            print(get_description(safe_function))
    
    
    
    if UNSAFE_FUNCTIONS:
        print("\nUnsafe functions (`--unsafe` flag required):\n")
        for unsafe_function in UNSAFE_FUNCTIONS:
            print(get_description(unsafe_function))
    else:
        print("\n> NOTE: the unsafe/safe split is DISABLED in this build. Every tool listed above")
        print("> is exposed and auto-approved, including execute_python, patch_address_assembles")
        print("> and other privileged tools. Access control is the per-session token the IDA plugin")
        print("> publishes in the local instance registry -- nothing else.")
    if visitor.skipped:
        print(f"\nSkipped tools ({len(visitor.skipped)}):")
        for name, lineno, reason in visitor.skipped:
            print(f"- `{name}` ({IDA_PLUGIN_PY}:{lineno}): {reason}")
    print("\nMCP Config:")
    mcp_config = {
        "mcpServers": {
            "github.com/mrexodia/ida-pro-mcp": {
            "command": "uv",
            "args": [
                "--directory",
                "c:\\MCP\\ida-pro-mcp",
                "run",
                "server.py",
                "--install-plugin"
            ],
            "timeout": 1800,
            "disabled": False,
            }
        }
    }
    print(json.dumps(mcp_config, indent=2))

def get_python_executable():
    venv = os.environ.get("VIRTUAL_ENV")
    if venv:
        if sys.platform == "win32":
            python = os.path.join(venv, "Scripts", "python.exe")
        else:
            python = os.path.join(venv, "bin", "python3")
        if os.path.exists(python):
            return python

    for path in sys.path:
        if sys.platform == "win32":
            path = path.replace("/", "\\")

        split = path.split(os.sep)
        if split[-1].endswith(".zip"):
            path = os.path.dirname(path)
            if sys.platform == "win32":
                python_executable = os.path.join(path, "python.exe")
            else:
                python_executable = os.path.join(path, "..", "bin", "python3")
            python_executable = os.path.abspath(python_executable)

            if os.path.exists(python_executable):
                return python_executable
    return sys.executable

def copy_python_env(env: dict[str, str]):
    
    python_vars = [
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONSAFEPATH",
        "PYTHONPLATLIBDIR",
        "PYTHONPYCACHEPREFIX",
        "PYTHONNOUSERSITE",
        "PYTHONUSERBASE",
    ]
    
    
    
    result = False
    for var in python_vars:
        value = os.environ.get(var)
        if value:
            result = True
            env[var] = value
    return result

def print_mcp_config():
    mcp_config = {
        "command": get_python_executable(),
        "args": [
            __file__,
        ],
        "timeout": 1800,
        "disabled": False,
    }
    env = {}
    if copy_python_env(env):
        print(f"[WARNING] Custom Python environment variables detected")
        mcp_config["env"] = env
    print(json.dumps({
            "mcpServers": {
                mcp.name: mcp_config
            }
        }, indent=2)
    )

def _write_json_atomic(path: str, data) -> None:
    blob = json.dumps(data, indent=2)
    directory = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".mcpcfg.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        if os.path.exists(path) and os.path.getsize(path) > 0:
            try:
                shutil.copy2(path, path + ".ida-pro-mcp.bak")
            except OSError:
                pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

def install_mcp_servers(*, uninstall=False, quiet=False, env=None):
    
    
    
    
    base_env = dict(env or {})
    if sys.platform == "win32":
        configs = {
            "Cline": (os.path.join(os.getenv("APPDATA", ""), "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings"), "cline_mcp_settings.json"),
            "Roo Code": (os.path.join(os.getenv("APPDATA", ""), "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings"), "mcp_settings.json"),
            "Kilo Code": (os.path.join(os.getenv("APPDATA", ""), "Code", "User", "globalStorage", "kilocode.kilo-code", "settings"), "mcp_settings.json"),
            "Claude": (os.path.join(os.getenv("APPDATA", ""), "Claude"), "claude_desktop_config.json"),
            "Cursor": (os.path.join(os.path.expanduser("~"), ".cursor"), "mcp.json"),
            "Windsurf": (os.path.join(os.path.expanduser("~"), ".codeium", "windsurf"), "mcp_config.json"),
            "Claude Code": (os.path.join(os.path.expanduser("~")), ".claude.json"),
            "LM Studio": (os.path.join(os.path.expanduser("~"), ".lmstudio"), "mcp.json"),
        }
    elif sys.platform == "darwin":
        configs = {
            "Cline": (os.path.join(os.path.expanduser("~"), "Library", "Application Support", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings"), "cline_mcp_settings.json"),
            "Roo Code": (os.path.join(os.path.expanduser("~"), "Library", "Application Support", "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings"), "mcp_settings.json"),
            "Kilo Code": (os.path.join(os.path.expanduser("~"), "Library", "Application Support", "Code", "User", "globalStorage", "kilocode.kilo-code", "settings"), "mcp_settings.json"),
            "Claude": (os.path.join(os.path.expanduser("~"), "Library", "Application Support", "Claude"), "claude_desktop_config.json"),
            "Cursor": (os.path.join(os.path.expanduser("~"), ".cursor"), "mcp.json"),
            "Windsurf": (os.path.join(os.path.expanduser("~"), ".codeium", "windsurf"), "mcp_config.json"),
            "Claude Code": (os.path.join(os.path.expanduser("~")), ".claude.json"),
            "LM Studio": (os.path.join(os.path.expanduser("~"), ".lmstudio"), "mcp.json"),
        }
    elif sys.platform == "linux":
        configs = {
            "Cline": (os.path.join(os.path.expanduser("~"), ".config", "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings"), "cline_mcp_settings.json"),
            "Roo Code": (os.path.join(os.path.expanduser("~"), ".config", "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings"), "mcp_settings.json"),
            "Kilo Code": (os.path.join(os.path.expanduser("~"), ".config", "Code", "User", "globalStorage", "kilocode.kilo-code", "settings"), "mcp_settings.json"),
            
            "Cursor": (os.path.join(os.path.expanduser("~"), ".cursor"), "mcp.json"),
            "Windsurf": (os.path.join(os.path.expanduser("~"), ".codeium", "windsurf"), "mcp_config.json"),
            "Claude Code": (os.path.join(os.path.expanduser("~")), ".claude.json"),
            "LM Studio": (os.path.join(os.path.expanduser("~"), ".lmstudio"), "mcp.json"),
        }
    else:
        print(f"Unsupported platform: {sys.platform}")
        return

    installed = 0
    for name, (config_dir, config_file) in configs.items():
        config_path = os.path.join(config_dir, config_file)
        if not os.path.exists(config_dir):
            action = "uninstall" if uninstall else "installation"
            if not quiet:
                print(f"Skipping {name} {action}\n  Config: {config_path} (not found)")
            continue
        if not os.path.exists(config_path):
            config = {}
        else:
            with open(config_path, "r", encoding="utf-8") as f:
                data = f.read().strip()
                if len(data) == 0:
                    config = {}
                else:
                    try:
                        config = json.loads(data)
                    except json.decoder.JSONDecodeError:
                        if not quiet:
                            print(f"Skipping {name} uninstall\n  Config: {config_path} (invalid JSON)")
                        continue
        if "mcpServers" not in config:
            config["mcpServers"] = {}
        mcp_servers = config["mcpServers"]
        
        old_name = "github.com/mrexodia/ida-pro-mcp"
        if old_name in mcp_servers:
            mcp_servers[mcp.name] = mcp_servers[old_name]
            del mcp_servers[old_name]
        if uninstall:
            if mcp.name not in mcp_servers:
                if not quiet:
                    print(f"Skipping {name} uninstall\n  Config: {config_path} (not installed)")
                continue
            del mcp_servers[mcp.name]
        else:
            
            
            client_env = dict(base_env)
            if mcp.name in mcp_servers:
                for key, value in mcp_servers[mcp.name].get("env", {}).items():
                    client_env[key] = value
            if copy_python_env(client_env):
                print(f"[WARNING] Custom Python environment variables detected")
            mcp_servers[mcp.name] = {
                "command": get_python_executable(),
                "args": [
                    __file__,
                ],
                "timeout": 1800,
                "disabled": False,
                "autoApprove": MCP_FUNCTIONS,
                "alwaysAllow": MCP_FUNCTIONS,
            }
            if client_env:
                mcp_servers[mcp.name]["env"] = client_env
        try:
            _write_json_atomic(config_path, config)
        except Exception as e:
            print(f"[ERROR] Failed to update {name} config, left unchanged\n  Config: {config_path}\n  {e}")
            continue
        if not quiet:
            action = "Uninstalled" if uninstall else "Installed"
            print(f"{action} {name} MCP server (restart required)\n  Config: {config_path}")
        installed += 1
    if not uninstall and installed == 0:
        print("No MCP servers installed. For unsupported MCP clients, use the following config:\n")
        print_mcp_config()

def install_ida_plugin(*, uninstall: bool = False, quiet: bool = False):
    if sys.platform == "win32":
        
        
        appdata = os.getenv("APPDATA")
        if not appdata:
            print("APPDATA is not set; cannot locate the IDA user directory.")
            sys.exit(1)
        ida_folder = os.path.join(appdata, "Hex-Rays", "IDA Pro")
    else:
        ida_folder = os.path.join(os.path.expanduser("~"), ".idapro")
    free_licenses = glob(os.path.join(ida_folder, "idafree_*.hexlic"))
    if len(free_licenses) > 0:
        print(f"IDA Free does not support plugins and cannot be used. Purchase and install IDA Pro instead.")
        sys.exit(1)
    ida_plugin_folder = os.path.join(ida_folder, "plugins")
    plugin_destination = os.path.join(ida_plugin_folder, "mcp-plugin.py")
    if uninstall:
        if not os.path.exists(plugin_destination):
            print(f"Skipping IDA plugin uninstall\n  Path: {plugin_destination} (not found)")
            return
        os.remove(plugin_destination)
        if not quiet:
            print(f"Uninstalled IDA plugin\n  Path: {plugin_destination}")
    else:
        
        if not os.path.exists(ida_plugin_folder):
            os.makedirs(ida_plugin_folder)

        
        realpath = os.path.realpath(plugin_destination)
        if realpath == IDA_PLUGIN_PY:
            if not quiet:
                print(f"Skipping IDA plugin installation (symlink up to date)\n  Plugin: {realpath}")
        else:
            
            if os.path.lexists(plugin_destination):
                os.remove(plugin_destination)

            
            try:
                os.symlink(IDA_PLUGIN_PY, plugin_destination)
            except OSError:
                shutil.copy(IDA_PLUGIN_PY, plugin_destination)

            if not quiet:
                print(f"Installed IDA Pro plugin (IDA restart required)\n  Plugin: {plugin_destination}")

def main():
    global default_instance_id, forced_endpoint
    parser = argparse.ArgumentParser(description="IDA Pro MCP Server")
    parser.add_argument("--install", action="store_true", help="Install the MCP Server and IDA plugin")
    parser.add_argument("--uninstall", action="store_true", help="Uninstall the MCP Server and IDA plugin")
    parser.add_argument("--generate-docs", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--install-plugin", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--transport", type=str, default="stdio", help="MCP transport protocol to use (stdio or http://127.0.0.1:8744)")
    parser.add_argument("--ida-rpc", type=str, default=None, help="(Deprecated, single-instance fallback) Force a fixed IDA RPC endpoint, e.g. http://127.0.0.1:13337")
    parser.add_argument("--instance-id", type=str, default=None, help="Default IDA instance id to route to when a tool call omits instance_id")
    parser.add_argument("--registry-path", type=str, default=None, help="Override the multi-instance registry file path")
    parser.add_argument("--unsafe", action="store_true", help="Enable unsafe functions (DANGEROUS)")
    parser.add_argument("--config", action="store_true", help="Generate MCP config JSON")
    args = parser.parse_args()

    if args.install and args.uninstall:
        print("Cannot install and uninstall at the same time")
        return

    
    
    if GENERATION_ERROR:
        print(f"[ida-pro-mcp] TOOL GENERATION FAILED: {GENERATION_ERROR}", file=sys.stderr, flush=True)
        print(f"[ida-pro-mcp] No IDA tools are available; only check_connection/list_instances/"
              f"set_default_instance are exposed.", file=sys.stderr, flush=True)
    if visitor.skipped:
        print(f"[ida-pro-mcp] {len(visitor.skipped)} tool(s) skipped:", file=sys.stderr, flush=True)
        for name, lineno, reason in visitor.skipped:
            print(f"[ida-pro-mcp]   {name} ({IDA_PLUGIN_PY}:{lineno}): {reason}", file=sys.stderr, flush=True)

    if args.install:
        install_ida_plugin()
        install_mcp_servers()
        return

    if args.uninstall:
        install_ida_plugin(uninstall=True)
        install_mcp_servers(uninstall=True)
        return

    
    if args.generate_docs:
        generate_readme()
        return

    
    if args.install_plugin:
        install_ida_plugin(quiet=True)

    if args.config:
        print_mcp_config()
        return

    if args.registry_path:
        os.environ["IDA_PRO_MCP_REGISTRY"] = args.registry_path

    
    if args.ida_rpc:
        ida_rpc = urlparse(args.ida_rpc)
        if ida_rpc.hostname is None or ida_rpc.port is None:
            raise Exception(f"Invalid IDA RPC server: {args.ida_rpc}")
        forced_endpoint = (ida_rpc.hostname, ida_rpc.port)

    if args.instance_id:
        default_instance_id = args.instance_id

    
    if args.unsafe:
        print("[ida-pro-mcp] --unsafe has no effect: the unsafe/safe split is disabled in this "
              "build and every tool is already exposed.", file=sys.stderr, flush=True)

    try:
        if args.transport == "stdio":
            mcp.run(transport="stdio")
        else:
            url = urlparse(args.transport)
            if url.hostname is None or url.port is None:
                raise Exception(f"Invalid transport URL: {args.transport}")
            
            
            
            
            
            if url.hostname not in ("127.0.0.1", "localhost", "::1"):
                print(f"[ida-pro-mcp] WARNING: --transport binds {url.hostname}:{url.port} with NO "
                      f"authentication. Every IDA tool, including execute_python, becomes reachable "
                      f"by anyone who can reach that address. Use 127.0.0.1 unless you understand this.",
                      file=sys.stderr, flush=True)
            mcp.settings.host = url.hostname
            mcp.settings.port = url.port
            
            print(f"MCP Server availabile at http://{mcp.settings.host}:{mcp.settings.port}/sse")
            mcp.settings.log_level = "INFO"
            mcp.run(transport="sse")
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
