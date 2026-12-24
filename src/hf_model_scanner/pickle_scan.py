"""Static pickle analysis. Reads opcodes with pickletools.genops; never unpickles."""
import io
import pickletools
import zipfile

# module -> names allowed (None = whole module allowed). Everything else that
# a pickle imports is reported.
SAFE_GLOBALS = {
    "collections": {"OrderedDict", "defaultdict"},
    "torch._utils": {"_rebuild_tensor_v2", "_rebuild_tensor", "_rebuild_parameter", "_rebuild_qtensor"},
    "torch": {"FloatStorage", "HalfStorage", "LongStorage", "IntStorage", "BoolStorage",
              "BFloat16Storage", "ByteStorage", "CharStorage", "ShortStorage", "DoubleStorage",
              "Size", "float32", "float16", "bfloat16", "int64", "int32", "bool", "uint8", "int8"},
    "torch.nn.parameter": {"Parameter"},
    "numpy": {"dtype", "ndarray"},
    "numpy.core.multiarray": {"_reconstruct", "scalar"},
    "numpy._core.multiarray": {"_reconstruct", "scalar"},
    "_codecs": {"encode"},
}

# Modules whose import from a pickle is a near-certain code-execution gadget.
DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "pty", "runpy",
    "importlib", "webbrowser", "ctypes", "multiprocessing", "requests", "urllib",
    "http", "ftplib", "smtplib", "pickle", "marshal", "code", "codeop", "commands",
    "asyncio", "platform", "tempfile", "pathlib", "glob", "builtins", "__builtin__",
}
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "input", "breakpoint"}
CALL_OPS = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}
GLOBAL_OPS = {"GLOBAL", "STACK_GLOBAL", "INST"}


def _imports(data: bytes):
    """Return (globals, ops_seen, error). STACK_GLOBAL resolves from the two preceding strings."""
    found, ops, strings = [], set(), []
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            ops.add(op.name)
            if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8"):
                strings.append(arg)
            elif op.name == "GLOBAL":
                mod, _, name = str(arg).partition(" ")
                found.append((mod, name))
            elif op.name == "INST":
                mod, _, name = str(arg).partition(" ")
                found.append((mod, name))
            elif op.name == "STACK_GLOBAL" and len(strings) >= 2:
                found.append((strings[-2], strings[-1]))
        return found, ops, None
    except Exception as exc:  # malformed or truncated stream
        return found, ops, f"{type(exc).__name__}: {exc}"


def classify_global(module: str, name: str) -> str:
    """'safe' | 'dangerous' | 'unknown'."""
    top = module.split(".")[0]
    if module in ("builtins", "__builtin__") and name not in DANGEROUS_BUILTINS:
        return "unknown"
    if module in DANGEROUS_MODULES or top in DANGEROUS_MODULES:
        return "dangerous"
    allowed = SAFE_GLOBALS.get(module)
    if allowed is not None and name in allowed:
        return "safe"
    return "unknown"


def scan_pickle_bytes(data: bytes, label: str):
    """Yield (severity, code, message) for one pickle stream."""
    found, ops, err = _imports(data)
    if err:
        yield ("medium", "pickle-malformed", f"{label}: opcode stream did not parse cleanly ({err})")
    for mod, name in dict.fromkeys(found):
        kind = classify_global(mod, name)
        if kind == "dangerous":
            yield ("critical", "pickle-dangerous-global", f"{label}: imports {mod}.{name}, a code-execution gadget")
        elif kind == "unknown":
            yield ("high", "pickle-unknown-global", f"{label}: imports {mod}.{name}, not on the allowlist of tensor-loading globals")
    if not found and ops & CALL_OPS - {"BUILD"}:
        yield ("low", "pickle-calls-without-globals", f"{label}: has call opcodes but no imports")


def scan_pickle_file(path: str, label: str):
    """A .bin/.pt/.pth may be a zip (torch) holding data.pkl, or a raw pickle."""
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head[:2] == b"PK":
        try:
            with zipfile.ZipFile(path) as zf:
                pkls = [n for n in zf.namelist() if n.endswith(".pkl")]
                if not pkls:
                    yield ("medium", "zip-no-pickle", f"{label}: zip archive with no .pkl entry")
                for n in pkls:
                    yield from scan_pickle_bytes(zf.read(n), f"{label}:{n}")
        except zipfile.BadZipFile:
            yield ("medium", "zip-bad", f"{label}: looks like a zip but is corrupt")
    else:
        with open(path, "rb") as fh:
            yield from scan_pickle_bytes(fh.read(), label)
