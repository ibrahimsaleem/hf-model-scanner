import json
import os
import struct
from dataclasses import dataclass, field, asdict

from .pickle_scan import scan_pickle_file

SEVERITY_WEIGHT = {"critical": 100, "high": 40, "medium": 15, "low": 4, "info": 0}
PICKLE_EXT = (".bin", ".pt", ".pth", ".pkl", ".pickle", ".ckpt")
EXEC_EXT = (".exe", ".dll", ".so", ".dylib", ".sh", ".bat", ".ps1", ".cmd", ".jar", ".msi", ".scr")
CODE_EXT = (".py",)
MAX_SAFETENSORS_HEADER = 100 * 1024 * 1024
DTYPE_BYTES = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4, "I16": 2, "I8": 1, "U8": 1, "BOOL": 1,
               "U16": 2, "U32": 4, "U64": 8, "F8_E4M3": 1, "F8_E5M2": 1}


@dataclass
class Finding:
    severity: str
    code: str
    file: str
    message: str


@dataclass
class Report:
    target: str
    findings: list = field(default_factory=list)
    files: list = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in self.findings))

    @property
    def verdict(self) -> str:
        sevs = {f.severity for f in self.findings}
        if "critical" in sevs:
            return "DANGEROUS"
        if "high" in sevs:
            return "SUSPICIOUS"
        if sevs & {"medium", "low"}:
            return "REVIEW"
        return "NO FINDINGS"

    def to_dict(self):
        return {"target": self.target, "score": self.score, "verdict": self.verdict,
                "files": self.files, "findings": [asdict(f) for f in self.findings]}


def check_safetensors(path: str, label: str):
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        raw = fh.read(8)
        if len(raw) < 8:
            yield Finding("high", "st-truncated", label, "file shorter than the 8-byte header length")
            return
        (hlen,) = struct.unpack("<Q", raw)
        if hlen > MAX_SAFETENSORS_HEADER or hlen + 8 > size:
            yield Finding("high", "st-bad-header-length", label, f"header length {hlen} is impossible for a {size}-byte file")
            return
        try:
            header = json.loads(fh.read(hlen))
        except Exception as exc:
            yield Finding("high", "st-bad-header-json", label, f"header is not valid JSON ({type(exc).__name__})")
            return
    data_size = size - 8 - hlen
    spans = []
    for name, meta in header.items():
        if name == "__metadata__":
            continue
        try:
            start, end = meta["data_offsets"]
            n = 1
            for d in meta["shape"]:
                n *= d
            expect = n * DTYPE_BYTES[meta["dtype"]]
        except Exception:
            yield Finding("high", "st-bad-tensor-entry", label, f"tensor entry {name!r} is malformed")
            continue
        if not (0 <= start <= end <= data_size):
            yield Finding("high", "st-offset-out-of-range", label, f"tensor {name!r} offsets {start}-{end} exceed data size {data_size}")
        elif end - start != expect:
            yield Finding("medium", "st-size-mismatch", label, f"tensor {name!r} spans {end - start} bytes but shape/dtype need {expect}")
        spans.append((start, end))
    spans.sort()
    for (a0, a1), (b0, b1) in zip(spans, spans[1:]):
        if b0 < a1:
            yield Finding("high", "st-overlap", label, "tensor data ranges overlap")
            break


def check_config(path: str, label: str):
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception:
        yield Finding("low", "config-unparseable", label, "config.json is not valid JSON")
        return
    if cfg.get("trust_remote_code"):
        yield Finding("high", "trust-remote-code", label, "config sets trust_remote_code=true")
    auto_map = cfg.get("auto_map")
    if isinstance(auto_map, dict) and auto_map:
        refs = sorted({v if isinstance(v, str) else json.dumps(v) for v in auto_map.values()})
        yield Finding("high", "auto-map-custom-code", label,
                      f"auto_map points loaders at repo code ({', '.join(refs)[:120]}): loading runs that code with trust_remote_code")


def check_tokenizer_config(path: str, label: str):
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except Exception:
        return
    tpl = cfg.get("chat_template")
    if isinstance(tpl, str):
        for needle in ("__class__", "__globals__", "__subclasses__", "import ", "os.", "popen", "subprocess"):
            if needle in tpl:
                yield Finding("high", "chat-template-gadget", label, f"chat_template contains {needle!r}, a Jinja sandbox-escape pattern")
                break
        if len(tpl) > 20000:
            yield Finding("low", "chat-template-huge", label, f"chat_template is {len(tpl)} chars, unusually large")


def scan_dir(root: str, target: str | None = None) -> Report:
    rep = Report(target or root)
    for dirpath, _dirs, names in os.walk(root):
        for name in sorted(names):
            full = os.path.join(dirpath, name)
            label = os.path.relpath(full, root)
            low = name.lower()
            rep.files.append({"path": label, "bytes": os.path.getsize(full)})
            if low.endswith(PICKLE_EXT):
                for sev, code, msg in scan_pickle_file(full, label):
                    rep.findings.append(Finding(sev, code, label, msg))
                rep.findings.append(Finding("info", "pickle-format", label,
                                            "weights stored as pickle; prefer safetensors"))
            elif low.endswith(".safetensors"):
                rep.findings.extend(check_safetensors(full, label))
            elif low.endswith(EXEC_EXT):
                rep.findings.append(Finding("high", "executable-file", label, "executable or script file shipped in a model repo"))
            elif low.endswith(CODE_EXT):
                rep.findings.append(Finding("medium", "python-file", label, "python file in repo; runs if loaded with trust_remote_code"))
            elif low == "config.json":
                rep.findings.extend(check_config(full, label))
            elif low == "tokenizer_config.json":
                rep.findings.extend(check_tokenizer_config(full, label))
    names = [f["path"] for f in rep.files]
    has_st = any(n.endswith(".safetensors") for n in names)
    has_pk = any(n.lower().endswith(PICKLE_EXT) for n in names)
    if has_pk and not has_st:
        rep.findings.append(Finding("medium", "pickle-only", "(repo)", "weights ship only as pickle, no safetensors alternative"))
    rep.findings = [f for f in rep.findings if f.severity != "info"] + [f for f in rep.findings if f.severity == "info"]
    return rep
