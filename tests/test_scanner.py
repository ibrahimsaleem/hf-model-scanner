import collections
import io
import json
import os
import pickle
import struct
import zipfile

from hf_model_scanner import scan_dir
from hf_model_scanner.cli import main


class Custom:
    pass


class Evil:
    """Synthetic payload: building the bytes does NOT run it; only unpickling would."""
    def __init__(self, cmd):
        self.cmd = cmd

    def __reduce__(self):
        return (os.system, (self.cmd,))


def st_file(path, tensors, header_override=None):
    off, hdr, blob = 0, {}, b""
    for name, (shape, dtype, nbytes) in tensors.items():
        hdr[name] = {"dtype": dtype, "shape": shape, "data_offsets": [off, off + nbytes]}
        blob += b"\0" * nbytes
        off += nbytes
    raw = json.dumps(header_override or hdr).encode()
    with open(path, "wb") as fh:
        fh.write(struct.pack("<Q", len(raw)) + raw + blob)


def codes(rep):
    return {f.code for f in rep.findings}


def test_benign_model_is_clean(tmp_path):
    st_file(tmp_path / "model.safetensors", {"w": ([2, 2], "F32", 16)})
    (tmp_path / "config.json").write_text(json.dumps({"model_type": "bert"}))
    rep = scan_dir(str(tmp_path))
    assert rep.verdict == "NO FINDINGS" and rep.score == 0


def test_malicious_pickle_flagged_critical_and_never_executed(tmp_path):
    sentinel = tmp_path / "pwned.txt"
    (tmp_path / "pytorch_model.bin").write_bytes(pickle.dumps(Evil(f"touch {sentinel}"), protocol=4))
    rep = scan_dir(str(tmp_path))
    assert "pickle-dangerous-global" in codes(rep)
    assert rep.verdict == "DANGEROUS"
    assert not sentinel.exists(), "scanner must never execute model code"


def test_torch_zip_with_embedded_malicious_pickle(tmp_path):
    with zipfile.ZipFile(tmp_path / "model.pt", "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps(Evil("id"), protocol=2))
    assert "pickle-dangerous-global" in codes(scan_dir(str(tmp_path)))


def test_plain_tensor_pickle_has_no_dangerous_finding(tmp_path):
    (tmp_path / "pytorch_model.bin").write_bytes(pickle.dumps(collections.OrderedDict(a=1), protocol=2))
    rep = scan_dir(str(tmp_path))
    assert rep.verdict in ("REVIEW", "NO FINDINGS")
    assert "pickle-dangerous-global" not in codes(rep)
    assert "pickle-only" in codes(rep)


def test_unknown_global_is_high(tmp_path):
    (tmp_path / "x.pkl").write_bytes(pickle.dumps(Custom(), protocol=4))
    assert "pickle-unknown-global" in codes(scan_dir(str(tmp_path)))


def test_safetensors_truncated_and_bad_offsets(tmp_path):
    (tmp_path / "a.safetensors").write_bytes(b"\x01\x02")
    st_file(tmp_path / "b.safetensors", {"w": ([2], "F32", 8)},
            header_override={"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 9999]}})
    c = codes(scan_dir(str(tmp_path)))
    assert {"st-truncated", "st-offset-out-of-range"} <= c


def test_safetensors_overlap_and_size_mismatch(tmp_path):
    hdr = {"a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
           "b": {"dtype": "F32", "shape": [2], "data_offsets": [4, 12]}}
    st_file(tmp_path / "m.safetensors", {"x": ([3], "F32", 12)}, header_override=hdr)
    assert "st-overlap" in codes(scan_dir(str(tmp_path)))
    hdr2 = {"a": {"dtype": "F32", "shape": [4], "data_offsets": [0, 8]}}
    st_file(tmp_path / "m.safetensors", {"x": ([2], "F32", 8)}, header_override=hdr2)
    assert "st-size-mismatch" in codes(scan_dir(str(tmp_path)))


def test_config_and_tokenizer_and_files(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({"auto_map": {"AutoModel": "modeling_x.X"}, "trust_remote_code": True}))
    (tmp_path / "tokenizer_config.json").write_text(json.dumps({"chat_template": "{{ ''.__class__.__mro__ }}"}))
    (tmp_path / "setup.sh").write_text("echo hi")
    (tmp_path / "modeling_x.py").write_text("x=1")
    c = codes(scan_dir(str(tmp_path)))
    assert {"trust-remote-code", "auto-map-custom-code", "chat-template-gadget", "executable-file", "python-file"} <= c


def test_cli_exit_code_and_reports(tmp_path):
    (tmp_path / "m").mkdir()
    (tmp_path / "m" / "pytorch_model.bin").write_bytes(pickle.dumps(Evil("id"), protocol=4))
    out = tmp_path / "out"
    assert main([str(tmp_path / "m"), "--out", str(out), "--fail-on", "critical"]) == 1
    assert (out / "m.json").exists() and (out / "m.html").exists()
