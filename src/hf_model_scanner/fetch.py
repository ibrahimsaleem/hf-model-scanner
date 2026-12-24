"""Download a public HF repo's files over plain HTTPS (no huggingface_hub needed)."""
import json
import os
import urllib.request

API = "https://huggingface.co/api/models/{repo}"
FILE = "https://huggingface.co/{repo}/resolve/main/{path}"
MAX_FILE_BYTES = 200 * 1024 * 1024


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "hf-model-scanner/0.1"})
    return urllib.request.urlopen(req, timeout=60)


def fetch_repo(repo: str, dest: str, max_bytes: int = MAX_FILE_BYTES):
    """Fetch every file up to max_bytes. Returns (fetched, skipped_large)."""
    with _get(API.format(repo=repo) + "?blobs=true") as r:
        info = json.load(r)
    fetched, skipped = [], []
    for s in info.get("siblings", []):
        path, size = s["rfilename"], s.get("size") or 0
        if size > max_bytes:
            skipped.append((path, size))
            continue
        out = os.path.join(dest, path)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with _get(FILE.format(repo=repo, path=path)) as r, open(out, "wb") as fh:
            while chunk := r.read(1 << 20):
                fh.write(chunk)
        fetched.append(path)
    return fetched, skipped
