import hashlib
import json
import posixpath
import re
import sys
import tarfile
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

DIGEST = r"[0-9a-f]{64}"
REPO = r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}/[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}"
DATA = (
    rf"data/(?:repositories\.json|hashes/[0-9a-f]{{2}}\.json|manifests/{DIGEST}\.json|"
    rf"checksums/{DIGEST}/SHA256SUMS|gguf/{DIGEST}/(?:index\.json|{DIGEST}/(?:manifest\.json|SHA256SUMS))|"
    r"v1/observations/\d{4}-\d{2}-\d{2}/[0-9a-f-]{36}\.json)"
)
PAGE = rf"(?:en/)?(?:about\.html|index\.html|models/{REPO}/(?:[0-9a-f]{{40}}/)?index\.html)"
FIXED = {".nojekyll", "CNAME", "assets/archive.css", "assets/archive.js",
         ".github/workflows/artifact-review.yml", ".github/verify-artifact.py"}
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'"
OBSERVATIONS = "data/v1/observations/"
MANIFESTS = "data/manifests/"
DOWNLOADS = ("data/checksums/", "data/gguf/")


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Page(HTMLParser):
    def __init__(self, path, files):
        super().__init__(convert_charrefs=True)
        self.path = path
        self.files = files
        self.policy = False

    def handle_starttag(self, tag, pairs):
        attrs = dict(pairs)
        require(not any(key.startswith("on") or key in {"style", "srcdoc"} for key in attrs), self.path)
        require(tag not in {"base", "iframe", "object", "embed", "svg", "img", "video", "audio"}, self.path)
        if tag == "meta":
            directive = attrs.get("http-equiv", "").lower()
            if directive:
                require(directive == "content-security-policy" and attrs.get("content") == CSP, self.path)
                self.policy = True
        if tag == "script":
            require(self.policy and "src" in attrs, self.path)
        if tag == "form":
            require(attrs.get("method") == "get" and attrs.get("action") == "./index.html", self.path)
        for key in ("href", "src", "action"):
            if key not in attrs:
                continue
            target = urlsplit(attrs[key])
            if target.scheme or target.netloc:
                require(key == "href" and tag == "a" and target.scheme == "https"
                        and target.netloc == "huggingface.co", self.path)
            else:
                path = posixpath.normpath(posixpath.join(posixpath.dirname(self.path), target.path))
                require(path in self.files, self.path)
                if tag == "script":
                    require(path == "assets/archive.js", self.path)


def checksum_bytes(manifest):
    lines = []
    for file in manifest["files"]:
        path = file["path"]
        unsafe = re.search(r"[\x00-\x1f\x7f\\:]", path) or set(path.split("/")) & {"", ".", ".."}
        if not file["digests"] or unsafe:
            continue
        digest = file["digests"][0]["digest"]
        require(re.fullmatch(DIGEST, digest), "invalid SHA-256")
        lines.append(f"{digest}  {path}\n")
    return "".join(lines).encode()


def read_files(archive):
    files = {}
    size = 0
    with tarfile.open(archive, "r:gz") as bundle:
        for entry in bundle:
            if entry.isdir():
                continue
            root, separator, path = entry.name.partition("/")
            require(root and separator and entry.isfile(), "unexpected archive entry")
            require(path in FIXED or re.fullmatch(PAGE, path) or re.fullmatch(DATA, path), path)
            require(path not in files, "duplicate file")
            size += entry.size
            require(len(files) < 10_002 and size <= 25 * 1024 * 1024 + 65_536, "artifact size")
            with bundle.extractfile(entry) as stream:
                files[path] = stream.read()
    return files


def archive_index(files):
    observations = {}
    for path, body in files.items():
        if path.startswith(OBSERVATIONS):
            record = json.loads(body)
            event_id = record["event"]["event_id"]
            require(event_id not in observations, "duplicate observation: " + path)
            observations[event_id] = record

    invalidated = set()
    for record in observations.values():
        if record["result"] != "invalidated":
            continue
        event = record["event"]
        amendment = event["amendment"]
        digest = amendment["affected_digest"]
        prior = observations[amendment["target_event_id"]]
        target = prior["event"]
        require(event["result"] == "invalidated" and event["manifest_digest"] is None
                and re.fullmatch(DIGEST, digest) and prior["seq"] < record["seq"]
                and "amendment" not in target and target["manifest_digest"] == digest
                and (target["repo_id"], target["revision"]) == (event["repo_id"], event["revision"])
                and f"{MANIFESTS}{digest}.json" in files, "invalid archive amendment")
        invalidated.add(digest)

    active = {
        record["event"]["manifest_digest"]
        for record in observations.values()
        if record["result"] == "published" and record["event"]["manifest_digest"]
    } - invalidated
    return active, invalidated


def review_downloads_and_search(files, active):
    expected = defaultdict(Counter)
    for digest in active:
        manifest = json.loads(files[f"{MANIFESTS}{digest}.json"])
        for file in manifest["files"]:
            if file["digests"]:
                checksum = file["digests"][0]["digest"]
                require(re.fullmatch(DIGEST, checksum), "invalid SHA-256")
                path = f"data/hashes/{checksum[:2]}.json"
                expected[path][(manifest["repo_id"], manifest["revision"], checksum, file["path"])] += 1

    for path, body in files.items():
        if path.startswith(DOWNLOADS):
            require(path.split("/")[2] in active, "download for inactive manifest: " + path)
        elif path.startswith("data/hashes/"):
            entries = json.loads(body)
            require(isinstance(entries, list) and entries, "invalid search index: " + path)
            for entry in entries:
                require(set(entry) == {"repo", "commit", "digest", "path"}, "invalid search entry: " + path)
            actual = Counter((entry["repo"], entry["commit"], entry["digest"], entry["path"]) for entry in entries)
            require(actual == expected.pop(path, None), "search entries differ from active manifests: " + path)
    require(not expected, "missing search index files")


def review_history(previous, files, invalidated):
    for path, body in previous.items():
        if path.startswith((MANIFESTS, OBSERVATIONS)):
            require(files.get(path) == body, "published record removed or changed: " + path)
        elif path.startswith(DOWNLOADS):
            digest = path.split("/")[2]
            if digest in invalidated:
                continue
            if path.endswith("/index.json"):
                require(path in files, "published GGUF index removed: " + path)
            else:
                require(files.get(path) == body, "published download removed or changed: " + path)
        elif path.startswith(("models/", "en/models/")):
            require(path in files, "published model page removed: " + path)


def review(archive, output, previous):
    files = read_files(archive)
    require(files.get("CNAME") in {b"modelhash.onemunanoyo.org", b"modelhash.onemunanoyo.org\n"}, "unexpected CNAME")
    require(files.get(".nojekyll") == b"", "unexpected .nojekyll")
    require({"index.html", "en/index.html", "assets/archive.js", "assets/archive.css"} <= files.keys(), "missing homepage")
    for path, body in files.items():
        if path.endswith(".html"):
            html = Page(path, files)
            html.feed(body.decode())
            html.close()
            require(html.policy, path)
        elif path.startswith(MANIFESTS) or path.endswith("/manifest.json"):
            manifest = json.loads(body)
            digest = PurePosixPath(path).name.removesuffix(".json")
            if digest == "manifest":
                digest = PurePosixPath(path).parent.name
            require(hashlib.sha256(body).hexdigest() == digest, path)
            require(manifest["provider"] == "huggingface", path)
        elif path.endswith("/SHA256SUMS"):
            if path.startswith("data/checksums/"):
                digest = PurePosixPath(path).parent.name
                manifest_path = f"data/manifests/{digest}.json"
            else:
                manifest_path = posixpath.join(posixpath.dirname(path), "manifest.json")
            require(body and body == checksum_bytes(json.loads(files[manifest_path])), path)
        elif path.startswith(OBSERVATIONS):
            require(json.loads(body)["event"]["evidence"] == [], path)

    active, invalidated = archive_index(files)
    review_downloads_and_search(files, active)
    review_history(read_files(previous), files, invalidated)
    for path, body in files.items():
        destination = output / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(body)
    print(f"Verified {len(files)} static and release configuration files")


if __name__ == "__main__":
    review(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
