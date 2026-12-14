import argparse
import base64
import hashlib
import json
import posixpath
import re
import subprocess
import tarfile
import tempfile
import zlib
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
PAGE = rf"(?:en/)?(?:about\.html|index\.html|record/index\.html|models/{REPO}/(?:[0-9a-f]{{40}}/)?index\.html)"
ASSET = re.compile(rf"assets/archive\.(?:({DIGEST})\.)?(css|js)")
FIXED = {".nojekyll", "CNAME", "assets/archive.css", "assets/archive.js",
         ".github/workflows/artifact-review.yml", ".github/verify-artifact.py"}
APPROVAL = ".github/release.json"
SIGNATURE = APPROVAL + ".sig"
RELEASE_CONFIG = {".nojekyll", "CNAME", ".github/workflows/artifact-review.yml", ".github/verify-artifact.py",
                  APPROVAL, SIGNATURE}
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'"
OBSERVATIONS = "data/v1/observations/"
MANIFESTS = "data/manifests/"
DOWNLOADS = ("data/checksums/", "data/gguf/")
RECORDS = (MANIFESTS, OBSERVATIONS, *DOWNLOADS)
PACKS = "data/packs/"
PACK_INDEX = PACKS + "index.json"
PACK = re.compile(rf"{PACKS}([0-9a-f])\.json")
HASH_SHARD = re.compile(r"data/hashes/[0-9a-f]{2}\.json")
GZIP_MAGIC = b"\x1f\x8b"
MAX_ASSET_BYTES = 25 * 1024 * 1024
MAX_JSON_BYTES = MAX_ASSET_BYTES
MAX_ARTIFACT_BYTES = 66 * 1024 * 1024
MAX_DECODED_BYTES = 256 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Page(HTMLParser):
    def __init__(self, path, files, allow_legacy):
        super().__init__(convert_charrefs=True)
        self.path = path
        self.files = files
        self.allow_legacy = allow_legacy
        self.policy = False
        self.assets = set()

    def handle_starttag(self, tag, pairs):
        attrs = dict(pairs)
        require(not any(key.startswith("on") or key in {"style", "srcdoc"} for key in attrs), self.path)
        require(tag not in {"base", "iframe", "object", "embed", "svg", "img", "video", "audio"}, self.path)
        if tag == "meta":
            directive = attrs.get("http-equiv", "").lower()
            if directive:
                require(directive == "content-security-policy" and attrs.get("content") == CSP, self.path)
                self.policy = True
        extension = {"script": "js", "link": "css"}.get(tag)
        if extension:
            require(self.policy and extension not in self.assets, self.path)
            attribute = "src" if tag == "script" else "href"
            require(attribute in attrs and (tag != "link" or attrs.get("rel") == "stylesheet"), self.path)
            target = urlsplit(attrs[attribute])
            path = posixpath.normpath(posixpath.join(posixpath.dirname(self.path), target.path))
            asset = ASSET.fullmatch(path)
            require(asset and asset[2] == extension and path in self.files and not target.fragment, self.path)
            digest = hashlib.sha256(self.files[path]).digest()
            require((asset[1] == digest.hex() and not target.query) or
                    (self.allow_legacy and not asset[1] and target.query == "v=" + digest.hex()), self.path)
            require(attrs.get("integrity") == "sha256-" + base64.b64encode(digest).decode(), self.path)
            self.assets.add(extension)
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
            require(path in FIXED or path in {APPROVAL, SIGNATURE} or ASSET.fullmatch(path) or re.fullmatch(PAGE, path)
                    or re.fullmatch(DATA, path) or path == PACK_INDEX or PACK.fullmatch(path), path)
            require(path not in files, "duplicate file")
            size += entry.size
            require(entry.size <= MAX_ASSET_BYTES, "asset size: " + path)
            require(len(files) < 10_006 and size <= MAX_ARTIFACT_BYTES, "artifact size")
            if path == APPROVAL:
                require(entry.size <= 2 * 1024 * 1024, "approval size")
            if path == SIGNATURE:
                require(entry.size <= 4096, "signature size")
            if path.startswith(PACKS):
                require(entry.size <= (4096 if path == PACK_INDEX else 25 * 1024 * 1024), "pack size")
            with bundle.extractfile(entry) as stream:
                files[path] = stream.read()
    return files


def strict_json(body):
    def object_pairs(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON key in record pack")
        return result

    return json.loads(body, object_pairs_hook=object_pairs)


def expand_gzip(files):
    decoded = {}
    encodings = defaultdict(set)
    total = 0
    for path, body in files.items():
        family = "packs" if PACK.fullmatch(path) else "hashes" if HASH_SHARD.fullmatch(path) else None
        compressed = body.startswith(GZIP_MAGIC)
        if family:
            encodings[family].add(compressed)
        if compressed:
            require(family and PACK_INDEX in files, "unexpected gzip file: " + path)
            limit = min(MAX_JSON_BYTES, MAX_DECODED_BYTES - total)
            inflater = zlib.decompressobj(wbits=31)
            body = inflater.decompress(body, limit + 1)
            require(len(body) <= limit and inflater.eof and not inflater.unused_data,
                    "invalid or oversized gzip JSON: " + path)
        total += len(body)
        require(total <= MAX_DECODED_BYTES, "decoded artifact size")
        decoded[path] = body
    require(all(len(group) == 1 for group in encodings.values()), "mixed encoding in a JSON file family")
    return decoded


def expand_packs(physical):
    if PACK_INDEX not in physical:
        require(not any(path.startswith(PACKS) for path in physical), "missing pack index")
        require(not {"record/index.html", "en/record/index.html"} & physical.keys(), "record page requires packs")
        return physical
    require({"record/index.html", "en/record/index.html"} <= physical.keys(), "missing record page")
    index = strict_json(physical[PACK_INDEX])
    require(set(index) == {"schema_version", "packs"} and type(index["schema_version"]) is int
            and index["schema_version"] == 1 and isinstance(index["packs"], dict), "invalid pack index")
    indexed = {PACKS + bucket + ".json": checksum for bucket, checksum in index["packs"].items()}
    require(set(indexed) == {path for path in physical if PACK.fullmatch(path)}, "pack index does not match files")

    files = dict(physical)
    packed_paths = {}
    repos = {}
    for path, checksum in indexed.items():
        require(hashlib.sha256(physical[path]).hexdigest() == checksum, "pack digest does not match: " + path)
        bucket = PACK.fullmatch(path)[1]
        pack = strict_json(physical[path])
        require(set(pack) == {"files", "repos"} and isinstance(pack["files"], dict) and isinstance(pack["repos"], dict)
                and pack["repos"], "invalid pack: " + path)
        for repo, metadata in pack["repos"].items():
            require(re.fullmatch(REPO, repo) and hashlib.sha256(repo.encode()).hexdigest()[0] == bucket
                    and repo not in repos, "invalid repository in pack: " + repo)
            repos[repo] = metadata
        for entry, body in pack["files"].items():
            require(entry.startswith(RECORDS) and re.fullmatch(DATA, entry) and entry not in files
                    and isinstance(body, str), "invalid or duplicate packed record: " + entry)
            files[entry] = body.encode()
            packed_paths[entry] = bucket

    verify_pack_routes(physical, files, packed_paths, repos)
    return files


def verify_pack_routes(physical, files, packed_paths, repos):
    manifests = {}
    histories = defaultdict(list)
    revisions = defaultdict(lambda: defaultdict(list))
    direct = defaultdict(set)

    for path in sorted(files):
        if path.startswith(MANIFESTS):
            manifest = json.loads(files[path])
            digest = PurePosixPath(path).stem
            manifests[digest] = manifest["repo_id"]
            revisions[manifest["repo_id"]][manifest["revision"]].append(digest)
    for path in files:
        if path.startswith(OBSERVATIONS):
            record = json.loads(files[path])
            event = record["event"]
            repo = event["repo_id"]
            require(path == f'{OBSERVATIONS}{event["observed_at"][:10]}/{event["event_id"]}.json',
                    "observation address does not match: " + path)
            histories[repo].append((record["seq"], [path, record["result"], event["observed_at"], event["revision"],
                                                     event["manifest_digest"], event.get("amendment", {}).get("affected_digest")]))
        elif path.startswith(RECORDS):
            repo = manifests[path.split("/")[2].removesuffix(".json")]
        else:
            continue
        if path in physical:
            direct[repo].add(path)
        else:
            require(packed_paths[path] == hashlib.sha256(repo.encode()).hexdigest()[0], "record in wrong pack: " + path)

    require(set(repos) == set(histories) and (set(revisions) | set(direct)) <= repos.keys(), "record repositories differ")
    require(json.loads(physical["data/repositories.json"]) == [{"repo": repo} for repo in sorted(repos)],
            "repository search differs from record packs")
    for repo, metadata in repos.items():
        history = [row for _, row in sorted(histories[repo], key=lambda item: item[0])]
        commits = {row[3] for row in history if row[3]}
        require(set(metadata) == {"history", "revisions", "direct"} and metadata["history"] == history
                and set(revisions[repo]) <= commits
                and metadata["revisions"] == {commit: revisions[repo].get(commit, []) for commit in commits}
                and len(metadata["direct"]) == len(direct[repo]) and set(metadata["direct"]) == direct[repo],
                "record routes differ from archive: " + repo)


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


def review_packed_gguf(files, active):
    for digest in active:
        source = json.loads(files[f"{MANIFESTS}{digest}.json"])
        base = f"data/gguf/{digest}/"
        gguf_files = {file["path"]: file for file in source["files"] if file["path"].lower().endswith(".gguf")}
        if not gguf_files:
            require(base + "index.json" not in files, "unexpected GGUF index: " + base)
            continue
        index = json.loads(files[base + "index.json"])
        require(index["schema_version"] == 1 and index["source_manifest_sha256"] == digest, "wrong GGUF source: " + base)
        for entry in index["variants"]:
            variant = entry["manifest_sha256"]
            require(re.fullmatch(DIGEST, variant), "invalid GGUF manifest address: " + base)
            prefix = base + variant + "/"
            manifest = json.loads(files[prefix + "manifest.json"])
            require(entry["file_count"] == len(manifest["files"]) > 0
                    and entry["inventory_status"] == manifest["inventory_status"]
                    and entry["coverage_status"] == manifest["coverage_status"], "wrong GGUF variant status: " + prefix)
            require({key: value for key, value in manifest.items() if key not in {"files", "coverage_status", "inventory_status"}}
                    == {key: value for key, value in source.items() if key not in {"files", "coverage_status", "inventory_status"}},
                    "wrong GGUF variant source: " + prefix)
            require(all(gguf_files.pop(file["path"], None) == file for file in manifest["files"]),
                    "wrong or repeated GGUF file: " + prefix)
            checksums = checksum_bytes(manifest)
            need_download = (manifest["inventory_status"] == manifest["coverage_status"] == "complete"
                             and checksums.count(b"\n") == len(manifest["files"]))
            require(entry["checksums_available"] is need_download and (prefix + "SHA256SUMS" in files) == need_download,
                    "GGUF checksum availability differs: " + prefix)
        require(not gguf_files, "GGUF index omits files: " + base)


def review_history(previous, files, invalidated):
    for path, body in previous.items():
        if path.startswith((MANIFESTS, OBSERVATIONS)) or ASSET.fullmatch(path):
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


def verify_approval(files, expected_base, signers):
    report = files.get(APPROVAL)
    signature = files.get(SIGNATURE)
    require(report and signature and signers.stat().st_size, "signed release approval required")
    with tempfile.TemporaryDirectory(prefix="modelhash-signature-") as directory:
        path = Path(directory, "release.sig")
        path.write_bytes(signature)
        subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "modelhash-pages",
             "-n", "modelhash-pages-release", "-s", str(path)],
            input=report, check=True,
        )
    approval = json.loads(report)
    require(re.fullmatch(r"[0-9a-f]{40}", expected_base) and approval["base_commit"] == expected_base,
            "approval belongs to a different base commit")
    inventory = [
        {"path": path, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        for path, body in sorted(files.items()) if path not in RELEASE_CONFIG
    ]
    encoded = json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
    require(inventory == approval["files"] and len(inventory) == approval["file_count"]
            and sum(file["bytes"] for file in inventory) == approval["total_bytes"]
            and hashlib.sha256(encoded).hexdigest() == approval["release_sha256"],
            "release differs from signed approval")


def review(archive, output, previous, expected_base=None, signers=None, site_only=False):
    files = read_files(archive)
    previous_files = read_files(previous)
    if expected_base is not None:
        verify_approval(files, expected_base, signers)
    decoded = expand_gzip(files)
    logical = expand_packs(decoded)
    previous_logical = expand_packs(expand_gzip(previous_files))
    require(PACK_INDEX not in previous_files or PACK_INDEX in files, "published record pages removed")
    allow_legacy = (not any((asset := ASSET.fullmatch(path)) and asset[1] for path in previous_files)
                    and all(previous_files.get(path) == body for path, body in files.items() if path.endswith(".html")))
    require(files.get("CNAME") in {b"modelhash.onemunanoyo.org", b"modelhash.onemunanoyo.org\n"}, "unexpected CNAME")
    require(files.get(".nojekyll") == b"", "unexpected .nojekyll")
    require({"index.html", "en/index.html"} <= files.keys(), "missing homepage")
    for path, body in logical.items():
        if path.endswith(".html"):
            html = Page(path, files, allow_legacy)
            html.feed(body.decode())
            html.close()
            require(html.policy and html.assets == {"js", "css"}, path)
        elif asset := ASSET.fullmatch(path):
            require(asset[1] == hashlib.sha256(body).hexdigest() if asset[1] else previous_files.get(path) == body, path)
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
            require(body and body == checksum_bytes(json.loads(logical[manifest_path])), path)
        elif path.startswith(OBSERVATIONS):
            require(json.loads(body)["event"]["evidence"] == [], path)

    active, invalidated = archive_index(logical)
    review_downloads_and_search(logical, active)
    if PACK_INDEX in files:
        review_packed_gguf(logical, active)
    review_history(previous_logical, logical, invalidated)
    review_history(previous_files, files, invalidated)
    # The pull request secret scan must see decoded JSON. The ZIP must carry the signed bytes.
    for path, body in (files if site_only else decoded).items():
        if site_only and path.startswith(".github/"):
            continue
        destination = output / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(body)
    print(f"Verified {len(files)} static and release configuration files")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("output", type=Path)
    parser.add_argument("previous")
    parser.add_argument("--base")
    parser.add_argument("--signers", type=Path)
    parser.add_argument("--site-only", action="store_true")
    args = parser.parse_args()
    if (args.base is None) != (args.signers is None):
        parser.error("--base and --signers are required together")
    if args.site_only and args.base is None:
        parser.error("--site-only requires a signed approval")
    review(args.archive, args.output, args.previous, args.base, args.signers, args.site_only)
