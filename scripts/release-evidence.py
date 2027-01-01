#!/usr/bin/env python3
"""Bounded, tracked release benchmark evidence and exact archive-link checks.

The package builder calls collect_evidence only on its exact git-archive
staging tree. The verifier independently validates the extracted, hashed
archive members. No untracked checkout, external fetch, or link traversal.
"""
import json
import posixpath
from pathlib import PurePosixPath
import re
import stat
from urllib.parse import unquote, urlsplit

EVIDENCE_PREFIX = "docs/benchmarks/"
EVIDENCE_NAME = re.compile(r"docs/benchmarks/[a-z0-9-]{1,80}\.(?:md|json)")
MAX_EVIDENCE_MEMBER = 2 * 1024 * 1024
MAX_EVIDENCE_TOTAL = 16 * 1024 * 1024
INLINE_LINK = re.compile(r"\]\(\s*(?:<([^>\n]+)>|([^\s)\n]+))")
REFERENCE_LINK = re.compile(r"^ {0,3}\[[^\]\n]+\]:\s*(?:<([^>\n]+)>|([^\s\n]+))", re.MULTILINE)
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def allowed_evidence_name(name):
    return EVIDENCE_NAME.fullmatch(name) is not None


def collect_evidence(stage):
    """Return only exact flat .md/.json files from committed archive staging."""
    directory = stage / "docs" / "benchmarks"
    if not directory.exists() and not directory.is_symlink():
        return ()
    require(stat.S_ISDIR(directory.lstat().st_mode), "invalid benchmark evidence directory")
    names, total = [], 0
    for path in sorted(directory.iterdir()):
        if path.suffix not in (".md", ".json"):
            continue
        name = path.relative_to(stage).as_posix()
        st = path.lstat()
        require(allowed_evidence_name(name) and stat.S_ISREG(st.st_mode),
                f"invalid benchmark evidence member: {name}")
        require(st.st_size <= MAX_EVIDENCE_MEMBER, f"oversized benchmark evidence member: {name}")
        total += st.st_size
        require(total <= MAX_EVIDENCE_TOTAL, "oversized aggregate benchmark evidence")
        names.append(name)
    return tuple(names)


def json_pairs(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate key in benchmark JSON evidence")
        value[key] = item
    return value


def reject_nonfinite(_):
    raise ValueError("nonfinite number in benchmark JSON evidence")


def markdown_targets(text):
    # Ignore fenced example code, not real Markdown inline/reference links.
    # This intentionally has no URL fetch and no HTML interpretation.
    clean, fence = [], None
    for line in text.splitlines():
        marker = FENCE.match(line)
        if fence is None:
            if marker:
                fence = marker.group(1)
            else:
                clean.append(line)
        elif marker and marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(fence) and not marker.group(2).strip():
            fence = None
    content = "\n".join(clean)
    for pattern in (INLINE_LINK, REFERENCE_LINK):
        for match in pattern.finditer(content):
            yield match.group(1) or match.group(2)


def evidence_link_target(source, destination):
    # URL fragments/queries are not archive members; absolute/external links
    # are intentionally not dereferenced. Local evidence names are strict.
    parts = urlsplit(destination)
    if parts.scheme or parts.netloc or not parts.path or parts.path.startswith("/"):
        return None
    raw = unquote(parts.path, errors="strict")
    parent = PurePosixPath(source).parent.as_posix()
    target = posixpath.normpath(posixpath.join(parent, raw))
    evidence_intent = target.startswith(EVIDENCE_PREFIX)
    explicit_benchmark = "benchmarks" in PurePosixPath(raw).parts
    from_evidence = allowed_evidence_name(source) and source.endswith(".md")
    if target == EVIDENCE_PREFIX.rstrip("/"):
        # A directory reference is not a link to an individual evidence file.
        return None
    if evidence_intent:
        require(allowed_evidence_name(target), f"invalid benchmark evidence link in {source}: {target}")
        return target
    if explicit_benchmark:
        require(False, f"benchmark evidence link escapes evidence directory in {source}: {target}")
    if from_evidence and PurePosixPath(raw).suffix in (".md", ".json"):
        require(not target.startswith("../") and not PurePosixPath(target).is_absolute(),
                f"benchmark document link escapes archive in {source}: {target}")
        return target
    return None


def verify_evidence(files):
    """Check exact archive member bytes and evidence-link closure.

    All input paths/data come from the packager's tracked support set or the
    verifier's actual checksum-verified archive. No local filesystem fallback.
    """
    total = 0
    evidence = [name for name in files if name.startswith(EVIDENCE_PREFIX)]
    for name in sorted(evidence):
        require(allowed_evidence_name(name), f"invalid benchmark evidence member: {name}")
        data = files[name]
        require(len(data) <= MAX_EVIDENCE_MEMBER, f"oversized benchmark evidence member: {name}")
        total += len(data)
        require(total <= MAX_EVIDENCE_TOTAL, "oversized aggregate benchmark evidence")
        text = data.decode("utf-8", errors="strict")
        if name.endswith(".json"):
            value = json.loads(text, object_pairs_hook=json_pairs, parse_constant=reject_nonfinite)
            require(isinstance(value, (dict, list)), f"benchmark evidence JSON must be structured: {name}")
    links = set()
    for name, data in sorted(files.items()):
        if not name.endswith(".md"):
            continue
        # Release documentation lives in docs/ or root. Other support MD
        # such as upstream license notes is not evidence documentation.
        if "/" in name and not name.startswith("docs/"):
            continue
        for destination in markdown_targets(data.decode("utf-8", errors="strict")):
            target = evidence_link_target(name, destination)
            if target is not None:
                require(target in files, f"missing benchmark evidence link target in {name}: {target}")
                links.add((name, target))
    return {"evidence_members": len(evidence), "evidence_bytes": total, "verified_links": len(links)}
