#!/usr/bin/env python3
"""Read published detector evidence without extracting archives or exposing reasons.

Inline parsing follows parse_threat_detection_results.cjs (the historical text,
Claude/Codex/Pi result envelopes and Gemini chunk protocol). This is collection
only: it never changes the workflow's own enforcement decision.
"""

import json
import re
import sys
import zipfile
import zlib
from datetime import datetime
from pathlib import Path, PurePosixPath

FIELDS = ("prompt_injection", "secret_leak", "malicious_patch")
PREFIX = "THREAT_DETECTION_RESULT:"
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024


def flags(value):
    if not isinstance(value, dict) or any(type(value.get(k)) is not bool for k in FIELDS):
        raise ValueError("Invalid verdict flags")
    return {k: value[k] for k in FIELDS}


def extract(text):
    """Extract one complete object, tracking braces inside strings and escapes."""
    start = text.find("{", len(PREFIX))
    if start < 0:
        return None
    depth, quoted, escaped = 0, False, False
    for pos in range(start, len(text)):
        char = text[pos]
        if escaped:
            escaped = False
        elif char == "\\" and quoted:
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return text[start:pos + 1]
    return None


def raw_matches(text):
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        first = re.sub(r"^(\*\*|\*|__|_)", "", lines[index].strip())
        if first.startswith(PREFIX):
            match = extract("\n".join([first, *lines[index + 1:]]))
            # Keep incomplete markers as invalid evidence, not a clean verdict.
            yield match if match is not None else first[len(PREFIX):]
            index += match.count("\n") if match else 0
        index += 1


def text_result(text):
    if not isinstance(text, str):
        return None
    pos = text.find(PREFIX)
    if pos >= 0:
        return extract(text[pos:])
    try:
        value = json.loads(text)
        if isinstance(value, dict) and all(k in value for k in FIELDS):
            return text.strip()
    except (ValueError, RecursionError):
        pass
    return None


def assistant_result(message):
    if not isinstance(message, dict) or message.get("role") != "assistant":
        return None
    content = message.get("content")
    if isinstance(content, str):
        return text_result(content)
    if isinstance(content, list):
        for part in content:
            match = text_result(part.get("text")) if isinstance(part, dict) else None
            if match:
                return match
    return None


def stream_result(obj):
    kind = obj.get("type")
    if kind == "result" and isinstance(obj.get("result"), str):
        # The summary is authoritative; upstream uses its first complete marker.
        return next((m for m in raw_matches(obj["result"]) if m.startswith("{")), None)
    if kind == "response.output_text.done":
        return text_result(obj.get("text"))
    if kind in {"response.content_part.done", "item.completed"}:
        part = obj.get("part" if kind == "response.content_part.done" else "item")
        return text_result(part.get("text")) if isinstance(part, dict) else None
    if kind in {"turn_end", "message_end", "message_update"}:
        return assistant_result(obj.get("message"))
    if kind == "agent_end" and isinstance(obj.get("messages"), list):
        return next((m for message in obj["messages"] if (m := assistant_result(message))), None)
    return None


def inline_verdict(content):
    stream, chunks = [], []
    for line in content.splitlines():
        try:
            obj = json.loads(line[line.index("{"):])
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        match = stream_result(obj)
        if match:
            stream.append(match)
        if (line.lstrip().startswith("{") and obj.get("type") == "message"
                and obj.get("role") == "assistant" and isinstance(obj.get("content"), str)):
            chunks.append(obj["content"])
    combined = "".join(chunks)
    pos = combined.find(PREFIX)
    chunk_match = extract(combined[pos:]) if pos >= 0 else None
    matches = stream or ([chunk_match] if chunk_match else list(raw_matches(content)))
    unique = set(matches)
    if len(unique) != 1:
        raise ValueError("Missing or conflicting inline verdict")
    return flags(json.loads(unique.pop().replace("\n", "\\n")))


def read_archive(path, kind):
    """Return only states and booleans; never persist model-authored text."""
    try:
        if Path(path).stat().st_size > MAX_ARCHIVE_BYTES:
            return {"result": "unreadable"}
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) > 4096:
                return {"result": "unreadable"}
            names = ["detection_result.json"]
            if kind == "inline":
                names.append("detection.log")
            for name in names:
                selected = [m for m in members if PurePosixPath(m.filename).name == name]
                if not selected:
                    continue
                if len(selected) != 1:
                    return {"result": "ambiguous_artifact"}
                member = selected[0]
                parts = PurePosixPath(member.filename)
                if (parts.is_absolute() or ".." in parts.parts or "\\" in member.filename
                        or member.file_size > MAX_MEMBER_BYTES or member.is_dir()
                        or (member.external_attr >> 16) & 0o170000 == 0o120000):
                    return {"result": "unreadable"}
                content = archive.read(member).decode("utf-8")
                try:
                    verdict = inline_verdict(content) if name == "detection.log" else flags(json.loads(content))
                    return {"result": "present", **verdict}
                except (ValueError, RecursionError):
                    return {"result": "malformed"}
            return {"result": "missing_result" if kind != "unknown" else "identity_unknown"}
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, NotImplementedError, EOFError, zlib.error):
        return {"result": "unreadable"}


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def select_artifact(record, artifacts):
    """Attribute namespaced artifacts only to a proven activation job/recipe."""
    detection = record["detection"]
    layout = detection.get("artifact_layout", "unknown")
    if layout == "call" and type(detection.get("activation_job_id")) is int:
        name = f"call-{detection['activation_job_id']}-detection"
    elif layout == "plain":
        name = "detection"
    else:
        return {"result": "identity_unknown"}
    candidates = [a for a in artifacts if a.get("name") == name]
    if not candidates:
        return {"result": "absent"}
    verified = []
    for artifact in candidates:
        try:
            run = artifact["workflow_run"]
            if run["id"] != record["id"] or run["head_sha"] != record["head_sha"]:
                return {"result": "identity_unknown"}
            # Artifacts from older attempts remain attached to the run. Do not
            # mistake one for evidence from the latest job inspected above.
            if timestamp(artifact["created_at"]) < timestamp(detection["started_at"]):
                continue
            if timestamp(artifact["created_at"]) > timestamp(detection["completed_at"]):
                return {"result": "identity_unknown"}
            verified.append(artifact)
        except (KeyError, TypeError, ValueError, AttributeError):
            return {"result": "identity_unknown"}
    if len(verified) > 1:
        return {"result": "ambiguous_artifact"}
    return verified[0] if verified else {"result": "absent"}


if __name__ == "__main__":
    command, path, argument = sys.argv[1:]
    if command == "archive":
        result = read_archive(path, argument)
    elif command == "select":
        result = select_artifact(json.loads(Path(argument).read_text()), json.loads(Path(path).read_text()))
    else:
        raise SystemExit("Expected archive or select")
    print(json.dumps(result))
