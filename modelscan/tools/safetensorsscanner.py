import json
import logging
import math
import struct
from typing import Any, Dict, List

from modelscan.issues import (
    Issue,
    IssueCode,
    IssueSeverity,
    SafetensorsIssueDetails,
)
from modelscan.model import Model
from modelscan.scanners.scan import ScanResults

logger = logging.getLogger("modelscan")

# https://huggingface.co/docs/safetensors/index#format
# 8-byte little-endian header length, JSON header, then tensor data.
# The reference implementation caps the header at 100 MB.
_MAX_HEADER_SIZE = 100_000_000

_DTYPE_SIZES = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E5M2": 1,
    "F8_E4M3": 1,
    "F8_E8M0": 1,
    "I16": 2,
    "U16": 2,
    "F16": 2,
    "BF16": 2,
    "I32": 4,
    "U32": 4,
    "F32": 4,
    "I64": 8,
    "U64": 8,
    "F64": 8,
}


def _issue(model: Model, reason: str) -> Issue:
    return Issue(
        code=IssueCode.INVALID_MODEL_FORMAT,
        severity=IssueSeverity.HIGH,
        details=SafetensorsIssueDetails(
            reason=reason,
            severity=IssueSeverity.HIGH,
            source=model.get_source(),
        ),
    )


def scan_safetensors(model: Model, settings: Dict[str, Any]) -> ScanResults:
    """Validate a safetensors file's header and tensor offsets.

    Safetensors carries no executable content, so a well-formed file has
    no issues. A file that claims the format but does not parse as one is
    reported instead of being silently skipped or passed as clean: it may
    be a different (executable) serialization wearing the extension.
    """
    stream = model.get_stream()
    stream.seek(0, 2)
    file_size = stream.tell()
    stream.seek(0)

    if file_size < 8:
        return ScanResults(
            [_issue(model, "file is too small to contain a safetensors header")],
            [],
            [],
        )

    (header_size,) = struct.unpack("<Q", stream.read(8))
    if header_size > _MAX_HEADER_SIZE or 8 + header_size > file_size:
        return ScanResults(
            [
                _issue(
                    model,
                    f"declared header size {header_size} does not fit in "
                    f"the {file_size}-byte file",
                )
            ],
            [],
            [],
        )

    try:
        header = json.loads(stream.read(header_size).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        return ScanResults(
            [_issue(model, f"header is not valid UTF-8 JSON: {e}")], [], []
        )
    if not isinstance(header, dict):
        return ScanResults([_issue(model, "header is not a JSON object")], [], [])

    data_size = file_size - 8 - header_size
    issues: List[Issue] = []
    ranges = []
    for name, entry in header.items():
        if name == "__metadata__":
            if not isinstance(entry, dict) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in entry.items()
            ):
                issues.append(
                    _issue(model, "__metadata__ must map strings to strings")
                )
            continue
        if not isinstance(entry, dict):
            issues.append(_issue(model, f"tensor '{name}' entry is not an object"))
            continue
        dtype = entry.get("dtype")
        shape = entry.get("shape")
        offsets = entry.get("data_offsets")
        if dtype not in _DTYPE_SIZES:
            issues.append(_issue(model, f"tensor '{name}' has unknown dtype {dtype!r}"))
            continue
        if not isinstance(shape, list) or not all(
            isinstance(dim, int) and not isinstance(dim, bool) and dim >= 0
            for dim in shape
        ):
            issues.append(_issue(model, f"tensor '{name}' has invalid shape {shape!r}"))
            continue
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(o, int) and not isinstance(o, bool) for o in offsets)
        ):
            issues.append(
                _issue(model, f"tensor '{name}' has invalid data_offsets {offsets!r}")
            )
            continue
        begin, end = offsets
        if begin < 0 or end < begin or end > data_size:
            issues.append(
                _issue(
                    model,
                    f"tensor '{name}' data_offsets [{begin}, {end}] fall "
                    f"outside the {data_size}-byte tensor data section",
                )
            )
            continue
        expected = _DTYPE_SIZES[dtype] * math.prod(shape)
        if end - begin != expected:
            issues.append(
                _issue(
                    model,
                    f"tensor '{name}' occupies {end - begin} bytes but "
                    f"{dtype} {shape} requires {expected}",
                )
            )
            continue
        ranges.append((begin, end, name))

    ranges.sort()
    for (_, prev_end, prev_name), (begin, _, name) in zip(ranges, ranges[1:]):
        if begin < prev_end:
            issues.append(
                _issue(
                    model,
                    f"tensors '{prev_name}' and '{name}' have overlapping "
                    "data_offsets",
                )
            )

    return ScanResults(issues, [], [])
