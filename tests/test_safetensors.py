import json
import struct
from pathlib import Path
from typing import Any, Dict

from modelscan.issues import IssueCode, IssueSeverity
from modelscan.modelscan import ModelScan


def _write_safetensors(path: Path, header: Dict[str, Any], data: bytes) -> Path:
    header_bytes = json.dumps(header).encode("utf-8")
    path.write_bytes(struct.pack("<Q", len(header_bytes)) + header_bytes + data)
    return path


def test_valid_safetensors_is_scanned_not_skipped(tmp_path: Path) -> None:
    model_file = _write_safetensors(
        tmp_path / "model.safetensors",
        {
            "__metadata__": {"format": "pt"},
            "weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
            "bias": {"dtype": "F32", "shape": [2], "data_offsets": [16, 24]},
        },
        b"\x00" * 24,
    )

    scanner = ModelScan()
    results = scanner.scan(model_file)

    assert scanner.issues.all_issues == []
    assert results["summary"]["scanned"]["scanned_files"] == ["model.safetensors"]
    assert results["summary"]["skipped"]["skipped_files"] == []
    assert results["errors"] == []


def test_safetensors_with_offsets_outside_data_is_reported(tmp_path: Path) -> None:
    model_file = _write_safetensors(
        tmp_path / "model.safetensors",
        {"weight": {"dtype": "F32", "shape": [2], "data_offsets": [0, 4096]}},
        b"\x00" * 8,
    )

    scanner = ModelScan()
    scanner.scan(model_file)

    assert len(scanner.issues.all_issues) == 1
    issue = scanner.issues.all_issues[0]
    assert issue.code == IssueCode.INVALID_MODEL_FORMAT
    assert issue.severity == IssueSeverity.HIGH
    assert "outside" in issue.details.reason  # type: ignore[attr-defined]


def test_non_safetensors_content_with_extension_is_reported(tmp_path: Path) -> None:
    # e.g. a pickle wearing a .safetensors name must not pass as clean
    model_file = tmp_path / "model.safetensors"
    model_file.write_bytes(b"\x80\x04\x95\x0e\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x94.")

    scanner = ModelScan()
    scanner.scan(model_file)

    assert len(scanner.issues.all_issues) == 1
    assert scanner.issues.all_issues[0].code == IssueCode.INVALID_MODEL_FORMAT


def test_safetensors_size_mismatch_is_reported(tmp_path: Path) -> None:
    model_file = _write_safetensors(
        tmp_path / "model.safetensors",
        {"weight": {"dtype": "F32", "shape": [4], "data_offsets": [0, 8]}},
        b"\x00" * 8,
    )

    scanner = ModelScan()
    scanner.scan(model_file)

    assert len(scanner.issues.all_issues) == 1
    assert "requires 16" in scanner.issues.all_issues[0].details.reason  # type: ignore[attr-defined]
