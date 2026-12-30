import gzip
import io
import pickle
import zipfile
from pathlib import Path
from typing import Any

import pytest

import modelscan.modelscan as modelscan_module
from modelscan.issues import (
    Issue,
    IssueCode,
    IssueSeverity,
    OperatorIssueDetails,
)
from modelscan.modelscan import ModelScan
from modelscan.skip import SkipCategories


class Malicious:
    def __reduce__(self) -> Any:
        return eval, ("print('456')",)


def _malicious_pickle() -> bytes:
    return pickle.dumps(Malicious(), protocol=4)


def test_scan_gzipped_pickle(tmp_path: Path) -> None:
    path = tmp_path / "malicious.pkl.gz"
    path.write_bytes(gzip.compress(_malicious_pickle()))

    ms = ModelScan()
    results = ms.scan(path)

    assert results["summary"]["scanned"]["scanned_files"] == [
        "malicious.pkl.gz:malicious.pkl"
    ]
    assert results["summary"]["skipped"]["skipped_files"] == []
    assert results["errors"] == []
    assert ms.issues.all_issues == [
        Issue(
            IssueCode.UNSAFE_OPERATOR,
            IssueSeverity.CRITICAL,
            OperatorIssueDetails(
                "builtins",
                "eval",
                IssueSeverity.CRITICAL,
                f"{path}:malicious.pkl",
            ),
        )
    ]


def test_scan_safe_gzipped_pickle(tmp_path: Path) -> None:
    path = tmp_path / "safe.pkl.gz"
    path.write_bytes(gzip.compress(pickle.dumps(["a", "b", "c"], protocol=4)))

    ms = ModelScan()
    results = ms.scan(path)

    assert results["summary"]["scanned"]["scanned_files"] == [
        "safe.pkl.gz:safe.pkl"
    ]
    assert results["summary"]["skipped"]["skipped_files"] == []
    assert results["errors"] == []
    assert ms.issues.all_issues == []


def test_scan_corrupt_gzip_is_skipped_not_crashing(tmp_path: Path) -> None:
    path = tmp_path / "corrupt.pkl.gz"
    path.write_bytes(b"\x1f\x8b" + b"not a gzip stream")

    ms = ModelScan()
    results = ms.scan(path)

    assert ms.issues.all_issues == []
    categories = [
        skipped["category"]
        for skipped in results["summary"]["skipped"]["skipped_files"]
    ]
    assert SkipCategories.BAD_GZIP.name in categories


def test_gzip_detected_by_magic_not_suffix(tmp_path: Path) -> None:
    # A gzipped model without a .gz suffix is still decompressed and scanned.
    path = tmp_path / "malicious.pkl"
    path.write_bytes(gzip.compress(_malicious_pickle()))

    ms = ModelScan()
    ms.scan(path)

    assert [issue.details.severity for issue in ms.issues.all_issues] == [
        IssueSeverity.CRITICAL
    ]


def test_scan_gzipped_zip(tmp_path: Path) -> None:
    # e.g. a zip-format model (.pt/.keras/.zip) wrapped in gzip: both
    # container layers are peeled.
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zip_file:
        zip_file.writestr("data.pkl", _malicious_pickle())
    path = tmp_path / "model.zip.gz"
    path.write_bytes(gzip.compress(buffer.getvalue()))

    ms = ModelScan()
    results = ms.scan(path)

    assert results["summary"]["scanned"]["scanned_files"] == [
        "model.zip.gz:model.zip:data.pkl"
    ]
    assert results["summary"]["skipped"]["skipped_files"] == []
    assert [issue.details.severity for issue in ms.issues.all_issues] == [
        IssueSeverity.CRITICAL
    ]


def test_scan_gzip_inside_zip(tmp_path: Path) -> None:
    path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(path, "w") as zip_file:
        zip_file.writestr("malicious.pkl.gz", gzip.compress(_malicious_pickle()))

    ms = ModelScan()
    results = ms.scan(path)

    assert results["summary"]["scanned"]["scanned_files"] == [
        "bundle.zip:malicious.pkl.gz:malicious.pkl"
    ]
    assert results["summary"]["skipped"]["skipped_files"] == []
    assert [issue.details.severity for issue in ms.issues.all_issues] == [
        IssueSeverity.CRITICAL
    ]


def test_gzip_decompressed_size_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(modelscan_module, "_MAX_GZIP_DECOMPRESSED_SIZE", 16)
    path = tmp_path / "malicious.pkl.gz"
    path.write_bytes(gzip.compress(_malicious_pickle()))

    ms = ModelScan()
    results = ms.scan(path)

    assert ms.issues.all_issues == []
    categories = [
        skipped["category"]
        for skipped in results["summary"]["skipped"]["skipped_files"]
    ]
    assert SkipCategories.BAD_GZIP.name in categories


def test_is_compatible_gzip() -> None:
    ms = ModelScan()
    assert ms.is_compatible("model.pkl.gz")
    assert ms.is_compatible("model.h5.gz")
    assert ms.is_compatible("model.pt.gz")
    assert ms.is_compatible("model.zip.gz")
    assert ms.is_compatible("model.pkl.gz.gz")
    assert not ms.is_compatible("model.gz")
    assert not ms.is_compatible("model.txt.gz")
