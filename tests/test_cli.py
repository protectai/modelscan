from pathlib import Path
import subprocess
import sys
import zipfile


def test_scan_error_exit_code(tmp_path: Path) -> None:
    model_path = tmp_path / "invalid-config.keras"
    with zipfile.ZipFile(model_path, "w") as archive:
        archive.writestr("config.json", "not JSON")

    result = subprocess.run(
        [sys.executable, "-m", "modelscan.cli", "-p", str(model_path)],
        capture_output=True,
        text=True,
    )

    assert "Not a valid JSON data" in result.stdout
    assert result.returncode == 2
