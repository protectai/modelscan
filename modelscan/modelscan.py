import gzip
import io
import logging
import importlib
import zlib

from modelscan.settings import DEFAULT_SETTINGS

from pathlib import Path
from typing import List, Union, Dict, Any, Optional, Generator
from datetime import datetime
import zipfile

from modelscan.error import (
    ModelScanError,
    PathError,
    ErrorBase,
    ModelScanScannerError,
    NestedZipError,
)
from modelscan.skip import ModelScanSkipped, SkipCategories
from modelscan.issues import Issues, IssueSeverity
from modelscan.scanners.scan import ScanBase
from modelscan._version import __version__
from modelscan.tools.utils import _is_gzipfile, _is_zipfile
from modelscan.model import Model
from modelscan.middlewares.middleware import MiddlewarePipeline, MiddlewareImportError

logger = logging.getLogger("modelscan")

# Containers (zip/gzip) may wrap other containers, e.g. a gzipped zip-format
# PyTorch model or a gzipped pickle inside a zip. Bound how many layers are
# peeled and how large a decompressed gzip member may grow, so a crafted
# nested/gzip-bomb file cannot make the scanner loop or exhaust memory.
_MAX_CONTAINER_DEPTH = 3
_MAX_GZIP_DECOMPRESSED_SIZE = 2 * 1024 * 1024 * 1024  # 2 GiB


class ModelScan:
    def __init__(
        self,
        settings: Dict[str, Any] = DEFAULT_SETTINGS,
    ) -> None:
        # Output
        self._issues = Issues()
        self._errors: List[ErrorBase] = []
        self._init_errors: List[ModelScanError] = []
        self._skipped: List[ModelScanSkipped] = []
        self._scanned: List[str] = []
        self._input_path: str = ""

        # Scanners
        self._scanners_to_run: List[ScanBase] = []
        self._settings: Dict[str, Any] = settings
        self._load_scanners()
        self._load_middlewares()

    def _load_middlewares(self) -> None:
        try:
            self._middleware_pipeline = MiddlewarePipeline.from_settings(
                self._settings["middlewares"] or {}
            )
        except MiddlewareImportError as e:
            logger.exception(e)
            self._init_errors.append(ModelScanError(f"Error loading middlewares: {e}"))

    def _load_scanners(self) -> None:
        for scanner_path, scanner_settings in self._settings["scanners"].items():
            if (
                "enabled" in scanner_settings.keys()
                and self._settings["scanners"][scanner_path]["enabled"]
            ):
                try:
                    (modulename, classname) = scanner_path.rsplit(".", 1)
                    imported_module = importlib.import_module(
                        name=modulename, package=classname
                    )

                    scanner_class: ScanBase = getattr(imported_module, classname)
                    self._scanners_to_run.append(scanner_class)

                except Exception as e:
                    logger.error("Error importing scanner %s", scanner_path)
                    self._init_errors.append(
                        ModelScanError(
                            f"Error importing scanner {scanner_path}: {e}",
                        )
                    )

    def _iterate_models(self, model_path: Path) -> Generator[Model, None, None]:
        if not model_path.exists():
            logger.error("Path %s does not exist", model_path)
            self._errors.append(PathError("Path is not valid", model_path))

        files = [model_path]
        if model_path.is_dir():
            logger.debug("Path %s is a directory", str(model_path))
            files = [f for f in model_path.rglob("*") if Path.is_file(f)]

        for file in files:
            with Model(file) as model:
                yield model
                yield from self._expand_container(model)

    def _expand_container(
        self, model: Model, depth: int = 0
    ) -> Generator[Model, None, None]:
        """Yield the model(s) contained in a zip or gzip container.

        Detection is by magic bytes, not filename suffix, so a gzipped
        model is scanned whatever it is called. The contained model keeps
        the inner filename (``model.pkl.gz`` yields ``model.pkl.gz:model.pkl``,
        mirroring the existing zip naming), so format detection by extension
        and the existing scanners work unchanged for every inner format --
        pickle, PyTorch, Keras/H5, NumPy, SavedModel, or a zip container.
        """
        if depth >= _MAX_CONTAINER_DEPTH:
            return

        if _is_gzipfile(model.get_source(), model.get_stream()):
            yield from self._expand_gzip(model, depth)
            return

        if not _is_zipfile(model.get_source(), model.get_stream()):
            return

        try:
            with zipfile.ZipFile(model.get_stream(), "r") as zip:
                for file_name in zip.namelist():
                    with zip.open(file_name, "r") as file_io:
                        member_name = f"{model.get_source()}:{file_name}"
                        if _is_zipfile(member_name, data=file_io):
                            self._errors.append(
                                NestedZipError(
                                    "ModelScan does not support nested zip files.",
                                    Path(member_name),
                                )
                            )
                            continue

                        member = Model(member_name, file_io)
                        yield member
                        # A zip member may itself be gzipped.
                        yield from self._expand_container(member, depth + 1)
        except (zipfile.BadZipFile, RuntimeError) as e:
            logger.debug(
                "Skipping zip file %s, due to error",
                str(model.get_source()),
                exc_info=True,
            )
            self._skipped.append(
                ModelScanSkipped(
                    "ModelScan",
                    SkipCategories.BAD_ZIP,
                    f"Skipping zip file due to error: {e}",
                    str(model.get_source()),
                )
            )

    def _expand_gzip(self, model: Model, depth: int) -> Generator[Model, None, None]:
        try:
            decompressed = io.BytesIO()
            with gzip.GzipFile(fileobj=model.get_stream()) as gzip_file:
                while True:
                    chunk = gzip_file.read(1024 * 1024)
                    if not chunk:
                        break
                    if decompressed.tell() + len(chunk) > _MAX_GZIP_DECOMPRESSED_SIZE:
                        raise ValueError(
                            "decompressed size exceeds "
                            f"{_MAX_GZIP_DECOMPRESSED_SIZE} bytes"
                        )
                    decompressed.write(chunk)
        except (OSError, EOFError, zlib.error, ValueError) as e:
            logger.debug(
                "Skipping gzip file %s, due to error",
                str(model.get_source()),
                exc_info=True,
            )
            self._skipped.append(
                ModelScanSkipped(
                    "ModelScan",
                    SkipCategories.BAD_GZIP,
                    f"Skipping gzip file due to error: {e}",
                    str(model.get_source()),
                )
            )
            return

        decompressed.seek(0)
        # The source may already be a container path such as
        # "bundle.zip:evil.pkl.gz"; the inner model is named for the
        # innermost file only.
        inner_name = Path(str(model.get_source()).rsplit(":", 1)[-1]).name
        if inner_name.lower().endswith(".gz"):
            inner_name = inner_name[:-3]
        inner = Model(f"{model.get_source()}:{inner_name}", decompressed)
        yield inner
        # The decompressed model may itself be a zip (e.g. a zip-format
        # PyTorch/Keras model) or another gzip layer.
        yield from self._expand_container(inner, depth + 1)

    def scan(
        self,
        path: Union[str, Path],
    ) -> Dict[str, Any]:
        self._issues = Issues()
        self._errors = []
        self._errors.extend(self._init_errors)
        self._skipped = []
        self._scanned = []
        self._input_path = str(path)
        pathlib_path = Path().cwd() if path == "." else Path(path).absolute()
        model_path = Path(pathlib_path)

        all_paths: List[Path] = []
        for model in self._iterate_models(model_path):
            self._middleware_pipeline.run(model)
            self._scan_source(model)
            all_paths.append(model.get_source())

        if self._skipped:
            all_path_strs = [str(path) for path in all_paths]
            # A container (zip/gzip) is not itself scannable, so it is
            # recorded as SCAN_NOT_SUPPORTED before its contents are
            # yielded. Once contents exist, only report the contents,
            # not the container -- at any nesting level.
            self._skipped = [
                item
                for item in self._skipped
                if not (
                    item.category.name == SkipCategories.SCAN_NOT_SUPPORTED.name
                    and any(
                        path.startswith(f"{item.source}:") for path in all_path_strs
                    )
                )
            ]

        return self._generate_results()

    def _scan_source(
        self,
        model: Model,
    ) -> bool:
        scanned = False
        for scan_class in self._scanners_to_run:
            scanner = scan_class(self._settings)  # type: ignore[operator]

            try:
                scan_results = scanner.scan(model)
            except Exception as e:
                logger.error(
                    "Error encountered from scanner %s with path %s: %s",
                    scanner.full_name(),
                    str(model.get_source()),
                    e,
                )
                self._errors.append(
                    ModelScanScannerError(
                        scanner.full_name(),
                        str(e),
                        model,
                    )
                )
                continue

            if scan_results is not None:
                scanned = True
                logger.info(
                    "Scanning %s using %s model scan",
                    model.get_source(),
                    scanner.full_name(),
                )
                if scan_results.errors:
                    self._errors.extend(scan_results.errors)
                elif scan_results.issues:
                    self._scanned.append(str(model.get_source()))
                    self._issues.add_issues(scan_results.issues)

                elif scan_results.skipped:
                    self._skipped.extend(scan_results.skipped)
                else:
                    self._scanned.append(str(model.get_source()))

        if not scanned:
            all_skipped_files = [skipped.source for skipped in self._skipped]
            if str(model.get_source()) not in all_skipped_files:
                self._skipped.append(
                    ModelScanSkipped(
                        "ModelScan",
                        SkipCategories.SCAN_NOT_SUPPORTED,
                        "Model Scan did not scan file",
                        str(model.get_source()),
                    )
                )

        return scanned

    def _generate_results(self) -> Dict[str, Any]:
        report: Dict[str, Any] = {}

        absolute_path = Path(self._input_path).absolute()
        if Path(self._input_path).is_file():
            absolute_path = Path(absolute_path).parent

        issues_by_severity = self._issues.group_by_severity()
        total_issue_count = len(self._issues.all_issues)

        report["summary"] = {"total_issues_by_severity": {}}
        for severity in IssueSeverity:
            if severity.name in issues_by_severity:
                report["summary"]["total_issues_by_severity"][severity.name] = len(
                    issues_by_severity[severity.name]
                )
            else:
                report["summary"]["total_issues_by_severity"][severity.name] = 0

        report["summary"]["total_issues"] = total_issue_count
        report["summary"]["input_path"] = str(self._input_path)
        report["summary"]["absolute_path"] = str(absolute_path)
        report["summary"]["modelscan_version"] = __version__
        report["summary"]["timestamp"] = datetime.now().isoformat()

        report["summary"]["scanned"] = {"total_scanned": len(self._scanned)}

        if self._scanned:
            scanned_files = []
            for file_name in self._scanned:
                scanned_files.append(
                    str(Path(file_name).relative_to(Path(absolute_path)))
                )

            report["summary"]["scanned"]["scanned_files"] = scanned_files

        if self._issues.all_issues:
            report["issues"] = [
                issue.details.output_json() for issue in self._issues.all_issues
            ]

            for issue in report["issues"]:
                issue["source"] = str(
                    Path(issue["source"]).relative_to(Path(absolute_path))
                )
        else:
            report["issues"] = []

        all_errors = []
        if self._errors:
            for error in self._errors:
                error_information = error.to_dict()
                if "source" in error_information:
                    error_information["source"] = str(
                        Path(error_information["source"]).relative_to(
                            Path(absolute_path)
                        )
                    )

                all_errors.append(error_information)

        report["errors"] = all_errors

        report["summary"]["skipped"] = {"total_skipped": len(self._skipped)}

        all_skipped_files = []
        if self._skipped:
            for skipped_file in self._skipped:
                skipped_file_information = {}
                skipped_file_information["category"] = str(skipped_file.category.name)
                skipped_file_information["description"] = str(skipped_file.message)
                skipped_file_information["source"] = str(
                    Path(skipped_file.source).relative_to(Path(absolute_path))
                )
                all_skipped_files.append(skipped_file_information)

        report["summary"]["skipped"]["skipped_files"] = all_skipped_files

        return report

    def is_compatible(self, path: str) -> bool:
        # Determines whether a file path is compatible with any of the available scanners
        if Path(path).suffix in self._settings["supported_zip_extensions"]:
            return True
        # A gzipped model is compatible when the model inside it is,
        # e.g. "model.pkl.gz" or "model.zip.gz" (but not a bare "model.gz",
        # whose inner format is unknown from the name alone).
        gzip_extensions = self._settings.get("supported_gzip_extensions", [".gz"])
        if Path(path).suffix in gzip_extensions:
            inner_path = path[: -len(Path(path).suffix)]
            return bool(inner_path) and self.is_compatible(inner_path)
        for scanner_path, scanner_settings in self._settings["scanners"].items():
            if (
                "supported_extensions" in scanner_settings.keys()
                and Path(path).suffix
                in self._settings["scanners"][scanner_path]["supported_extensions"]
            ):
                return True

        return False

    def generate_report(self) -> Optional[str]:
        reporting_module = self._settings["reporting"]["module"]
        report_settings = self._settings["reporting"]["settings"]

        scan_report = None
        try:
            (modulename, classname) = reporting_module.rsplit(".", 1)
            imported_module = importlib.import_module(
                name=modulename, package=classname
            )

            report_class = getattr(imported_module, classname)
            scan_report = report_class.generate(scan=self, settings=report_settings)

        except Exception as e:
            logger.error("Error generating report using %s: %s", reporting_module, e)
            self._errors.append(
                ModelScanError(f"Error generating report using {reporting_module}: {e}")
            )

        return scan_report

    @property
    def issues(self) -> Issues:
        return self._issues

    @property
    def errors(self) -> List[ErrorBase]:
        return self._errors

    @property
    def scanned(self) -> List[str]:
        return self._scanned

    @property
    def skipped(self) -> List[ModelScanSkipped]:
        return self._skipped
