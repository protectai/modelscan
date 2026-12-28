import logging
from typing import Optional

from modelscan.model import Model
from modelscan.scanners.scan import ScanBase, ScanResults
from modelscan.settings import SupportedModelFormats
from modelscan.tools.safetensorsscanner import scan_safetensors

logger = logging.getLogger("modelscan")


class SafetensorsScan(ScanBase):
    def scan(self, model: Model) -> Optional[ScanResults]:
        if SupportedModelFormats.SAFETENSORS.value not in [
            format_property.value for format_property in model.get_context("formats")
        ]:
            return None

        results = scan_safetensors(model=model, settings=self._settings)
        return self.label_results(results)

    @staticmethod
    def name() -> str:
        return "safetensors"

    @staticmethod
    def full_name() -> str:
        return "modelscan.scanners.SafetensorsScan"
