"""High-level reconnaissance scan service coordinating scanner, parser, normalizer, and storage."""

from app.config import Settings
from app.models.scan import ScanListItem, ScanResult
from app.scanner.data_normalizer import DataNormalizer
from app.scanner.nmap_parser import NmapXMLParser
from app.scanner.nmap_scanner import NmapScanner
from app.scanner.target_validator import TargetValidator
from app.services.scan_storage import ScanStorage


class ScanService:
    """Orchestrates target reconnaissance and persistent retrieval."""

    def __init__(
        self,
        scanner: NmapScanner,
        parser: NmapXMLParser,
        normalizer: DataNormalizer,
        storage: ScanStorage,
    ) -> None:
        self.scanner = scanner
        self.parser = parser
        self.normalizer = normalizer
        self.storage = storage

    @classmethod
    def from_settings(cls, settings: Settings) -> "ScanService":
        """Construct a ScanService wired from application Settings."""
        validator = TargetValidator(
            allowed_cidrs=settings.SCAN_ALLOWED_CIDRS,
            max_hosts=settings.MAX_SCAN_HOSTS,
        )
        scanner = NmapScanner(
            binary=settings.NMAP_BINARY,
            timeout=settings.NMAP_TIMEOUT,
            validator=validator,
        )
        parser = NmapXMLParser(max_xml_size_mb=settings.MAX_XML_SIZE_MB)
        normalizer = DataNormalizer()
        storage = ScanStorage(scans_dir=settings.SCANS_DIR)
        return cls(scanner=scanner, parser=parser, normalizer=normalizer, storage=storage)

    async def execute_scan(self, target: str) -> ScanResult:
        """Validate target, run Nmap safely, parse XML, normalize, and persist result."""
        execution = await self.scanner.scan_async(target)
        parsed = self.parser.parse(execution.xml_output)
        normalized = self.normalizer.normalize(
            parsed_scan=parsed,
            target=execution.target,
            scan_status="completed",
            started_at=execution.started_at,
            completed_at=execution.completed_at,
        )
        self.storage.save_scan(normalized)
        return normalized

    def list_scans(self) -> list[ScanListItem]:
        """Return summary metadata for all persisted scans."""
        return self.storage.list_scans()

    def get_scan(self, scan_id: str) -> ScanResult:
        """Return the complete normalized ScanResult for a stored scan ID."""
        return self.storage.get_scan(scan_id)
