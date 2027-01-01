"""Resource limits. Every scan records the values it ran with."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Limits:
    max_files: int = 100_000
    max_depth: int = 32                    # folder nesting; archive depth is a Phase 2 limit
    max_file_bytes: int = 512 * 1024 * 1024
    engine_timeout_s: float = 120.0        # wall clock
    engine_cpu_s: int = 120
    engine_memory_mb: int = 1024
    max_result_bytes: int = 4 * 1024 * 1024

    def public(self) -> dict:
        return asdict(self)
