from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Flow:
    pattern: str
    source: str
    source_line: int
    sanitizers: frozenset[tuple[str, int]] = frozenset()

    def with_sanitizer(self, name: str, line: int) -> "Flow":
        return replace(self, sanitizers=self.sanitizers | {(name, line)})
