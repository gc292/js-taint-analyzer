from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Flow:
    pattern: str
    source: str
    source_line: int
    sanitizers: frozenset[tuple[str, int]] = frozenset()
    implicit: bool = False

    def with_sanitizer(self, name: str, line: int) -> "Flow":
        return replace(self, sanitizers=self.sanitizers | {(name, line)})

    def as_implicit(self) -> "Flow":
        return replace(self, implicit=True)
