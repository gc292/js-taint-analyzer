from dataclasses import dataclass


@dataclass
class Pattern:
    vulnerability: str
    sources: list[str]
    sanitizers: list[str]
    sinks: list[str | dict[str, str | list[int]]]
    implicit: str

    @staticmethod
    def matches(pattern_name: str, full_name: str) -> bool:
        pattern_parts = pattern_name.split(".")
        full_parts = full_name.split(".")

        for start in range(len(full_parts) - len(pattern_parts) + 1):
            end = start + len(pattern_parts)

            if full_parts[start:end] == pattern_parts:
                return True

        return False

    @staticmethod
    def matching_names(names: list[str], full_name: str) -> list[str]:
        return [name for name in names if Pattern.matches(name, full_name)]

    def matching_sinks(self, full_name: str):
        matched_sinks = []

        for sink in self.sinks:
            if isinstance(sink, str):
                name = sink
                positions = None
            else:
                name = sink["name"]
                positions = sink["args"]

            if self.matches(name, full_name):
                matched_sinks.append((name, positions))

        return matched_sinks

    def allows_implicit(self) -> bool:
        return self.implicit == "yes"
