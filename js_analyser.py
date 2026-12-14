import argparse
import json
from pathlib import Path

import esprima

from analyser import analyse
from pattern import Pattern


def format_results(results: list[dict]) -> str:
    if not results:
        return "[]\n"

    objects = []
    for result in results:
        fields = [
            f"    {json.dumps(key)}: {json.dumps(value)}"
            for key, value in result.items()
        ]
        objects.append("  {\n" + ",\n".join(fields) + "\n  }")

    return "[\n" + ",\n".join(objects) + "\n]\n"


def main():
    parser = argparse.ArgumentParser(
        description="Analyse a JavaScript slice using vulnerability patterns."
    )
    parser.add_argument("slice", type=Path, help="Path to the JavaScript slice")
    parser.add_argument(
        "patterns", type=Path, help="Path to the vulnerability patterns JSON file"
    )
    args = parser.parse_args()

    program = args.slice.read_text(encoding="utf-8")
    pattern_data = json.loads(args.patterns.read_text(encoding="utf-8"))
    patterns = [Pattern(**item) for item in pattern_data]
    ast = esprima.parseScript(program, loc=True).toDict()
    results = analyse(ast, patterns)

    output_path = Path("output") / f"{args.slice.stem}.output.json"
    output_path.parent.mkdir(exist_ok=True)
    output_path.write_text(format_results(results), encoding="utf-8")


if __name__ == "__main__":
    main()
