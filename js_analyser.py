import argparse
import json
from pathlib import Path

import esprima

from analyser import analyse


parser = argparse.ArgumentParser(description="Analyse a JavaScript slice using vulnerability patterns.")
parser.add_argument("slice", help="Path to the JavaScript slice")
parser.add_argument("patterns", help="Path to the vulnerability patterns JSON file")
args = parser.parse_args()

with open(args.slice, encoding="utf-8") as f:
    program = f.read()

with open(args.patterns, encoding="utf-8") as f:
    patterns = json.load(f)

ast = esprima.parseScript(program, loc=True).toDict()


vulnerabilities = analyse(ast, patterns)

formatted_vulnerabilities = []
for vulnerability in vulnerabilities:
    fields = [
        f"    {json.dumps(key)}: {json.dumps(value)}"
        for key, value in vulnerability.items()
    ]
    formatted_vulnerabilities.append("  {\n" + ",\n".join(fields) + "\n  }")

if formatted_vulnerabilities:
    output = "[\n" + ",\n".join(formatted_vulnerabilities) + "\n]\n"
else:
    output = "[]\n"

output_dir = Path("output")
output_dir.mkdir(exist_ok=True)
output_path = output_dir / f"{Path(args.slice).stem}.output.json"
output_path.write_text(output, encoding="utf-8")
