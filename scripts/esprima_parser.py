import esprima
import argparse
import json

parser = argparse.ArgumentParser(description="A simple script to demonstrate argparse.")

parser.add_argument("-i", "--input", type=str, required=True, help="The name of the input file to read")
parser.add_argument("-o", "--output", type=str, default=False, help="The name of the output file to write")
parser.add_argument("-p", "--parser", action="store_true", help="parse javascript file")
parser.add_argument("--json", action="store_true", help="loads a json file")

args = parser.parse_args()

assert not(args.parser and args.json)


if args.parser:
    with open(args.input, 'r') as f:
        program = f.read().strip()
        program = esprima.parseScript(program, loc = True).toDict()

if args.json:
    with open(args.input, "r") as f:
        program = json.load(f)


if args.output:
    with open(args.output, "w") as g:
        json.dump(program, g, indent=4)
        g.write("\n")
else:
    print(program)

