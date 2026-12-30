# JavaScript Taint Analyzer

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![Esprima 4.0.1](https://img.shields.io/badge/Esprima-4.0.1-176557)
![JavaScript AST](https://img.shields.io/badge/JavaScript-AST-F0D85C?labelColor=343941)

A static analyzer written in **Python** that tracks how data influences values
in JavaScript without executing the program. It uses **Esprima** to parse the
source into an abstract syntax tree and records data flows as JSON.

Developed for the Software Security course at Instituto Superior Técnico.

## Quick start

Use Python 3.10 or newer. From the repository root, create a virtual environment
and check that Esprima can parse the first assignment in the example below.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -c 'import esprima; print(esprima.parseScript("label = preference;").body[0].expression.type)'
```

The parser prints `AssignmentExpression`. This checks the parser setup only.
The [expected outputs](resources/expected) show the analyzer's JSON format.

## What counts as a data flow?

A value can influence a result even when the program never copies it directly.
Consider two ways to set a display preference.

```js
label = preference;

theme = "light";
if (preference == "dark") {
    theme = "dark";
}
```

- **Explicit flow:** `label` receives the value of `preference` directly.
- **Implicit flow:** `theme` only receives string literals, but `preference`
  determines which one it gets.

The analyzer tracks these dependencies separately. Each analysis pattern
specifies whether to include implicit flows.

## How the analysis works

[The analyzer](analyser.py) keeps a set of possible flows for each variable.
At an `if` statement, it analyzes both branches and merges their results,
including whether a variable might still be unassigned. For a `while` loop,
it repeats the analysis until the tracked state stops changing.

Each [flow](flow.py) is an immutable record of its origin, source line,
sanitizers encountered and whether the dependency is implicit.
[Patterns](pattern.py) define the sources, sanitizers and sinks of interest.

## Scope and validation

This academic project covers a subset of JavaScript, including assignments,
calls, property access, conditionals and `while` loops. Merging branches
preserves possible flows, so a reported dependency may not occur at runtime.

The repository includes [JavaScript snippets](resources/slices),
[analysis patterns](resources/patterns) and [24 expected JSON outputs](resources/expected).
The [validation script](scripts/validate.py) compares results against these fixtures.
