def analyse(ast, patterns):
    variables: dict[str, set[tuple[str, int]]] = {}
    vulnerabilities = []

    print("=== Analysis ===")
    for statement in ast["body"]:
        analyse_statement(statement, patterns, variables, vulnerabilities)

    print(f"=== Flows: {len(vulnerabilities)} ===")
    return vulnerabilities


def analyse_statement(statement, patterns, variables, vulnerabilities):
    match statement["type"]:
        case "ExpressionStatement":
            expression = statement["expression"]
            analyse_expression(expression, patterns, variables, vulnerabilities)


def analyse_expression(expression, patterns, variables, vulnerabilities, depth=0) -> set[tuple[str, int]]:
    indent = "  " * depth
    line = expression["loc"]["start"]["line"]
    print(f"{indent}→ {expression['type']} (line {line})")
    taint: set[tuple[str, int]]

    match expression["type"]:
        case "AssignmentExpression":
            taint = analyse_assignment(
                expression, patterns, variables, vulnerabilities, depth
            )

        case "CallExpression":
            taint = analyse_call(
                expression, patterns, variables, vulnerabilities, depth
            )

        case "Identifier":
            variable = expression["name"]

            if variable in variables:
                taint = variables[variable].copy()
            else:
                taint = {(variable, line)}
            print(f"{indent}  read {variable}: {taint}")

        case "UnaryExpression":
            taint = analyse_expression(
                expression["argument"], patterns, variables, vulnerabilities, depth + 1
            )

        case "BinaryExpression":
            left_taint = analyse_expression(
                expression["left"], patterns, variables, vulnerabilities, depth + 1
            )

            right_taint = analyse_expression(
                expression["right"], patterns, variables, vulnerabilities, depth + 1
            )

            taint = left_taint | right_taint

        case "Literal":
            taint = set()
            print(f"{indent}  constant {expression['value']!r}")

        case "MemberExpression":
            full_name = get_full_name(expression)
            taint = set()

            for pattern in patterns:
                if full_name in pattern["sources"]:
                    taint.add((full_name, line))
            print(f"{indent}  field {full_name}: {taint}")

        case _:
            taint = set()
            print(f"{indent}  unsupported: using empty taint")

    print(f"{indent}← taint: {taint}")
    return taint


def analyse_assignment(expression, patterns, variables, vulnerabilities, depth=0) -> set[tuple[str, int]]:
    variable = expression["left"]["name"]

    taint: set[tuple[str, int]] = analyse_expression(
        expression["right"], patterns, variables, vulnerabilities, depth + 1
    )

    variables[variable] = taint.copy()
    print(f"{'  ' * depth}  store {variable}: {taint}")
    return taint


def analyse_call(expression, patterns, variables, vulnerabilities, depth=0) -> set[tuple[str, int]]:
    callee = expression["callee"]
    function_name = get_full_name(callee)
    indent = "  " * depth
    print(f"{indent}  call {function_name}()")

    for pattern in patterns:
        if function_name in pattern["sinks"]:
            for argument in expression["arguments"]:
                match argument["type"]:
                    case "Identifier":
                        variable = argument["name"]
                        taint = variables.get(variable, set())

                        for source_name, source_line in taint:
                            print(f"{indent}    flow: {source_name}:{source_line} → {function_name}:{expression['loc']['start']['line']}")
                            vulnerabilities.append({
                                "vulnerability": f'{pattern["vulnerability"]}_{len(vulnerabilities) + 1}',
                                "source": [source_name, source_line],
                                "sink": [function_name, expression["loc"]["start"]["line"]],
                                "flows": [["explicit", []]]
                            })
    taint: set[tuple[str, int]] = set()

    for pattern in patterns:
        if function_name in pattern["sources"]:
            line = expression["loc"]["start"]["line"]
            taint.add((function_name, line))
            print(f"{indent}  source: {function_name} ({pattern['vulnerability']})")

    return taint


def get_full_name(node):
    match node["type"]:
        case "Identifier":
            return node["name"]

        case "MemberExpression":
            object_name = get_full_name(node["object"])
            property_name = node["property"]["name"]
            return f"{object_name}.{property_name}"
