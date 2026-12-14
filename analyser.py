from flow import Flow
import debug


def analyse(ast, patterns):
    return Analyser(patterns).analyse(ast)


class Analyser:
    def __init__(self, patterns):
        self.patterns = patterns
        self.variables: dict[str, set[Flow]] = {}
        self.vulnerabilities = []
        self.results_by_key = {}

    def analyse(self, ast):
        debug.trace("start")
        for statement in ast["body"]:
            self.analyse_statement(statement)
        debug.trace("end", count=len(self.vulnerabilities))
        return self.vulnerabilities

    def analyse_statement(self, statement):
        match statement["type"]:
            case "ExpressionStatement":
                expression = statement["expression"]
                self.analyse_expression(expression)

    def analyse_expression(self, expression, depth=0) -> set[Flow]:
        line = expression["loc"]["start"]["line"]
        debug.trace("enter", depth, node_type=expression["type"], line=line)
        taint: set[Flow]

        match expression["type"]:
            case "AssignmentExpression":
                taint = self.analyse_assignment(expression, depth)

            case "CallExpression":
                taint = self.analyse_call(expression, depth)

            case "Identifier":
                variable = expression["name"]
                taint = self.read_taint(variable, line)

                debug.trace("read", depth, name=variable, taint=taint)

            case "UnaryExpression":
                taint = self.analyse_expression(expression["argument"], depth + 1)

            case "BinaryExpression":
                left_taint = self.analyse_expression(expression["left"], depth + 1)

                right_taint = self.analyse_expression(expression["right"], depth + 1)

                taint = left_taint | right_taint

            case "Literal":
                taint = set()
                debug.trace("constant", depth, value=expression["value"])

            case "MemberExpression":
                full_name = get_full_name(expression)
                taint = self.read_taint(full_name, line)

                debug.trace("field", depth, name=full_name, taint=taint)

            case _:
                taint = set()
                debug.trace("unsupported", depth)

        debug.trace("return", depth, taint=taint)
        return taint

    def read_taint(self, full_name, line) -> set[Flow]:
        taint = self.variables.get(full_name, set()).copy()

        for pattern in self.patterns:
            source_names = pattern.matching_names(pattern.sources, full_name)
            if not source_names and full_name not in self.variables:
                source_names = [full_name]

            for source_name in source_names:
                taint.add(
                    Flow(
                        pattern=pattern.vulnerability,
                        source=source_name,
                        source_line=line,
                    )
                )

        return taint

    def analyse_assignment(self, expression, depth=0) -> set[Flow]:
        variable = get_full_name(expression["left"])

        taint: set[Flow] = self.analyse_expression(expression["right"], depth + 1)

        line = expression["loc"]["start"]["line"]
        for pattern in self.patterns:
            for sink_name, _ in pattern.matching_sinks(variable):
                self.report_flows(pattern, sink_name, line, taint, depth)

        self.variables[variable] = taint.copy()
        debug.trace("store", depth, name=variable, taint=taint)
        return taint

    def analyse_call(self, expression, depth=0) -> set[Flow]:
        callee = expression["callee"]
        function_name = get_full_name(callee)
        line = expression["loc"]["start"]["line"]
        debug.trace("call", depth, name=function_name)

        argument_taints = [
            self.analyse_expression(argument, depth + 1)
            for argument in expression["arguments"]
        ]

        for pattern in self.patterns:
            for sink_name, positions in pattern.matching_sinks(function_name):
                for index, argument_taint in enumerate(argument_taints):
                    if positions is not None and index not in positions:
                        continue
                    self.report_flows(pattern, sink_name, line, argument_taint, depth)

        taint: set[Flow] = set()

        for argument_taint in argument_taints:
            taint.update(argument_taint)

        for pattern in self.patterns:
            sanitizer_names = pattern.matching_names(pattern.sanitizers, function_name)

            for sanitizer_name in sanitizer_names:
                sanitized_taint = set()

                for flow in taint:
                    if flow.pattern == pattern.vulnerability:
                        flow = flow.with_sanitizer(sanitizer_name, line)

                    sanitized_taint.add(flow)

                taint = sanitized_taint

        for pattern in self.patterns:
            for source_name in pattern.matching_names(pattern.sources, function_name):
                taint.add(
                    Flow(
                        pattern=pattern.vulnerability,
                        source=source_name,
                        source_line=line,
                    )
                )
                debug.trace(
                    "source", depth, name=source_name, pattern=pattern.vulnerability
                )

        return taint

    def report_flows(self, pattern, sink_name, line, taint, depth=0):
        for flow in taint:
            if flow.pattern != pattern.vulnerability:
                continue

            key = (
                pattern.vulnerability,
                flow.source,
                flow.source_line,
                sink_name,
                line,
            )

            debug.trace(
                "flow",
                depth,
                source=flow.source,
                source_line=flow.source_line,
                sink=sink_name,
                line=line,
            )
            if key not in self.results_by_key:
                result = {
                    "vulnerability": f"{pattern.vulnerability}_{len(self.vulnerabilities) + 1}",
                    "source": [flow.source, flow.source_line],
                    "sink": [sink_name, line],
                    "flows": [],
                }
                self.results_by_key[key] = result
                self.vulnerabilities.append(result)

            result = self.results_by_key[key]
            path = [
                "explicit",
                [
                    [name, sanitizer_line]
                    for name, sanitizer_line in sorted(flow.sanitizers)
                ],
            ]
            if path not in result["flows"]:
                result["flows"].append(path)


def get_full_name(node):
    match node["type"]:
        case "Identifier":
            return node["name"]

        case "MemberExpression":
            object_name = get_full_name(node["object"])
            property_name = node["property"]["name"]
            return f"{object_name}.{property_name}"
