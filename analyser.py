from flow import Flow
import debug


def analyse(ast, patterns):
    return Analyser(patterns).analyse(ast)


class Analyser:
    def __init__(self, patterns):
        self.patterns = patterns
        self.implicit_patterns = {
            pattern.vulnerability for pattern in patterns if pattern.allows_implicit()
        }
        self.variables: dict[str, set[Flow]] = {}
        self.maybe_unassigned: set[str] = set()
        self.pc: set[Flow] = set()
        self.vulnerabilities = []
        self.results_by_key = {}

    def analyse(self, ast):
        debug.trace("start")
        for statement in ast["body"]:
            self.analyse_statement(statement)
        debug.trace("end", count=len(self.vulnerabilities))
        return self.vulnerabilities

    def copy_variables(self) -> dict[str, set[Flow]]:
        return {variable: taint.copy() for variable, taint in self.variables.items()}

    def merge_variables(self, left, right) -> dict[str, set[Flow]]:
        merged = {}

        for variable in left.keys() | right.keys():
            left_taint = left.get(variable, set())
            right_taint = right.get(variable, set())

            merged[variable] = left_taint | right_taint

        return merged

    def merge_unassigned(
        self, left, right, left_unassigned, right_unassigned
    ) -> set[str]:
        return left_unassigned | right_unassigned | (left.keys() ^ right.keys())

    def with_control_flow(self, taint: set[Flow]) -> set[Flow]:
        result = taint.copy()
        for control in self.pc:
            if control.pattern not in self.implicit_patterns:
                continue
            result.add(control.as_implicit())
            for value in taint:
                if (value.pattern, value.source, value.source_line) == (
                    control.pattern,
                    control.source,
                    control.source_line,
                ):
                    result.add(
                        Flow(
                            value.pattern,
                            value.source,
                            value.source_line,
                            value.sanitizers | control.sanitizers,
                            True,
                        )
                    )
        return result

    def analyse_statement(self, statement):
        match statement["type"]:
            case "ExpressionStatement":
                expression = statement["expression"]
                self.analyse_expression(expression)
            case "BlockStatement":
                for child in statement["body"]:
                    self.analyse_statement(child)
            case "IfStatement":
                self.analyse_if(statement)
            case "WhileStatement":
                self.analyse_while(statement)

    def analyse_if(self, statement):
        condition_taint = self.analyse_expression(statement["test"])

        previous_pc = self.pc.copy()
        self.pc = self.pc | condition_taint

        initial_variables = self.copy_variables()
        initial_unassigned = self.maybe_unassigned.copy()
        self.analyse_statement(statement["consequent"])

        then_variables = self.copy_variables()
        then_unassigned = self.maybe_unassigned.copy()

        self.variables = initial_variables
        self.maybe_unassigned = initial_unassigned

        if statement.get("alternate"):
            self.analyse_statement(statement["alternate"])

        else_variables = self.variables
        else_unassigned = self.maybe_unassigned

        self.variables = self.merge_variables(then_variables, else_variables)

        self.maybe_unassigned = self.merge_unassigned(
            then_variables, else_variables, then_unassigned, else_unassigned
        )
        self.pc = previous_pc

    def analyse_while(self, statement):
        previous_pc = self.pc.copy()
        initial_variables = self.copy_variables()
        initial_unassigned = self.maybe_unassigned.copy()

        while True:
            previous_variables = self.copy_variables()
            previous_unassigned = self.maybe_unassigned.copy()

            condition_taint = self.analyse_expression(statement["test"])

            self.pc = previous_pc | condition_taint
            self.analyse_statement(statement["body"])
            self.pc = previous_pc

            body_variables = self.variables
            body_unassigned = self.maybe_unassigned

            self.variables = self.merge_variables(initial_variables, body_variables)

            self.maybe_unassigned = self.merge_unassigned(
                initial_variables, body_variables, initial_unassigned, body_unassigned
            )
            if (
                self.variables == previous_variables
                and self.maybe_unassigned == previous_unassigned
            ):
                break
        self.analyse_expression(statement["test"])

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
                argument = expression["argument"]
                taint = self.analyse_expression(argument, depth + 1)
                if (
                    expression["operator"] == "delete"
                    and argument["type"] == "MemberExpression"
                ):
                    field = get_full_name(argument)
                    self.variables.pop(field, None)
                    self.maybe_unassigned.discard(field)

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
            if not source_names and (
                full_name not in self.variables or full_name in self.maybe_unassigned
            ):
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

        left_taint = set()
        if expression["operator"] != "=":
            left_taint = self.read_taint(
                variable, expression["left"]["loc"]["start"]["line"]
            )

        right_taint = self.analyse_expression(expression["right"], depth + 1)
        taint = self.with_control_flow(left_taint | right_taint)

        line = expression["loc"]["start"]["line"]
        for pattern in self.patterns:
            for sink_name, _ in pattern.matching_sinks(variable):
                self.report_flows(pattern, sink_name, line, taint, depth)

        self.variables[variable] = taint.copy()
        self.maybe_unassigned.discard(variable)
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
                sink_taint = set()
                for index, argument_taint in enumerate(argument_taints):
                    if positions is not None and index not in positions:
                        continue
                    sink_taint.update(argument_taint)
                self.report_flows(
                    pattern, sink_name, line, self.with_control_flow(sink_taint), depth
                )

        taint: set[Flow] = set()

        for argument_taint in argument_taints:
            taint.update(argument_taint)

        taint = self.with_control_flow(taint)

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
                "implicit" if flow.implicit else "explicit",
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
