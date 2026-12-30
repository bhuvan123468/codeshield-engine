package com.codeshield.detector;

import com.codeshield.entity.Vulnerability;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import java.util.function.Consumer;

public class CommandInjectionDetector {
    private final Consumer<Vulnerability> report;
    public CommandInjectionDetector(Consumer<Vulnerability> report) { this.report = report; }

    public void detect(CompilationUnit cu, String filePath) {
        cu.findAll(MethodCallExpr.class).forEach(methodCall -> {
            if (methodCall.getNameAsString().equals("exec")) {
                if (!methodCall.getArguments().isEmpty()) {
                    Expression firstArg = methodCall.getArgument(0);
                    if (firstArg instanceof BinaryExpr && ((BinaryExpr) firstArg).getOperator() == BinaryExpr.Operator.PLUS) {
                        reportVulnerability(methodCall.getBegin().get().line, filePath);
                    }
                }
            }
        });
    }

    private void reportVulnerability(int line, String filePath) {
        Vulnerability vuln = new Vulnerability();
        vuln.setVulnerabilityType("Command Injection");
        vuln.setLineNumber(line); vuln.setSeverity("CRITICAL");
        vuln.setCvssScore(9.8); vuln.setCweId("CWE-78"); vuln.setFilePath(filePath);
        report.accept(vuln);
    }
}