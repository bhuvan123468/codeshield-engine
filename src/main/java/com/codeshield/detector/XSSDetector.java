package com.codeshield.detector;

import com.codeshield.entity.Vulnerability;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import java.util.function.Consumer;

public class XSSDetector {
    private final Consumer<Vulnerability> report;
    public XSSDetector(Consumer<Vulnerability> report) { this.report = report; }

    public void detect(CompilationUnit cu, String filePath) {
        cu.findAll(MethodCallExpr.class).forEach(methodCall -> {
            String name = methodCall.getNameAsString();
            if (name.equals("println") || name.equals("print") || name.equals("write")) {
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
        vuln.setVulnerabilityType("Cross-Site Scripting (XSS)");
        vuln.setLineNumber(line); vuln.setSeverity("MEDIUM");
        vuln.setCvssScore(6.1); vuln.setCweId("CWE-79"); vuln.setFilePath(filePath);
        report.accept(vuln);
    }
}