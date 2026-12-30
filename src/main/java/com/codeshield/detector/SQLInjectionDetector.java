package com.codeshield.detector;

import com.codeshield.entity.Vulnerability;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import java.util.function.Consumer;

public class SQLInjectionDetector {

    private final Consumer<Vulnerability> report;

    public SQLInjectionDetector(Consumer<Vulnerability> report) {
        this.report = report;
    }

    public void detect(CompilationUnit cu, String filePath) {
        cu.findAll(MethodCallExpr.class).forEach(methodCall -> {
            String methodName = methodCall.getNameAsString();

            if (methodName.equals("executeQuery") || methodName.equals("executeUpdate")) {
                if (!methodCall.getArguments().isEmpty()) {
                    Expression firstArg = methodCall.getArgument(0);
                    if (firstArg instanceof BinaryExpr) {
                        BinaryExpr binExpr = (BinaryExpr) firstArg;
                        if (binExpr.getOperator() == BinaryExpr.Operator.PLUS) {
                            
                            int line = methodCall.getBegin().get().line;
                            reportVulnerability(line, filePath);
                        }
                    }
                }
            }
        });
    }

    private void reportVulnerability(int line, String filePath) {
        Vulnerability vuln = new Vulnerability();
        vuln.setVulnerabilityType("SQL Injection");
        vuln.setLineNumber(line);
        vuln.setSeverity("CRITICAL");
        vuln.setCvssScore(9.1);
        vuln.setCweId("CWE-89");
        vuln.setFilePath(filePath);

        report.accept(vuln);
    }
}