package com.codeshield.detector;

import com.codeshield.entity.Vulnerability;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.BinaryExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import java.util.function.Consumer;

public class PathTraversalDetector {
    private final Consumer<Vulnerability> report;
    public PathTraversalDetector(Consumer<Vulnerability> report) { this.report = report; }

    public void detect(CompilationUnit cu, String filePath) {
        cu.findAll(ObjectCreationExpr.class).forEach(obj -> {
            String typeName = obj.getTypeAsString();
            if (typeName.equals("File") || typeName.equals("FileInputStream")) {
                if (!obj.getArguments().isEmpty()) {
                    Expression firstArg = obj.getArgument(0);
                    if (firstArg instanceof BinaryExpr && ((BinaryExpr) firstArg).getOperator() == BinaryExpr.Operator.PLUS) {
                        reportVulnerability(obj.getBegin().get().line, filePath);
                    }
                }
            }
        });
    }

    private void reportVulnerability(int line, String filePath) {
        Vulnerability vuln = new Vulnerability();
        vuln.setVulnerabilityType("Path Traversal");
        vuln.setLineNumber(line); vuln.setSeverity("HIGH");
        vuln.setCvssScore(7.5); vuln.setCweId("CWE-22"); vuln.setFilePath(filePath);
        report.accept(vuln);
    }
}