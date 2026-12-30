package com.codeshield.detector;

import com.codeshield.entity.Vulnerability;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.ConditionalExpr;
import com.github.javaparser.ast.expr.EnclosedExpr;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.StringLiteralExpr;

import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

public class HardcodedCredentialsDetector {
    private final Consumer<Vulnerability> report;
    private static final List<String> SENSITIVE_KEYWORDS = List.of("password", "passwd", "secret", "api_key", "apikey", "token", "auth");
    
    public HardcodedCredentialsDetector(Consumer<Vulnerability> report) { this.report = report; }

    public void detect(CompilationUnit cu, String filePath) {
        cu.findAll(VariableDeclarator.class).forEach(var -> {
            String name = var.getNameAsString().toLowerCase(Locale.ROOT);
            if (SENSITIVE_KEYWORDS.stream().anyMatch(name::contains)
                    && var.getInitializer().filter(this::hasHardcodedValue).isPresent()) {
                reportVulnerability(var.getBegin().orElseThrow().line, filePath);
            }
        });
    }

    private boolean hasHardcodedValue(Expression expression) {
        if (expression instanceof EnclosedExpr enclosed) {
            return hasHardcodedValue(enclosed.getInner());
        }
        if (expression instanceof ConditionalExpr conditional) {
            return hasHardcodedValue(conditional.getThenExpr())
                    || hasHardcodedValue(conditional.getElseExpr());
        }
        return expression instanceof StringLiteralExpr;
    }

    private void reportVulnerability(int line, String filePath) {
        Vulnerability vuln = new Vulnerability();
        vuln.setVulnerabilityType("Hardcoded Credentials");
        vuln.setLineNumber(line); vuln.setSeverity("HIGH");
        vuln.setCvssScore(7.5); vuln.setCweId("CWE-798"); vuln.setFilePath(filePath);
        report.accept(vuln);
    }
}