package com.codeshield.service;

import com.codeshield.detector.*;
import com.codeshield.entity.Vulnerability;
import com.codeshield.repository.VulnerabilityRepository;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.List;

@Service
public class ScanService {

    private final VulnerabilityRepository repository;

    public ScanService(VulnerabilityRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public synchronized String scanFile(String filePath) {
        try (FileInputStream input = new FileInputStream(filePath)) {
            List<Vulnerability> findings = findVulnerabilities(new JavaParser().parse(input), filePath);

            // Keep the latest successful scan for the saved file.
            repository.deleteByFilePath(filePath);
            repository.saveAll(findings);
            return "Scan completed successfully for: " + filePath;
        } catch (Exception e) {
            throw new IllegalStateException("Scan failed: " + e.getMessage(), e);
        }
    }

    List<Vulnerability> scanSource(String source) {
        return findVulnerabilities(new JavaParser().parse(source), null);
    }

    private List<Vulnerability> findVulnerabilities(ParseResult<CompilationUnit> parsed, String filePath) {
        if (!parsed.isSuccessful() || parsed.getResult().isEmpty()) {
            throw new IllegalArgumentException("Failed to parse Java file.");
        }

        CompilationUnit source = parsed.getResult().orElseThrow();
        List<Vulnerability> findings = new ArrayList<>();
        new SQLInjectionDetector(findings::add).detect(source, filePath);
        new CommandInjectionDetector(findings::add).detect(source, filePath);
        new HardcodedCredentialsDetector(findings::add).detect(source, filePath);
        new PathTraversalDetector(findings::add).detect(source, filePath);
        new XSSDetector(findings::add).detect(source, filePath);
        return findings;
    }

    public List<Vulnerability> getAllVulnerabilities() {
        return repository.findAll();
    }
}