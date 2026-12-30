package com.codeshield.controller;

import com.codeshield.entity.Vulnerability;
import com.codeshield.repository.VulnerabilityRepository;
import com.codeshield.service.FixGenerationService;
import com.codeshield.service.PatchValidationService;
import com.codeshield.service.ScanService;
import org.springframework.web.bind.annotation.*;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

@RestController
@RequestMapping("/api")
public class ScanController {

    private final ScanService scanService;
    private final PatchValidationService patchValidationService;
    private final FixGenerationService fixGenerationService;
    private final VulnerabilityRepository vulnerabilityRepository; // NEW

    public ScanController(ScanService scanService, 
                          PatchValidationService patchValidationService,
                          FixGenerationService fixGenerationService,
                          VulnerabilityRepository vulnerabilityRepository) { // NEW
        this.scanService = scanService;
        this.patchValidationService = patchValidationService;
        this.fixGenerationService = fixGenerationService;
        this.vulnerabilityRepository = vulnerabilityRepository;
    }

    @PostMapping("/scan")
    public String triggerScan(@RequestBody ScanRequest request) {
        return scanService.scanFile(request.getFilePath());
    }

    @GetMapping("/vulnerabilities")
    public List<Vulnerability> getVulnerabilities() {
        return scanService.getAllVulnerabilities();
    }

    @PostMapping("/validate-patch")
    public Map<String, Object> validatePatch(@RequestBody PatchRequest request) {
        return patchValidationService.validatePatch(request.getOriginalVulnType(), request.getPatchedCode());
    }

    @PostMapping("/generate-fix")
    public Map<String, String> generateFix(@RequestBody FixRequest request) {
        return fixGenerationService.generateFix(request.getVulnType(), request.getOriginalCode());
    }

    @PostMapping("/auto-fix-and-validate")
    public Map<String, Object> autoFixAndValidate(@RequestBody FixRequest request) {
        Map<String, String> generationResult = fixGenerationService.generateFix(request.getVulnType(), request.getOriginalCode());
        String fixedCode = generationResult.get("fixedCode");
        Map<String, Object> validationResult = patchValidationService.validatePatch(request.getVulnType(), fixedCode);
        validationResult.put("fixedCode", fixedCode);
        return validationResult;
    }

    // --- NEW ENDPOINT: SMART FIX ---
    @PostMapping("/smart-fix")
    public Map<String, Object> smartFix(@RequestBody SmartFixRequest request) {
        System.out.println(" Starting Smart Fix for: " + request.getFilePath());
        
        try {
            // 1. Scan the file to populate the database
            scanService.scanFile(request.getFilePath());

            // 2. Ask the database what vulnerabilities were found in this specific file
            List<Vulnerability> vulns = vulnerabilityRepository.findByFilePath(request.getFilePath());

            if (vulns.isEmpty()) {
                return Map.of("status", "NO_VULNERABILITIES_FOUND", "message", "Code is clean!");
            }

            // 3. Find the MOST DANGEROUS vulnerability (Highest CVSS Score)
            Vulnerability worstVuln = vulns.stream()
                    .max(Comparator.comparingDouble(Vulnerability::getCvssScore))
                    .get();

            System.out.println("🎯 Targeting most critical bug: " + worstVuln.getVulnerabilityType() + " (CVSS: " + worstVuln.getCvssScore() + ")");

            // 4. Read the original code from the file
            String originalCode = new String(Files.readAllBytes(Paths.get(request.getFilePath())));

            // 5. Generate the fix and validate it automatically
            Map<String, String> genResult = fixGenerationService.generateFix(worstVuln.getVulnerabilityType(), originalCode);
            String fixedCode = genResult.get("fixedCode");
            
            Map<String, Object> valResult = patchValidationService.validatePatch(worstVuln.getVulnerabilityType(), fixedCode);
            
            // 6. Combine everything for the frontend
            valResult.put("fixedCode", fixedCode);
            valResult.put("targetedVulnerability", worstVuln.getVulnerabilityType());
            valResult.put("originalCvssScore", worstVuln.getCvssScore());

            return valResult;

        } catch (Exception e) {
            return Map.of("status", "ERROR", "message", e.getMessage());
        }
    }

    // --- Request Helper Classes ---
    public static class ScanRequest {
        private String filePath;
        public String getFilePath() { return filePath; }
        public void setFilePath(String filePath) { this.filePath = filePath; }
    }

    public static class PatchRequest {
        private String originalVulnType; 
        private String patchedCode;      
        public String getOriginalVulnType() { return originalVulnType; }
        public void setOriginalVulnType(String originalVulnType) { this.originalVulnType = originalVulnType; }
        public String getPatchedCode() { return patchedCode; }
        public void setPatchedCode(String patchedCode) { this.patchedCode = patchedCode; }
    }

    public static class FixRequest {
        private String vulnType;
        private String originalCode;
        public String getVulnType() { return vulnType; }
        public void setVulnType(String vulnType) { this.vulnType = vulnType; }
        public String getOriginalCode() { return originalCode; }
        public void setOriginalCode(String originalCode) { this.originalCode = originalCode; }
    }

    // NEW Request Class for Smart Fix
    public static class SmartFixRequest {
        private String filePath;
        public String getFilePath() { return filePath; }
        public void setFilePath(String filePath) { this.filePath = filePath; }
    }
}