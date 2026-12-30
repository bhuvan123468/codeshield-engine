package com.codeshield.service;

import com.codeshield.entity.Vulnerability;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class PatchValidationService {

    private final ScanService scanService;

    public PatchValidationService(ScanService scanService) {
        this.scanService = scanService;
    }

    public Map<String, Object> validatePatch(String originalVulnType, String patchedCode) {
        Map<String, Object> result = new HashMap<>();
        int safetyScore = 100;
        String status;

        try {
            List<Vulnerability> newVulns = scanService.scanSource(patchedCode);

            // --- CVSS-WEIGHTED SAFETY SCORE ALGORITHM ---

            // Check 1: Remediation (Max 50 points deduction)
            // Did the original bug disappear?
            List<Vulnerability> remainingOriginalVulns = newVulns.stream()
                    .filter(v -> v.getVulnerabilityType().equalsIgnoreCase(originalVulnType))
                    .toList();

            if (!remainingOriginalVulns.isEmpty()) {
                // It's still there! Deduct points based on its CVSS score.
                double maxCvss = remainingOriginalVulns.stream()
                        .mapToDouble(Vulnerability::getCvssScore)
                        .max().orElse(0.0);
                
                // Formula: (CVSS / 10.0) * 50. Example: CVSS 9.1 -> 45.5 points deducted.
                int deduction = (int) ((maxCvss / 10.0) * 50);
                safetyScore -= deduction;
            }

            // Check 2: No Regressions (Max 30 points deduction)
            // Did the AI introduce NEW types of vulnerabilities?
            List<Vulnerability> newRegressionVulns = newVulns.stream()
                    .filter(v -> !v.getVulnerabilityType().equalsIgnoreCase(originalVulnType))
                    .toList();

            if (!newRegressionVulns.isEmpty()) {
                // Sum up the CVSS scores of the NEW bugs.
                double sumCvss = newRegressionVulns.stream()
                        .mapToDouble(Vulnerability::getCvssScore)
                        .sum();
                
                // Cap the sum at 10.0 so we don't deduct more than 30 points total.
                double cappedSum = Math.min(sumCvss, 10.0);
                int deduction = (int) ((cappedSum / 10.0) * 30);
                safetyScore -= deduction;
            }

            // Check 3: Structural Integrity (20 points)
            // If the code parsed successfully, we give the full 20 points.

            // Ensure score doesn't go below 0
            safetyScore = Math.max(0, safetyScore);

            // Final Status Determination
            if (safetyScore < 50) {
                status = "UNSAFE";
            } else if (!newVulns.isEmpty()) {
                status = "NEEDS REVIEW";
            } else {
                status = "SAFE";
            }

            // Build the JSON response
            result.put("safetyScore", safetyScore);
            result.put("status", status);
            result.put("vulnerabilitiesFound", newVulns.size());
            result.put("originalVulnerabilityFixed", remainingOriginalVulns.isEmpty());

        } catch (Exception e) {
            result.put("error", "Failed to validate patch: " + e.getMessage());
            result.put("safetyScore", 0);
            result.put("status", "ERROR");
        }

        return result;
    }
}