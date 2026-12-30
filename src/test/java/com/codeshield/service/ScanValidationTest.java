package com.codeshield.service;

import com.codeshield.entity.Vulnerability;
import com.codeshield.repository.VulnerabilityRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

// Real Spring service proxies and JPA transactions against an isolated H2 DB.
// Tests themselves do not wrap service calls in a transaction.
@DataJpaTest(properties = "spring.jpa.hibernate.ddl-auto=create-drop")
@Import({ScanService.class, PatchValidationService.class})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class ScanValidationTest {
    private static final String CREDENTIAL = "class Demo { String password = \"secret\"; }";
    private static final String SQL = "class Demo { void run() { stmt.executeQuery(\"SELECT \" + input); } }";
    private static final String MEDIUM = "class Demo { void run() { System.out.println(\"hello \" + input); } }";
    private static final String CLEAN = "class Demo {}";

    @Autowired ScanService scanner;
    @Autowired PatchValidationService validator;
    @Autowired VulnerabilityRepository repository;
    @Autowired JdbcTemplate jdbc;
    @TempDir Path directory;

    @AfterEach
    void cleanup() {
        jdbc.execute("ALTER TABLE vulnerabilities DROP CONSTRAINT IF EXISTS test_cvss_limit");
        repository.deleteAll();
    }

    private Path scan(String name, String source) throws Exception {
        Path file = directory.resolve(name);
        Files.writeString(file, source);
        scanner.scanFile(file.toString());
        return file;
    }

    private List<Vulnerability> findings(Path file) {
        return repository.findByFilePath(file.toString());
    }

    @Test
    void successfulRescansReplaceFindingsAndCleanRescansClearOnlyTheirFile() throws Exception {
        Path first = scan("Demo.java", CREDENTIAL);
        Path other = scan("Other.java", CREDENTIAL);
        Long previousId = findings(first).get(0).getId();
        scanner.scanFile(first.toString());
        assertEquals(1, findings(first).size());
        assertNotEquals(previousId, findings(first).get(0).getId());
        Files.writeString(first, SQL);
        scanner.scanFile(first.toString());
        assertEquals(List.of("SQL Injection"), findings(first).stream()
                .map(Vulnerability::getVulnerabilityType).toList());
        Files.writeString(first, CLEAN);
        scanner.scanFile(first.toString());
        assertTrue(findings(first).isEmpty());
        assertEquals(1, findings(other).size());
    }

    @Test
    void parseAndReadFailuresPreserveLastSuccessfulScan() throws Exception {
        Path file = scan("Demo.java", CREDENTIAL);
        Long id = findings(file).get(0).getId();
        Files.writeString(file, "class Demo { broken syntax");
        assertThrows(IllegalStateException.class, () -> scanner.scanFile(file.toString()));
        assertEquals(id, findings(file).get(0).getId());
        Files.delete(file);
        assertThrows(IllegalStateException.class, () -> scanner.scanFile(file.toString()));
        assertEquals(id, findings(file).get(0).getId());
    }

    @Test
    void persistenceFailureRollsBackReplacement() throws Exception {
        Path file = scan("Demo.java", CREDENTIAL);
        Long id = findings(file).get(0).getId();
        jdbc.execute("ALTER TABLE vulnerabilities ADD CONSTRAINT test_cvss_limit CHECK (cvss_score < 9)");
        Files.writeString(file, SQL);
        assertThrows(RuntimeException.class, () -> scanner.scanFile(file.toString()));
        assertEquals(List.of(id), findings(file).stream().map(Vulnerability::getId).toList());
        assertEquals("Hardcoded Credentials", findings(file).get(0).getVulnerabilityType());
    }

    @Test
    void validationNeverChangesStoredFindingsEvenForMalformedProposals() throws Exception {
        Path file = scan("Demo.java", CREDENTIAL);
        Vulnerability before = findings(file).get(0);
        for (int i = 0; i < 3; i++) {
            validator.validatePatch("Hardcoded Credentials", CREDENTIAL);
            validator.validatePatch("Hardcoded Credentials", CLEAN);
            Map<String, Object> invalid = validator.validatePatch("Hardcoded Credentials", "class Demo {");
            assertEquals("ERROR", invalid.get("status"));
            assertEquals(0, invalid.get("safetyScore"));
        }
        List<Vulnerability> after = repository.findAll();
        assertEquals(1, after.size());
        assertEquals(before.getId(), after.get(0).getId());
        assertEquals(before.getTimestamp(), after.get(0).getTimestamp());
        assertEquals(file.toString(), after.get(0).getFilePath());
    }

    @Test
    void mediumFindingRequiresReviewEvenWhenScoreIs82() {
        Map<String, Object> result = validator.validatePatch("SQL Injection", MEDIUM);
        assertEquals(82, result.get("safetyScore"));
        assertEquals("NEEDS REVIEW", result.get("status"));
        assertEquals(1, result.get("vulnerabilitiesFound"));
        assertEquals(true, result.get("originalVulnerabilityFixed"));
    }

    @Test
    void cleanProposalIsSafeAndOriginalFindingStillRequiresReview() {
        Map<String, Object> clean = validator.validatePatch("SQL Injection", CLEAN);
        assertEquals("SAFE", clean.get("status"));
        assertEquals(100, clean.get("safetyScore"));
        assertEquals(0, clean.get("vulnerabilitiesFound"));
        assertEquals(true, clean.get("originalVulnerabilityFixed"));
        Map<String, Object> remaining = validator.validatePatch("Hardcoded Credentials", CREDENTIAL);
        assertEquals("NEEDS REVIEW", remaining.get("status"));
        assertEquals(false, remaining.get("originalVulnerabilityFixed"));
    }

    @Test
    void inMemoryScanCollectsAllFiveDetectorTypesWithoutPersisting() throws Exception {
        String sample = Files.readString(Path.of("src/main/resources/samples/VulnerableSample.java"));
        List<Vulnerability> findings = scanner.scanSource(sample);
        assertEquals(6, findings.size());
        assertEquals(Set.of("SQL Injection", "Command Injection", "Hardcoded Credentials",
                        "Path Traversal", "Cross-Site Scripting (XSS)"),
                findings.stream().map(Vulnerability::getVulnerabilityType).collect(Collectors.toSet()));
        assertTrue(findings.stream().allMatch(v -> v.getId() == null && v.getFilePath() == null));
        assertEquals(0, repository.count());
    }

    @Test
    void suppliedPatchDetectsEnclosedAndConditionalCredentials() {
        String source = "class Demo { String password = (\"secret\"); "
                + "String token = enabled ? System.getenv(\"TOKEN\") : \"fallback\"; }";
        Map<String, Object> result = validator.validatePatch("Hardcoded Credentials", source);
        assertEquals(2, result.get("vulnerabilitiesFound"));
        assertEquals(false, result.get("originalVulnerabilityFixed"));
    }
}
