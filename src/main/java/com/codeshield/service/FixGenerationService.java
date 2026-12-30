package com.codeshield.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.util.HashMap;
import java.util.Map;

@Service
public class FixGenerationService {

    @Value("${ollama.api.url}")
    private String ollamaApiUrl;

    @Value("${ollama.model.name}")
    private String modelName;

    public Map<String, String> generateFix(String vulnType, String originalCode) {
        Map<String, String> response = new HashMap<>();

        try {
            RestTemplate restTemplate = new RestTemplate();

            // 1. Craft the "Prompt Engineering" for the AI
            String prompt = "You are a secure Java coding assistant. Fix the following " + vulnType + 
                            " vulnerability in the code below. Return ONLY the raw Java code, no markdown formatting (no ```java), no explanations.\n\nCode:\n" + originalCode;

            // 2. Create the JSON payload that Ollama expects
            Map<String, Object> payload = new HashMap<>();
            payload.put("model", modelName);
            payload.put("prompt", prompt);
            payload.put("stream", false); // Tells Ollama to wait and send the full text at once

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);
            HttpEntity<Map<String, Object>> requestEntity = new HttpEntity<>(payload, headers);

            // 3. Call the Local Ollama API
            System.out.println("🦙 Asking Ollama (" + modelName + ") to fix " + vulnType + "...");
            ResponseEntity<Map> ollamaResponse = restTemplate.exchange(ollamaApiUrl, HttpMethod.POST, requestEntity, Map.class);

            // 4. Parse the AI's response
            if (ollamaResponse.getBody() != null && ollamaResponse.getBody().containsKey("response")) {
                String fixedCode = (String) ollamaResponse.getBody().get("response");
                
                // Clean up any accidental markdown backticks the AI might add
                fixedCode = fixedCode.replace("```java", "").replace("```", "").trim();
                
                response.put("status", "SUCCESS");
                response.put("fixedCode", fixedCode);
            } else {
                response.put("status", "ERROR");
                response.put("fixedCode", "AI failed to generate a response.");
            }

        } catch (Exception e) {
            response.put("status", "ERROR");
            response.put("fixedCode", "Failed to connect to Ollama: " + e.getMessage());
            e.printStackTrace();
        }

        return response;
    }
}