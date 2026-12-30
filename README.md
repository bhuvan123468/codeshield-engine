# CodeShield Engine

The Java 17 and Spring Boot backend for [CodeShield IDE](https://github.com/bhuvan123468/codeshield-desktop) parses Java source with JavaParser. Its five rules flag potential SQL injection, command injection, hardcoded credentials, path traversal and cross-site scripting.

A successful scan replaces the previous findings for that file in MySQL. A parse failure preserves the last successful result. When a developer requests a fix, Ollama proposes a revision. The engine checks it in memory and reports a CVSS-weighted score. The desktop runs javac and displays the diff before saving.

## Local setup

Install JDK 17, Maven and MySQL. Create a database named `codeshield_db` and grant your local application user access. From the repository root run

```powershell
Copy-Item src/main/resources/application.properties.example src/main/resources/application.properties
```

Set the MySQL username and password in the local copy. Git ignores this file. For AI suggestions, start Ollama and run `ollama pull llama3.2`. The example configuration uses port 11434 for Ollama.

```powershell
mvn test
mvn spring-boot:run
```

Connect the desktop to `http://localhost:8080`. Use this prototype on a trusted local machine. API authentication and workspace restrictions remain future work.

## Results in the desktop IDE

In the Phase 1 demonstration, the first scan identified a hardcoded test credential on line 4. The compiler accepted the Java file.

![Dashboard showing one finding and a score of 63 out of 100](docs/scan.png)

After the developer saved the reviewed change, the rescan returned zero findings. This result covers the five implemented rules.

![Saved-file score of 100 after the rescan](docs/rescan.png)
