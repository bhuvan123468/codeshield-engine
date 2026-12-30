package com.codeshield.samples;

import java.io.FileInputStream;
import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.Statement;

public class VulnerableSample {
    
    // Vulnerability 1: SQL Injection
    public void getUserData(Connection conn, String userId) {
        try {
            Statement stmt = conn.createStatement();
            stmt.executeQuery("SELECT * FROM users WHERE id = '" + userId + "'");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Vulnerability 2: Command Injection
    public void pingServer(String ipAddress) {
        try {
            Runtime rt = Runtime.getRuntime();
            rt.exec("ping -c 4 " + ipAddress);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Vulnerability 3: Hardcoded Credentials
    public void connectToDatabase() {
        String dbUrl = "jdbc:mysql://localhost:3306/mydb";
        String dbPassword = "SuperSecretPassword123!"; 
        System.out.println("Connecting to " + dbUrl);
    }

    // Vulnerability 4: Path Traversal
    public void downloadFile(String fileName) {
        try {
            FileInputStream fis = new FileInputStream("/var/www/uploads/" + fileName);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Vulnerability 5: XSS (Cross-Site Scripting)
    public void showUserProfile(PrintWriter out, String userName) {
        // VULNERABLE: Direct output of user input into HTML
        out.println("<h1>Welcome, " + userName + "</h1>");
    }
}