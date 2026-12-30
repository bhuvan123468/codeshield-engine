package com.codeshield.samples;

import java.io.FileOutputStream;
import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.Statement;

public class TransactionProcessor {

    // Vulnerability 1: SQL Injection (Using executeUpdate instead of executeQuery)
    public void updateTransactionStatus(Connection conn, String txnId, String status) {
        try {
            Statement stmt = conn.createStatement();
            stmt.executeUpdate("UPDATE transactions SET status = '" + status + "' WHERE txn_id = " + txnId);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Vulnerability 2: Command Injection (Using curl instead of ping)
    public void notifyWebhook(String webhookUrl) {
        try {
            Runtime rt = Runtime.getRuntime();
            rt.exec("curl -X POST " + webhookUrl);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Vulnerability 3: Hardcoded Credentials (API Secret)
    public void authenticatePaymentGateway() {
        String gatewayUrl = "https://api.paymentgateway.com/v1/charge";
        String apiSecret = "sk_live_51Hx92kLmNpQrStUvWxYz"; 
        System.out.println("Authenticating with " + gatewayUrl);
    }

    // Vulnerability 4: Path Traversal (Using FileOutputStream instead of FileInputStream)
    public void saveReceipt(String receiptId) {
        try {
            FileOutputStream fos = new FileOutputStream("/var/www/receipts/" + receiptId + ".pdf");
            fos.write("Receipt Data".getBytes());
            fos.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Vulnerability 5: XSS (Using PrintWriter write instead of println)
    public void showErrorPage(PrintWriter out, String errorMessage) {
        // VULNERABLE: Direct output of user input into HTML
        out.write("<div class='error'>Transaction Failed: " + errorMessage + "</div>");
    }
}
