package com.codeshield.parser;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;

import java.io.FileInputStream;
import java.io.FileNotFoundException;

public class ASTParser {

    public void parseAndPrint(String filePath) {
        System.out.println("================================");
        System.out.println("  CODESHIELD AST PARSER v1.0");
        System.out.println("================================");
        System.out.println("Reading file: " + filePath);

        try (FileInputStream in = new FileInputStream(filePath)) {
            // 1. Initialize JavaParser
            JavaParser javaParser = new JavaParser();
            
            // 2. Parse the file into a CompilationUnit (the root of the AST)
            ParseResult<CompilationUnit> parseResult = javaParser.parse(in);

            if (parseResult.isSuccessful() && parseResult.getResult().isPresent()) {
                CompilationUnit cu = parseResult.getResult().get();
                System.out.println("\n✅ Parsing Successful!\n");

                // 3. Traverse the AST to find Classes and Methods
                cu.findAll(ClassOrInterfaceDeclaration.class).forEach(clazz -> {
                    System.out.println(" Found Class: " + clazz.getNameAsString());
                    
                    clazz.findAll(MethodDeclaration.class).forEach(method -> {
                        System.out.println("   ⚙️ Method: " + method.getNameAsString() + 
                                           " (Line " + method.getBegin().get().line + ")");
                    });
                });

            } else {
                System.out.println("\n❌ Parsing Failed!");
                parseResult.getProblems().forEach(problem -> 
                    System.out.println("Error: " + problem.getMessage())
                );
            }
        } catch (FileNotFoundException e) {
            System.out.println("\n❌ Error: File not found at " + filePath);
        } catch (Exception e) {
            System.out.println("\n❌ Unexpected Error: " + e.getMessage());
        }
    }
}