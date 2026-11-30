package tn.supcom.traceit.api;

import jakarta.annotation.security.DenyAll;
import jakarta.ws.rs.HttpMethod;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultDenyTest {

    @Test
    void everyRestResourceMustDeclareDenyAll()
            throws Exception {

        Path classesRoot = Path.of(
                RestApp.class
                        .getProtectionDomain()
                        .getCodeSource()
                        .getLocation()
                        .toURI()
        );

        Path apiPackage = classesRoot.resolve(
                "tn/supcom/traceit/api"
        );

        List<Class<?>> resources = new ArrayList<>();
        List<String> violations = new ArrayList<>();

        try (var files = Files.walk(apiPackage)) {

            for (Path file : files
                    .filter(Files::isRegularFile)
                    .filter(p -> p.toString()
                            .endsWith(".class"))
                    .toList()) {

                String className = classesRoot
                        .relativize(file)
                        .toString()
                        .replace(
                            java.io.File.separatorChar, '.'
                        )
                        .replaceFirst("\\.class$", "");

                Class<?> type = Class.forName(
                        className,
                        false,
                        RestApp.class.getClassLoader()
                );

                if (type.isInterface()
                        || Modifier.isAbstract(
                            type.getModifiers()
                        )) {

                    continue;
                }

                boolean hasRestPath =
                        type.isAnnotationPresent(
                            jakarta.ws.rs.Path.class
                        );

                boolean hasRestMethods =
                        Arrays.stream(type.getMethods())
                            .anyMatch(method ->
                                Arrays.stream(
                                    method.getAnnotations()
                                ).anyMatch(annotation ->
                                    annotation.annotationType()
                                        .isAnnotationPresent(
                                            HttpMethod.class
                                        )
                                )
                            );

                if (hasRestPath || hasRestMethods) {

                    resources.add(type);

                    if (type.getDeclaredAnnotation(
                            DenyAll.class
                        ) == null) {

                        violations.add(type.getName());
                    }
                }
            }
        }

        assertFalse(
                resources.isEmpty(),
                "No REST resources were discovered"
        );

        assertTrue(
                violations.isEmpty(),
                "SEC-AUTZ-01: REST resources missing "
                        + "@DenyAll: " + violations
        );
    }
}