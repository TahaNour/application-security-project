package tn.supcom.traceit.api;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;

import jakarta.ws.rs.HttpMethod;

import static com.tngtech.archunit.lang.syntax
        .ArchRuleDefinition.methods;

@AnalyzeClasses(
        packages = "tn.supcom.traceit.api",
        importOptions = ImportOption.DoNotIncludeTests.class
)
public class SecurityAnnotationsTest {

    @ArchTest
    static final ArchRule every_endpoint_is_annotated =

            methods()
                    .that()
                    .areMetaAnnotatedWith(HttpMethod.class)

                    .should()
                    .beAnnotatedWith(RolesAllowed.class)

                    .orShould()
                    .beAnnotatedWith(PermitAll.class)

                    .orShould()
                    .beAnnotatedWith(DenyAll.class)

                    .because(
                        "SEC-AUTZ-01: every REST endpoint "
                        + "must declare an explicit access policy"
                    );
}