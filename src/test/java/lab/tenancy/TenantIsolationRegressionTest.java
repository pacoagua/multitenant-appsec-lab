package lab.tenancy;

import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

/** Regression tests for VULN-2: IDOR on invoice lookup by id. */
@SpringBootTest
@AutoConfigureMockMvc
class TenantIsolationRegressionTest {

    @Autowired
    MockMvc mvc;

    // caller key, invoice id owned by a different tenant
    @ParameterizedTest
    @CsvSource({
            "acme-dev-key,    3",
            "acme-dev-key,    5",
            "globex-dev-key,  1",
            "globex-dev-key,  6",
            "initech-dev-key, 2",
            "initech-dev-key, 4"
    })
    void cannotReadAnotherTenantsInvoice(String apiKey, long foreignId) throws Exception {
        mvc.perform(get("/api/invoices/{id}", foreignId).header("X-API-Key", apiKey))
                .andExpect(status().isNotFound());
    }

    @ParameterizedTest
    @CsvSource({"acme-dev-key, 3", "globex-dev-key, 1"})
    void cannotMintShareLinkForAnotherTenantsInvoice(String apiKey, long foreignId) throws Exception {
        mvc.perform(get("/api/invoices/{id}/share-link", foreignId).header("X-API-Key", apiKey))
                .andExpect(status().isNotFound());
    }

    @Test
    void foreignIdLooksTheSameAsMissingId() throws Exception {
        mvc.perform(get("/api/invoices/999").header("X-API-Key", "acme-dev-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void ownerStillReadsOwnInvoice() throws Exception {
        mvc.perform(get("/api/invoices/1").header("X-API-Key", "acme-dev-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId", is("acme")));
    }
}
