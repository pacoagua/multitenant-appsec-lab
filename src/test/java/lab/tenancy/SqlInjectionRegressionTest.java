package lab.tenancy;

import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

/** Regression tests for VULN-1: SQL injection in invoice search. */
@SpringBootTest
@AutoConfigureMockMvc
class SqlInjectionRegressionTest {

    @Autowired
    MockMvc mvc;

    @ParameterizedTest
    @ValueSource(strings = {
            "x' OR 1=1 --",
            "' OR '1'='1",
            "x' UNION SELECT id, tenant_id, customer, amount, status FROM invoices --",
            "%",
            "_"
    })
    void injectionPayloadsDoNotLeakOtherTenants(String payload) throws Exception {
        mvc.perform(get("/api/invoices/search").param("customer", payload).header("X-API-Key", "acme-dev-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Coyote", "E. Coy", "Wile"})
    void legitimateSearchStillWorks(String term) throws Exception {
        mvc.perform(get("/api/invoices/search").param("customer", term).header("X-API-Key", "acme-dev-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[*].tenantId", everyItem(is("acme"))));
    }
}
