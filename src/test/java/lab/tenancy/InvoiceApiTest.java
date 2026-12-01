package lab.tenancy;

import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class InvoiceApiTest {

    @Autowired
    MockMvc mvc;

    @Test
    void rejectsRequestsWithoutApiKey() throws Exception {
        mvc.perform(get("/api/invoices")).andExpect(status().isUnauthorized());
    }

    @Test
    void rejectsUnknownApiKey() throws Exception {
        mvc.perform(get("/api/invoices").header("X-API-Key", "nope")).andExpect(status().isUnauthorized());
    }

    @Test
    void listReturnsOnlyCallersInvoices() throws Exception {
        mvc.perform(get("/api/invoices").header("X-API-Key", "acme-dev-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(2)))
                .andExpect(jsonPath("$[*].tenantId", everyItem(is("acme"))));
    }

    @Test
    void ownerCanReadOwnInvoice() throws Exception {
        mvc.perform(get("/api/invoices/3").header("X-API-Key", "globex-dev-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId", is("globex")));
    }

    @Test
    void searchMatchesCustomerWithinTenant() throws Exception {
        mvc.perform(get("/api/invoices/search").param("customer", "Coyote").header("X-API-Key", "acme-dev-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].id", is(2)));
    }
}
