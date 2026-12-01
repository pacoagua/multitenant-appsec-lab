// Test fixture for tenant-filter.yaml. Run with: semgrep --test .semgrep/rules
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

class TenantFilterFixture {

    private JdbcTemplate jdbc;
    private NamedParameterJdbcTemplate named;

    void bad(long id, String tenantId) {
        // ruleid: jdbc-query-missing-tenant-filter
        jdbc.query("SELECT id, tenant_id, customer FROM invoices WHERE id = ?", MAPPER, id);

        // tenant_id in the SELECT list is not a filter
        // ruleid: jdbc-query-missing-tenant-filter
        jdbc.queryForObject("SELECT tenant_id FROM invoices WHERE id = ?", String.class, id);

        // ruleid: jdbc-query-missing-tenant-filter
        jdbc.update("UPDATE invoices SET status = 'PAID' WHERE id = ?", id);

        // ruleid: jdbc-query-missing-tenant-filter
        jdbc.update("DELETE FROM invoices WHERE id = ?", id);

        // ruleid: jdbc-query-missing-tenant-filter
        jdbc.queryForList("select * from invoices");

        // ruleid: jdbc-query-missing-tenant-filter
        named.query("SELECT * FROM invoices WHERE id = :id", Map.of("id", id), MAPPER);

        // ruleid: jdbc-query-missing-tenant-filter
        jdbc.query("SELECT c.name FROM customers c JOIN invoices i ON i.customer_id = c.id WHERE c.id = ?", MAPPER, id);
    }

    void good(long id, String tenantId) {
        // ok: jdbc-query-missing-tenant-filter
        jdbc.query("SELECT * FROM invoices WHERE id = ? AND tenant_id = ?", MAPPER, id, tenantId);

        // ok: jdbc-query-missing-tenant-filter
        jdbc.query("SELECT * FROM invoices WHERE tenant_id = ? ORDER BY id", MAPPER, tenantId);

        // ok: jdbc-query-missing-tenant-filter
        jdbc.update("UPDATE invoices SET status = 'PAID' WHERE id = ? AND tenant_id = ?", id, tenantId);

        // ok: jdbc-query-missing-tenant-filter
        named.query("SELECT * FROM invoices WHERE tenant_id = :tenant AND id = :id", params, MAPPER);

        // Global tables are out of scope
        // ok: jdbc-query-missing-tenant-filter
        jdbc.queryForList("SELECT id FROM tenants WHERE api_key = ?", String.class, apiKey);

        // INSERTs are not checked (tenant_id is a column value, not a predicate)
        // ok: jdbc-query-missing-tenant-filter
        jdbc.update("INSERT INTO invoices (id, tenant_id) VALUES (?, ?)", id, tenantId);

        // Not a JdbcTemplate
        // ok: jdbc-query-missing-tenant-filter
        someOtherClient.query("SELECT * FROM invoices WHERE id = ?");
    }
}
