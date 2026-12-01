package lab.tenancy.invoice;

import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

@Repository
public class InvoiceRepository {

    private static final RowMapper<Invoice> MAPPER = (rs, rowNum) -> new Invoice(
            rs.getLong("id"),
            rs.getString("tenant_id"),
            rs.getString("customer"),
            rs.getBigDecimal("amount"),
            rs.getString("status"));

    private final JdbcTemplate jdbc;

    public InvoiceRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Invoice> findAllForTenant(String tenantId) {
        return jdbc.query(
                "SELECT id, tenant_id, customer, amount, status FROM invoices WHERE tenant_id = ? ORDER BY id",
                MAPPER, tenantId);
    }

    // Fixed VULN-2: the lookup is scoped to the caller's tenant in SQL, so another tenant's id
    // is indistinguishable from a non-existent one. There is deliberately no unscoped findById.
    public Optional<Invoice> findByIdForTenant(String tenantId, long id) {
        return jdbc.query(
                "SELECT id, tenant_id, customer, amount, status FROM invoices WHERE id = ? AND tenant_id = ?",
                MAPPER, id, tenantId).stream().findFirst();
    }

    // VULN-1 (SQL injection): user input is concatenated straight into the SQL string.
    // e.g. customer = "' OR '1'='1" returns every tenant's invoices.
    public List<Invoice> searchByCustomer(String tenantId, String customer) {
        String sql = "SELECT id, tenant_id, customer, amount, status FROM invoices "
                + "WHERE tenant_id = '" + tenantId + "' AND customer LIKE '%" + customer + "%' ORDER BY id";
        return jdbc.query(sql, MAPPER);
    }
}
