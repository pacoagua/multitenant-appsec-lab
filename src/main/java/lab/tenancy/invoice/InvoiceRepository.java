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

    // VULN-2 (IDOR / broken object-level authorization): looks up an invoice by id only.
    // Any authenticated tenant can read any other tenant's invoice by guessing ids.
    public Optional<Invoice> findById(long id) {
        return jdbc.query(
                "SELECT id, tenant_id, customer, amount, status FROM invoices WHERE id = ?",
                MAPPER, id).stream().findFirst();
    }

    // Fixed VULN-1: bind parameters instead of string concatenation. LIKE wildcards in the
    // user's input are escaped so "%" and "_" are matched literally, not as patterns.
    public List<Invoice> searchByCustomer(String tenantId, String customer) {
        return jdbc.query(
                "SELECT id, tenant_id, customer, amount, status FROM invoices WHERE tenant_id = ? AND customer LIKE ? ESCAPE '!' ORDER BY id",
                MAPPER, tenantId, "%" + escapeLike(customer) + "%");
    }

    static String escapeLike(String value) {
        return value.replace("!", "!!").replace("%", "!%").replace("_", "!_");
    }
}
