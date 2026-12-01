package lab.tenancy.tenant;

import java.util.Optional;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Global (non tenant-scoped) lookup of tenants by API key.
 * The tenants table is intentionally excluded from the tenant-filter Semgrep rule.
 */
@Repository
public class TenantRepository {

    private final JdbcTemplate jdbc;

    public TenantRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<String> findTenantIdByApiKey(String apiKey) {
        return jdbc.queryForList("SELECT id FROM tenants WHERE api_key = ?", String.class, apiKey)
                .stream()
                .findFirst();
    }
}
