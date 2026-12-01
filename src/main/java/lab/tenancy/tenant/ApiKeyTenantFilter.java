package lab.tenancy.tenant;

import java.io.IOException;
import java.util.Optional;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Resolves the calling tenant from the X-API-Key header and stores it as a request attribute.
 * Every /api/** request must carry a valid key.
 */
@Component
public class ApiKeyTenantFilter extends OncePerRequestFilter {

    public static final String API_KEY_HEADER = "X-API-Key";
    public static final String TENANT_ATTR = "tenantId";

    private final TenantRepository tenants;

    public ApiKeyTenantFilter(TenantRepository tenants) {
        this.tenants = tenants;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/api/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String apiKey = request.getHeader(API_KEY_HEADER);
        Optional<String> tenantId = apiKey == null ? Optional.empty() : tenants.findTenantIdByApiKey(apiKey);
        if (tenantId.isEmpty()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Missing or invalid API key");
            return;
        }
        request.setAttribute(TENANT_ATTR, tenantId.get());
        chain.doFilter(request, response);
    }
}
