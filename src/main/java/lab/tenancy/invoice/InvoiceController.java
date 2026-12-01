package lab.tenancy.invoice;

import static lab.tenancy.tenant.ApiKeyTenantFilter.TENANT_ATTR;

import java.util.List;
import java.util.Map;

import lab.tenancy.report.ShareLinkSigner;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/invoices")
public class InvoiceController {

    private static final Logger log = LogManager.getLogger(InvoiceController.class);

    private final InvoiceRepository invoices;
    private final ShareLinkSigner signer;

    public InvoiceController(InvoiceRepository invoices, ShareLinkSigner signer) {
        this.invoices = invoices;
        this.signer = signer;
    }

    @GetMapping
    public List<Invoice> list(@RequestAttribute(TENANT_ATTR) String tenantId) {
        return invoices.findAllForTenant(tenantId);
    }

    @GetMapping("/{id}")
    public Invoice get(@RequestAttribute(TENANT_ATTR) String tenantId, @PathVariable long id) {
        // 404 (not 403) for other tenants' ids, so callers cannot enumerate which ids exist.
        return invoices.findByIdForTenant(tenantId, id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    @GetMapping("/search")
    public List<Invoice> search(@RequestAttribute(TENANT_ATTR) String tenantId, @RequestParam String customer) {
        log.info("tenant={} searched invoices for customer={}", tenantId, customer);
        return invoices.searchByCustomer(tenantId, customer);
    }

    @GetMapping("/{id}/share-link")
    public Map<String, String> shareLink(@RequestAttribute(TENANT_ATTR) String tenantId, @PathVariable long id) {
        Invoice invoice = get(tenantId, id);
        String sig = signer.sign(invoice.tenantId(), invoice.id());
        return Map.of("url", "/shared/invoices/" + invoice.id() + "?sig=" + sig);
    }
}
