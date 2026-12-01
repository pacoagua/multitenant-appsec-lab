package lab.tenancy.invoice;

import java.math.BigDecimal;

public record Invoice(long id, String tenantId, String customer, BigDecimal amount, String status) {
}
