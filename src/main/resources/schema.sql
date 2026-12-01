CREATE TABLE tenants (
    id      VARCHAR(32)  PRIMARY KEY,
    name    VARCHAR(100) NOT NULL,
    api_key VARCHAR(64)  NOT NULL UNIQUE
);

CREATE TABLE invoices (
    id        BIGINT        PRIMARY KEY,
    tenant_id VARCHAR(32)   NOT NULL REFERENCES tenants(id),
    customer  VARCHAR(100)  NOT NULL,
    amount    DECIMAL(12,2) NOT NULL,
    status    VARCHAR(16)   NOT NULL
);

CREATE INDEX idx_invoices_tenant ON invoices(tenant_id);
