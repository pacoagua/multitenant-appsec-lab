-- Demo-only API keys. Low-entropy on purpose so they read as obvious placeholders.
INSERT INTO tenants (id, name, api_key) VALUES
    ('acme',    'Acme Corp',     'acme-dev-key'),
    ('globex',  'Globex Inc',    'globex-dev-key'),
    ('initech', 'Initech LLC',   'initech-dev-key');

INSERT INTO invoices (id, tenant_id, customer, amount, status) VALUES
    (1, 'acme',    'Road Runner Supplies', 1200.00, 'PAID'),
    (2, 'acme',    'Wile E. Coyote',        349.99, 'OPEN'),
    (3, 'globex',  'Hank Scorpio Holdings', 98000.00, 'OPEN'),
    (4, 'globex',  'Cypress Creek HOA',      4500.00, 'PAID'),
    (5, 'initech', 'TPS Report Printing',     780.50, 'OPEN'),
    (6, 'initech', 'Chotchkie''s Catering',   210.00, 'OVERDUE');
