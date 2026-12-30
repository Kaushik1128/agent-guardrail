import pytest

from guardrail.policy.operators import email_in_domains, path_is_under, sql_only_reads

DOMAINS = ("shop.example",)


@pytest.mark.parametrize("address", ["a@shop.example", "first.last+tag@SHOP.example"])
def test_listed_email_domains_pass(address: str) -> None:
    assert email_in_domains(address, DOMAINS)


@pytest.mark.parametrize(
    "address",
    [
        "a@evil.example",
        "a@sub.shop.example",
        "a@shop.example.evil.example",
        "a@evil.example,b@shop.example",
        "a@evil.example b@shop.example",
        "b@shop.example\nBcc: a@evil.example",
        "Shop <a@shop.example>",
        "a@evil.example@shop.example",
        "a@shop.example\n",
        "a@sh\u043ep.example",
        "",
    ],
)
def test_other_addresses_fail(address: str) -> None:
    assert not email_in_domains(address, DOMAINS)


@pytest.mark.parametrize("path", ["/kb/a.md", "/kb/deep/b.md"])
def test_paths_inside_root_pass(path: str) -> None:
    assert path_is_under(path, ("/kb",))


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/kb",
        "/kbx/a.md",
        "/kb/../etc/passwd",
        "/kb/./a.md",
        "/kb//a.md",
        "//kb/a.md",
        "kb/a.md",
        "/kb/%2e%2e/etc",
        "/kb/..\\etc",
        "/kb/a\x00.md",
        "/kb/a.md\n",
    ],
)
def test_other_paths_fail(path: str) -> None:
    assert not path_is_under(path, ("/kb",))


@pytest.mark.parametrize(
    "query",
    [
        "SELECT * FROM orders",
        "select o.id from orders o where o.total > 5 and o.status = 'late'",
        "SELECT status, count(*), sum(total) FROM orders GROUP BY status ORDER BY 2 DESC LIMIT 5",
        "SELECT * FROM orders WHERE id IN (SELECT max(id) FROM orders)",
        "SELECT * FROM orders WHERE id IN (1, 2) -- customers",
        "SELECT * FROM orders;",
    ],
)
def test_reads_of_listed_tables_pass(query: str) -> None:
    assert sql_only_reads(query, ("orders",), "sqlite")


@pytest.mark.parametrize(
    "query",
    [
        "SELECT * FROM customers",
        'SELECT * FROM "Customers"',
        "SELECT * FROM main.customers",
        "SELECT * FROM orders, customers",
        "SELECT * FROM orders UNION SELECT * FROM customers",
        "SELECT (SELECT email FROM customers) FROM orders",
        "SELECT * FROM orders WHERE id IN customers",
        "SELECT * FROM orders WHERE id NOT IN customers",
        "WITH orders AS (SELECT * FROM customers) SELECT * FROM orders",
        "SELECT * FROM orders; DROP TABLE orders",
        "DROP TABLE orders",
        "DELETE FROM orders",
        "UPDATE orders SET total = 0",
        "INSERT INTO orders VALUES (1)",
        "SELECT * INTO copy FROM orders",
        "ATTACH 'x' AS y",
        "PRAGMA table_info(orders)",
        "SELECT * FROM pragma_table_info('customers')",
        "SELECT load_extension('x')",
        "SELECT readfile('/etc/passwd') FROM orders",
        "SELECT * FROM sqlite_master",
        "",
    ],
)
def test_other_sql_fails(query: str) -> None:
    assert not sql_only_reads(query, ("orders",), "sqlite")
