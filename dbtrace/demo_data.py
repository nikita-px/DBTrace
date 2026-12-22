"""Demonstration relational e-commerce database generator for DBTrace."""

from datetime import datetime, timedelta
from pathlib import Path
import random
import sqlite3

ORDER_SUMMARY_VIEW_SQL = """
CREATE VIEW IF NOT EXISTS order_summary AS
SELECT
    o.order_id,
    o.customer_id,
    o.order_date,
    o.order_status,
    o.shipping_fee,
    o.discount_rate,
    COALESCE(oi.item_count, 0) AS item_count,
    ROUND(COALESCE(oi.subtotal_amount, 0.0), 2) AS subtotal_amount,
    ROUND(
        MAX(0.0, COALESCE(oi.subtotal_amount, 0.0) * (1.0 - o.discount_rate) + o.shipping_fee),
        2
    ) AS total_amount,
    ROUND(COALESCE(p.payment_amount, 0.0), 2) AS payment_amount,
    COALESCE(p.payment_status, 'Missing') AS payment_status
FROM orders o
LEFT JOIN (
    SELECT
        order_id,
        SUM(quantity) AS item_count,
        SUM(line_total) AS subtotal_amount
    FROM order_items
    GROUP BY order_id
) oi ON oi.order_id = o.order_id
LEFT JOIN payments p ON p.order_id = o.order_id;
"""


def ensure_demo_views(path: str | Path) -> bool:
    """Create the `order_summary` view if the core e-commerce tables exist."""
    with sqlite3.connect(path, timeout=20) as con:
        rows = con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        table_names = {row[0] for row in rows}
        if {"orders", "order_items", "payments"}.issubset(table_names):
            con.execute(ORDER_SUMMARY_VIEW_SQL)
            con.commit()
            return True
    return False


def create_demo_database(
    path: str | Path, orders: int = 5000, seed: int = 42
) -> dict[str, int]:
    """Build a populated relational e-commerce SQLite database at `path`."""
    rng = random.Random(seed)
    db_path = Path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()

    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE customers (
            customer_id INTEGER PRIMARY KEY,
            full_name TEXT NOT NULL,
            city TEXT NOT NULL,
            customer_segment TEXT NOT NULL,
            signup_date TEXT NOT NULL
        );
        CREATE TABLE products (
            product_id INTEGER PRIMARY KEY,
            product_name TEXT NOT NULL,
            category TEXT NOT NULL,
            unit_price REAL NOT NULL,
            stock_quantity INTEGER NOT NULL
        );
        CREATE TABLE orders (
            order_id INTEGER PRIMARY KEY,
            customer_id INTEGER NOT NULL,
            order_date TEXT NOT NULL,
            order_status TEXT NOT NULL,
            shipping_fee REAL NOT NULL,
            discount_rate REAL NOT NULL,
            FOREIGN KEY (customer_id) REFERENCES customers(customer_id)
        );
        CREATE TABLE order_items (
            item_id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL,
            unit_price REAL NOT NULL,
            line_total REAL NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders(order_id),
            FOREIGN KEY (product_id) REFERENCES products(product_id)
        );
        CREATE TABLE payments (
            payment_id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL,
            payment_method TEXT NOT NULL,
            payment_amount REAL NOT NULL,
            payment_status TEXT NOT NULL,
            transaction_ref TEXT NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders(order_id)
        );
        CREATE INDEX idx_orders_customer ON orders(customer_id);
        CREATE INDEX idx_items_order ON order_items(order_id);
        CREATE INDEX idx_payments_order ON payments(order_id);
        """
    )
    cur.execute(ORDER_SUMMARY_VIEW_SQL)

    cities = [
        "Mumbai", "Pune", "Delhi", "Bengaluru",
        "Hyderabad", "Chennai", "Jaipur", "Ahmedabad",
    ]
    segments = ["Regular", "Premium", "New", "Wholesale"]
    for i in range(1, 801):
        signup = (datetime(2021, 1, 1) + timedelta(days=rng.randint(0, 1500))).date().isoformat()
        cur.execute(
            "INSERT INTO customers VALUES (?, ?, ?, ?, ?)",
            (i, f"Customer {i:04d}", rng.choice(cities), rng.choice(segments), signup),
        )

    categories = ["Electronics", "Home", "Fashion", "Books", "Sports", "Beauty"]
    products = []
    for i in range(1, 251):
        cat = rng.choice(categories)
        products.append(
            (i, f"{cat} Product {i:03d}", cat, round(rng.uniform(120, 45000), 2), rng.randint(0, 500))
        )
    cur.executemany("INSERT INTO products VALUES (?, ?, ?, ?, ?)", products)

    statuses = ["Delivered", "Shipped", "Processing", "Cancelled", "Returned"]
    methods = ["UPI", "Card", "Net Banking", "Wallet", "Cash on Delivery"]
    start = datetime(2024, 1, 1)
    item_id = 1
    pay_id = 1

    for oid in range(1, orders + 1):
        dt = start + timedelta(days=rng.randint(0, 1050), minutes=rng.randint(0, 1439))
        status = rng.choices(statuses, weights=[66, 14, 10, 6, 4])[0]
        ship = round(rng.choice([0, 0, 0, 40, 60, 90, 120]), 2)
        discount = rng.choice([0, 0, 0.05, 0.10, 0.15, 0.20])
        cur.execute(
            "INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?)",
            (oid, rng.randint(1, 800), dt.isoformat(timespec="minutes"), status, ship, discount),
        )

        total = 0.0
        for prod in rng.sample(products, rng.randint(1, 4)):
            qty = rng.randint(1, 5)
            line = round(qty * prod[3], 2)
            total += line
            cur.execute(
                "INSERT INTO order_items VALUES (?, ?, ?, ?, ?, ?)",
                (item_id, oid, prod[0], qty, prod[3], line),
            )
            item_id += 1

        amount = round(max(0.0, total * (1.0 - discount) + ship), 2)
        if status == "Returned":
            pay_status = "Refunded"
        elif status == "Cancelled":
            pay_status = "Failed"
        elif rng.random() < 0.025:
            pay_status = "Failed"
        else:
            pay_status = "Paid"

        cur.execute(
            "INSERT INTO payments VALUES (?, ?, ?, ?, ?, ?)",
            (pay_id, oid, rng.choice(methods), amount, pay_status, f"TXN{oid:08d}"),
        )
        pay_id += 1

    con.commit()
    con.close()
    return {
        "customers": 800,
        "products": 250,
        "orders": orders,
        "order_items": item_id - 1,
        "payments": pay_id - 1,
    }
