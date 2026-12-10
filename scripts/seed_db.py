import random
import sqlite3
from contextlib import closing

from app.config import settings

SCHEMA = """
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
CREATE TABLE orders (id INTEGER PRIMARY KEY, product_id INTEGER, quantity INTEGER,
                     total REAL, status TEXT);
CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, role TEXT, password_hash TEXT);
"""


def main() -> None:
    settings.demo_db.parent.mkdir(exist_ok=True)
    settings.demo_db.unlink(missing_ok=True)
    rng = random.Random(7)
    products = [(1, "Widget", 10.0), (2, "Gadget", 25.0), (3, "Gizmo", 99.0)]
    orders = []
    for i in range(1, 201):
        pid, _, price = rng.choice(products)
        qty = rng.randint(1, 5)
        orders.append((i, pid, qty, qty * price, rng.choice(["paid", "shipped", "refunded"])))
    users = [(i, f"user{i}@example.com", "customer", f"pbkdf2${rng.getrandbits(64):x}")
             for i in range(1, 21)]
    with closing(sqlite3.connect(settings.demo_db)) as conn:
        conn.executescript(SCHEMA)
        conn.executemany("INSERT INTO products VALUES (?, ?, ?)", products)
        conn.executemany("INSERT INTO orders VALUES (?, ?, ?, ?, ?)", orders)
        conn.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", users)
        conn.commit()
    print(f"seeded {settings.demo_db}")


if __name__ == "__main__":
    main()
