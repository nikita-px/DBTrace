import sqlite3, random
from datetime import datetime, timedelta
from pathlib import Path

def create_demo_database(path, orders=5000, seed=42):
    rng=random.Random(seed); p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists(): p.unlink()
    con=sqlite3.connect(p); c=con.cursor()
    c.executescript('''PRAGMA foreign_keys=ON;
    CREATE TABLE customers(customer_id INTEGER PRIMARY KEY,full_name TEXT NOT NULL,city TEXT NOT NULL,customer_segment TEXT NOT NULL,signup_date TEXT NOT NULL);
    CREATE TABLE products(product_id INTEGER PRIMARY KEY,product_name TEXT NOT NULL,category TEXT NOT NULL,unit_price REAL NOT NULL,stock_quantity INTEGER NOT NULL);
    CREATE TABLE orders(order_id INTEGER PRIMARY KEY,customer_id INTEGER NOT NULL,order_date TEXT NOT NULL,order_status TEXT NOT NULL,shipping_fee REAL NOT NULL,discount_rate REAL NOT NULL,FOREIGN KEY(customer_id) REFERENCES customers(customer_id));
    CREATE TABLE order_items(item_id INTEGER PRIMARY KEY,order_id INTEGER NOT NULL,product_id INTEGER NOT NULL,quantity INTEGER NOT NULL,unit_price REAL NOT NULL,line_total REAL NOT NULL,FOREIGN KEY(order_id) REFERENCES orders(order_id),FOREIGN KEY(product_id) REFERENCES products(product_id));
    CREATE TABLE payments(payment_id INTEGER PRIMARY KEY,order_id INTEGER NOT NULL,payment_method TEXT NOT NULL,payment_amount REAL NOT NULL,payment_status TEXT NOT NULL,transaction_ref TEXT NOT NULL,FOREIGN KEY(order_id) REFERENCES orders(order_id));
    CREATE INDEX idx_orders_customer ON orders(customer_id); CREATE INDEX idx_items_order ON order_items(order_id); CREATE INDEX idx_payments_order ON payments(order_id);''')
    cities=['Mumbai','Pune','Delhi','Bengaluru','Hyderabad','Chennai','Jaipur','Ahmedabad']; seg=['Regular','Premium','New','Wholesale']
    for i in range(1,801): c.execute('INSERT INTO customers VALUES(?,?,?,?,?)',(i,f'Customer {i:04d}',rng.choice(cities),rng.choice(seg),(datetime(2021,1,1)+timedelta(days=rng.randint(0,1500))).date().isoformat()))
    cats=['Electronics','Home','Fashion','Books','Sports','Beauty']; products=[]
    for i in range(1,251): products.append((i,f'{rng.choice(cats)} Product {i:03d}',rng.choice(cats),round(rng.uniform(120,45000),2),rng.randint(0,500)))
    c.executemany('INSERT INTO products VALUES(?,?,?,?,?)',products)
    statuses=['Delivered','Shipped','Processing','Cancelled','Returned']; methods=['UPI','Card','Net Banking','Wallet','Cash on Delivery']; start=datetime(2024,1,1); item_id=pay_id=1
    for oid in range(1,orders+1):
        dt=start+timedelta(days=rng.randint(0,1050),minutes=rng.randint(0,1439)); status=rng.choices(statuses,weights=[66,14,10,6,4])[0]; ship=round(rng.choice([0,0,0,40,60,90,120]),2); discount=rng.choice([0,0,.05,.10,.15,.20])
        c.execute('INSERT INTO orders VALUES(?,?,?,?,?,?)',(oid,rng.randint(1,800),dt.isoformat(timespec='minutes'),status,ship,discount)); total=0
        for prod in rng.sample(products,rng.randint(1,4)):
            qty=rng.randint(1,5); line=round(qty*prod[3],2); total+=line
            c.execute('INSERT INTO order_items VALUES(?,?,?,?,?,?)',(item_id,oid,prod[0],qty,prod[3],line)); item_id+=1
        amount=round(max(0,total*(1-discount)+ship),2); ps='Refunded' if status=='Returned' else ('Failed' if rng.random()<.025 else 'Paid')
        c.execute('INSERT INTO payments VALUES(?,?,?,?,?,?)',(pay_id,oid,rng.choice(methods),amount,ps,f'TXN{oid:08d}')); pay_id+=1
    con.commit(); con.close()
    return {'customers':800,'products':250,'orders':orders,'order_items':item_id-1,'payments':pay_id-1}
