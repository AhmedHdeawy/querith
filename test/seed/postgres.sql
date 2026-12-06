CREATE TABLE customers (id INT PRIMARY KEY, name TEXT, email TEXT, phone TEXT, password_hash TEXT);
INSERT INTO customers VALUES (1, 'Alice', 'alice@example.com', '+201001234567', 'hash-a'), (2, 'Bob', 'bob@example.com', '+201112223334', 'hash-b');
CREATE TABLE orders (id INT PRIMARY KEY, customer_id INT, total NUMERIC(10,2), created_at TIMESTAMP DEFAULT now());
INSERT INTO orders (id, customer_id, total) VALUES (10, 1, 99.50), (11, 2, 15.00), (12, 1, 42.00);
CREATE TABLE secrets (id INT PRIMARY KEY, value TEXT);
INSERT INTO secrets VALUES (1, 'top-secret');
CREATE SEQUENCE order_seq;
