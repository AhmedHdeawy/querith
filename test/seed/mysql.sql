CREATE TABLE customers (id INT PRIMARY KEY, name VARCHAR(50), email VARCHAR(100), phone VARCHAR(30), password_hash VARCHAR(100), notes TEXT);
INSERT INTO customers VALUES
  (1, 'Alice', 'alice@example.com', '+201001234567', 'hash-a', 'VIP, prefers email alice.backup@example.com'),
  (2, 'Bob', 'bob@example.com', '+201112223334', 'hash-b', 'card on file 4111 1111 1111 1111');
CREATE TABLE orders (id INT PRIMARY KEY, customer_id INT, total DECIMAL(10,2));
INSERT INTO orders VALUES (10, 1, 99.50), (11, 2, 15.00), (12, 1, 42.00);
CREATE TABLE secrets (id INT PRIMARY KEY, value VARCHAR(100));
INSERT INTO secrets VALUES (1, 'top-secret');
CREATE USER 'reader'@'%' IDENTIFIED BY 'reader';
GRANT SELECT ON shop.* TO 'reader'@'%';
