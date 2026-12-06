db.customers.insertMany([
  { _id: 1, name: 'Alice', email: 'alice@example.com', password: 'p1', profile: { ssn: '111', city: 'Cairo' } },
  { _id: 2, name: 'Bob', email: 'bob@example.com', password: 'p2', profile: { ssn: '222', city: 'Giza' } },
]);
db.orders.insertMany([{ _id: 10, customer_id: 1, total: 99.5 }, { _id: 11, customer_id: 2, total: 15 }]);
db.secrets.insertOne({ _id: 1, value: 'top-secret' });
