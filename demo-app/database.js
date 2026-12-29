// Creates a small in-memory product database for the demo.
const { DatabaseSync } = require('node:sqlite')

const db = new DatabaseSync(':memory:')

db.exec('CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)')

const insert = db.prepare('INSERT INTO products (name, price) VALUES (?, ?)')
insert.run('Keyboard', 1499)
insert.run('Mouse', 799)
insert.run('Monitor', 10999)

module.exports = db
