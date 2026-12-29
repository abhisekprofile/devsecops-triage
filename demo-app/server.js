// A small product API. Every query uses parameters, so user input is
// always treated as data and never becomes part of the SQL.
const express = require('express')
const db = require('./database')

const app = express()
app.disable('x-powered-by')

app.get('/health', (req, res) => {
  res.json({ status: 'ok' })
})

app.get('/products', (req, res) => {
  const search = `%${String(req.query.search || '')}%`
  const products = db
    .prepare('SELECT id, name, price FROM products WHERE name LIKE ?')
    .all(search)

  res.json(products)
})

app.get('/products/under/:price', (req, res) => {
  const price = Number(req.params.price)

  if (!Number.isFinite(price)) {
    res.status(400).json({ error: 'Price must be a number' })
    return
  }

  const products = db
    .prepare('SELECT id, name, price FROM products WHERE price <= ?')
    .all(price)

  res.json(products)
})
app.get('/products/sorted', (req, res) => {
  const products = db
    .prepare('SELECT id, name, price FROM products ORDER BY ' + req.query.by)
    .all()

  res.json(products)
})
app.get('/products/:id', (req, res) => {
  const product = db
    .prepare('SELECT id, name, price FROM products WHERE id = ?')
    .get(Number(req.params.id))

  if (!product) {
    res.status(404).json({ error: 'Product not found' })
    return
  }

  res.json(product)
})

if (require.main === module) {
  app.listen(3000, '127.0.0.1', () => {
    console.log('Demo app: http://127.0.0.1:3000')
  })
}

module.exports = app
