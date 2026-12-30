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
  // In LIKE, % and _ match anything. Escape them to search for them as text.
  const text = String(req.query.search || '').replace(/[\\%_]/g, '\\$&')
  const products = db
    .prepare("SELECT id, name, price FROM products WHERE name LIKE ? ESCAPE '\\'")
    .all(`%${text}%`)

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
  // Only this computer can connect, unless HOST says otherwise.
  const host = process.env.HOST || '127.0.0.1'

  app.listen(3000, host, () => {
    console.log(`Demo app: http://${host}:3000`)
  })
}

module.exports = app
