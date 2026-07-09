import { Hono } from 'hono'
import { cors } from 'hono/cors'
import mysql from 'mysql2/promise'

const app = new Hono()

async function getDb() {
  return mysql.createPool({
    host: process.env.MYSQL_HOST || 'localhost',
    user: process.env.MYSQL_USER || 'root',
    password: process.env.MYSQL_PASSWORD || '',
    database: process.env.MYSQL_DATABASE || 'privacy_guardian',
  })
}

app.use('/*', cors())

app.get('/api/health', (c) => c.json({ status: 'ok', app: 'GhostOut', version: '1.0.0' }))

app.get('/api/brokers', async (c) => {
  try {
    const pool = await getDb()
    const [rows] = await pool.query('SELECT id, broker_name as name, canonical_domain as domain, optout_method as method, priority FROM brokers WHERE is_active = TRUE LIMIT 10')
    await pool.end()
    return c.json(rows)
  } catch (e: any) {
    return c.json({ error: e.message }, 500)
  }
})

app.get('/api/stats', async (c) => {
  try {
    const pool = await getDb()
    const [[{total}]] = await pool.query('SELECT COUNT(*) as total FROM brokers WHERE is_active = TRUE')
    const [[{sent, completed}]] = await pool.query('SELECT SUM(status = "sent") as sent, SUM(status = "completed") as completed FROM deletion_requests')
    await pool.end()
    return c.json({ total_brokers: total || 0, requests_sent: sent || 0, requests_completed: completed || 0 })
  } catch (e: any) {
    return c.json({ error: e.message }, 500)
  }
})

export default { port: 3000, fetch: app.fetch }
