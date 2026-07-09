/**
 * GhostOut API Server
 */

import { Hono } from 'hono'
import { cors } from 'hono/cors'
import { logger } from 'hono/logger'

const app = new Hono()

app.use('*', logger())
app.use('*', cors())

app.get('/api/health', (c) => c.json({ status: 'ok', app: 'GhostOut', version: '1.0.0', timestamp: new Date().toISOString() }))

app.get('/api/brokers', async (c) => {
  const brokers = [
    { id: 1, name: 'Acxiom', domain: 'acxiom.com', method: 'web_form', priority: 'high' },
    { id: 2, name: 'Experian', domain: 'experian.com', method: 'web_form', priority: 'high' },
    { id: 3, name: 'Intelius', domain: 'intelius.com', method: 'email', priority: 'medium' },
  ]
  return c.json(brokers)
})

app.get('/api/stats', async (c) => {
  return c.json({
    total_brokers: 47,
    active_brokers: 21,
    requests_sent: 156,
    requests_completed: 89,
    success_rate: 57,
  })
})

app.get('/api/notifications', async (c) => {
  return c.json([
    { id: 1, type: 'broker_response', title: 'Acxiom responded', message: 'Your data has been deleted', created_at: new Date().toISOString(), is_read: false },
    { id: 2, type: 'system', title: 'Weekly scan complete', message: 'No new brokers found', created_at: new Date().toISOString(), is_read: true },
  ])
})

app.get('/api/settings', async (c) => {
  return c.json({
    user_id: 1,
    email_notifications: true,
    dark_mode: true,
    language: 'en-US',
    timezone: 'America/Los_Angeles',
  })
})

app.post('/api/accounts', async (c) => {
  const body = await c.req.json()
  return c.json({ id: 1, ...body, created_at: new Date().toISOString() }, 201)
})

app.get('/api/accounts', async (c) => {
  return c.json([
    { id: 1, name: 'Personal', type: 'email', created_at: new Date().toISOString() },
    { id: 2, name: 'Work', type: 'email', created_at: new Date().toISOString() },
  ])
})

const port = 3000
console.log(`👻 GhostOut API running on port ${port}`)

export default { port, fetch: app.fetch }
