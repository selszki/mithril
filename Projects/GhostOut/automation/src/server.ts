import express from 'express'
import cors from 'cors'
import helmet from 'helmet'
import { chromium, Browser, Page, BrowserContext } from 'playwright'
import { OptOutService } from './optout-service'
import type { OptOutRequest, OptOutResult } from './types'

const app = express()
const PORT = process.env.PORT || 3002

// Middleware
app.use(helmet())
app.use(cors())
app.use(express.json({ limit: '10mb' }))

// Browser instance (reused for performance)
let browser: Browser | null = null

async function getBrowser(): Promise<Browser> {
  if (!browser) {
    browser = await chromium.launch({
      headless: process.env.HEADLESS !== 'false',
      args: [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-gpu',
        '--window-size=1920,1080',
      ],
    })
  }
  return browser
}

// Health check
app.get('/health', (req, res) => {
  res.json({ 
    status: 'ok', 
    browser: browser ? 'connected' : 'not initialized',
    version: '1.0.0'
  })
})

// Submit opt-out form
app.post('/api/optout', async (req, res) => {
  const request: OptOutRequest = req.body
  
  console.log(`[${new Date().toISOString()}] Processing opt-out for ${request.broker_name}`)
  
  try {
    const browserInstance = await getBrowser()
    const service = new OptOutService(browserInstance)
    const result = await service.submitOptOut(request)
    
    console.log(`[${new Date().toISOString()}] Result: ${result.status}`)
    res.json(result)
  } catch (error) {
    console.error(`[${new Date().toISOString()}] Error:`, error)
    res.status(500).json({
      success: false,
      status: 'failed',
      message: error instanceof Error ? error.message : 'Unknown error',
      screenshots: [],
      form_data_submitted: {},
      detected_captcha: false,
      requires_manual: true,
    } as OptOutResult)
  }
})

// Get supported brokers
app.get('/api/brokers', (req, res) => {
  const supportedBrokers = [
    { domain: 'intelius.com', name: 'Intelius', method: 'web_form', confidence: 0.9 },
    { domain: 'spokeo.com', name: 'Spokeo', method: 'web_form', confidence: 0.9 },
    { domain: 'whitepages.com', name: 'Whitepages', method: 'web_form', confidence: 0.85 },
    { domain: 'beenverified.com', name: 'BeenVerified', method: 'web_form', confidence: 0.9 },
    { domain: 'truthfinder.com', name: 'TruthFinder', method: 'web_form', confidence: 0.9 },
    { domain: 'instantcheckmate.com', name: 'Instant Checkmate', method: 'web_form', confidence: 0.85 },
  ]
  
  res.json(supportedBrokers)
})

// Graceful shutdown
process.on('SIGTERM', async () => {
  console.log('SIGTERM received, closing browser...')
  if (browser) {
    await browser.close()
  }
  process.exit(0)
})

app.listen(PORT, () => {
  console.log(`🤖 Privacy Guardian Automation Service running on port ${PORT}`)
  console.log(`Headless mode: ${process.env.HEADLESS !== 'false' ? 'enabled' : 'disabled'}`)
})
