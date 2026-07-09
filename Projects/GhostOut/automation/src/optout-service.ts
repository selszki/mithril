import { Browser, Page, BrowserContext } from 'playwright'
import * as fs from 'fs'
import * as path from 'path'
import type { OptOutRequest, OptOutResult, Screenshot, SiteConfig } from './types'
import { SiteConfigs } from './site-configs'

export class OptOutService {
  private browser: Browser
  private screenshotsDir: string

  constructor(browser: Browser) {
    this.browser = browser
    this.screenshotsDir = process.env.SCREENSHOTS_DIR || './screenshots'
    this.ensureScreenshotsDir()
  }

  private ensureScreenshotsDir() {
    if (!fs.existsSync(this.screenshotsDir)) {
      fs.mkdirSync(this.screenshotsDir, { recursive: true })
    }
  }

  private generateScreenshotPath(brokerName: string, stepName: string, runId: string): string {
    const timestamp = Date.now()
    const sanitizedBroker = brokerName.replace(/[^a-z0-9]/gi, '_').toLowerCase()
    const sanitizedStep = stepName.replace(/[^a-z0-9]/gi, '_').toLowerCase()
    return path.join(
      this.screenshotsDir,
      `${sanitizedBroker}_${sanitizedStep}_${runId.slice(0, 8)}_${timestamp}.png`
    )
  }

  async submitOptOut(request: OptOutRequest): Promise<OptOutResult> {
    const context = await this.browser.newContext({
      viewport: { width: 1920, height: 1080 },
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
    })

    const page = await context.newPage()
    const screenshots: Screenshot[] = []
    const formDataSubmitted: Record<string, string> = {}
    let detectedCaptcha = false

    try {
      // Get site configuration
      const config = this.getSiteConfig(request.broker_domain)
      
      if (!config) {
        // Generic handler for unknown sites
        return await this.handleGenericForm(page, request, screenshots, formDataSubmitted)
      }

      // Process each step
      for (const step of config.form_steps) {
        console.log(`  Step: ${step.name}`)
        
        // Navigate if URL specified
        if (step.url) {
          await page.goto(step.url, { waitUntil: 'networkidle' })
        }

        // Execute actions
        for (const action of step.actions) {
          await this.executeAction(page, action, request, formDataSubmitted, screenshots)
        }

        // Wait for specified element
        if (step.wait_for) {
          await page.waitForSelector(step.wait_for, { 
            timeout: step.wait_timeout || 10000 
          })
        }

        // Capture screenshot after step
        const screenshotPath = this.generateScreenshotPath(
          request.broker_name, 
          step.name, 
          request.run_id
        )
        await page.screenshot({ path: screenshotPath, fullPage: true })
        screenshots.push({
          name: step.name,
          path: screenshotPath,
          description: `After ${step.name}`,
          timestamp: new Date().toISOString(),
        })

        // Check for CAPTCHA
        if (config.captcha_selector) {
          const hasCaptcha = await page.locator(config.captcha_selector).count() > 0
          if (hasCaptcha) {
            detectedCaptcha = true
            console.log('  ⚠️ CAPTCHA detected!')
          }
        }
      }

      // Check success/failure indicators
      const pageContent = await page.content()
      const successDetected = config.success_indicators.some(indicator => 
        pageContent.toLowerCase().includes(indicator.toLowerCase())
      )
      const failureDetected = config.failure_indicators.some(indicator => 
        pageContent.toLowerCase().includes(indicator.toLowerCase())
      )

      // Determine result
      if (detectedCaptcha) {
        return {
          success: false,
          status: 'captcha_detected',
          message: 'CAPTCHA detected - manual intervention required',
          screenshots,
          form_data_submitted: formDataSubmitted,
          detected_captcha: true,
          requires_manual: true,
          next_steps: 'Complete manually or use CAPTCHA solving service',
        }
      }

      if (successDetected) {
        return {
          success: true,
          status: 'success',
          message: 'Opt-out form submitted successfully',
          confirmation_text: await this.extractConfirmation(page),
          screenshots,
          form_data_submitted: formDataSubmitted,
          detected_captcha: false,
          requires_manual: false,
          estimated_time: config.manual_override_required ? '7-14 days' : '24-48 hours',
        }
      }

      if (failureDetected) {
        return {
          success: false,
          status: 'failed',
          message: 'Form submission failed - error message detected',
          screenshots,
          form_data_submitted: formDataSubmitted,
          detected_captcha: false,
          requires_manual: true,
          error_details: await this.extractError(page),
        }
      }

      // Uncertain result - mark as manual
      return {
        success: false,
        status: 'manual_required',
        message: 'Unable to confirm submission success - manual review required',
        screenshots,
        form_data_submitted: formDataSubmitted,
        detected_captcha: false,
        requires_manual: true,
        next_steps: 'Please review screenshots and confirm manually',
      }

    } catch (error) {
      console.error('Opt-out error:', error)
      
      // Capture error screenshot
      const errorScreenshot = this.generateScreenshotPath(
        request.broker_name,
        'error',
        request.run_id
      )
      await page.screenshot({ path: errorScreenshot }).catch(() => {})
      screenshots.push({
        name: 'error',
        path: errorScreenshot,
        description: 'Error state',
        timestamp: new Date().toISOString(),
      })

      return {
        success: false,
        status: 'failed',
        message: error instanceof Error ? error.message : 'Unknown error',
        error_details: error instanceof Error ? error.stack : undefined,
        screenshots,
        form_data_submitted: formDataSubmitted,
        detected_captcha,
        requires_manual: true,
      }
    } finally {
      await context.close()
    }
  }

  private getSiteConfig(domain: string): SiteConfig | undefined {
    // Normalize domain
    const normalizedDomain = domain.replace(/^www\./, '').toLowerCase()
    
    // Find matching config
    return SiteConfigs.find(config => 
      config.domain === normalizedDomain ||
      normalizedDomain.endsWith(config.domain)
    )
  }

  private async executeAction(
    page: Page,
    action: any,
    request: any,
    formDataSubmitted: Record<string, string>,
    screenshots: Screenshot[]
  ): Promise<void> {
    switch (action.type) {
      case 'navigate':
        await page.goto(action.value, { waitUntil: 'networkidle' })
        break

      case 'fill':
        if (action.selector && action.field_name) {
          const value = this.resolveValue(action.value, request)
          await page.locator(action.selector).fill(value)
          formDataSubmitted[action.field_name] = value
        }
        break

      case 'click':
        if (action.selector) {
          await page.locator(action.selector).click()
        }
        break

      case 'select':
        if (action.selector && action.option) {
          if (action.option.label) {
            await page.locator(action.selector).selectOption({ label: action.option.label })
          } else if (action.option.value) {
            await page.locator(action.selector).selectOption(action.option.value)
          } else if (action.option.index !== undefined) {
            await page.locator(action.selector).selectOption({ index: action.option.index })
          }
        }
        break

      case 'wait':
        await page.waitForTimeout(action.timeout || 2000)
        break

      case 'check':
        if (action.selector) {
          await page.locator(action.selector).check()
        }
        break

      case 'screenshot':
        const screenshotPath = this.generateScreenshotPath(
          request.broker_name || 'unknown',
          action.name || 'screenshot',
          request.run_id || 'unknown'
        )
        await page.screenshot({ path: screenshotPath, fullPage: action.fullPage })
        screenshots.push({
          name: action.name || 'screenshot',
          path: screenshotPath,
          description: action.description || 'Manual screenshot',
          timestamp: new Date().toISOString(),
        })
        break

      case 'javascript':
        if (action.value) {
          await page.evaluate(action.value)
        }
        break
    }
  }

  private resolveValue(template: string, request: any): string {
    return template
      .replace(/{{full_name}}/g, request.personal_info?.full_name || '')
      .replace(/{{email}}/g, request.personal_info?.email || '')
      .replace(/{{phone}}/g, request.personal_info?.phone || '')
      .replace(/{{current_address}}/g, request.personal_info?.current_address || '')
      .replace(/{{city}}/g, request.personal_info?.city || '')
      .replace(/{{state}}/g, request.personal_info?.state || '')
      .replace(/{{zip}}/g, request.personal_info?.zip || '')
      .replace(/{{dob}}/g, request.personal_info?.dob || '')
  }

  private async handleGenericForm(
    page: Page,
    request: OptOutRequest,
    screenshots: Screenshot[],
    formDataSubmitted: Record<string, string>
  ): Promise<OptOutResult> {
    console.log('  Using generic form handler...')
    
    await page.goto(request.optout_url, { waitUntil: 'networkidle' })
    
    // Take initial screenshot
    const initialScreenshot = this.generateScreenshotPath(
      request.broker_name, 'initial', request.run_id
    )
    await page.screenshot({ path: initialScreenshot, fullPage: true })
    screenshots.push({
      name: 'initial',
      path: initialScreenshot,
      description: 'Initial page load',
      timestamp: new Date().toISOString(),
    })

    // Common form field selectors
    const fieldMappings = [
      { selectors: ['input[name="name"]', 'input[id*="name"]', 'input[placeholder*="name" i]'], value: request.personal_info.full_name, name: 'full_name' },
      { selectors: ['input[name="email"]', 'input[type="email"]', 'input[id*="email"]'], value: request.personal_info.email, name: 'email' },
      { selectors: ['input[name="phone"]', 'input[type="tel"]', 'input[id*="phone"]'], value: request.personal_info.phone, name: 'phone' },
      { selectors: ['input[name="address"]', 'textarea[name="address"]', 'input[id*="address"]'], value: request.personal_info.current_address, name: 'address' },
      { selectors: ['input[name="city"]', 'input[id*="city"]'], value: request.personal_info.city || '', name: 'city' },
      { selectors: ['input[name="state"]', 'select[name="state"]', 'input[id*="state"]'], value: request.personal_info.state || '', name: 'state' },
      { selectors: ['input[name="zip"]', 'input[name="postal"]', 'input[id*="zip"]'], value: request.personal_info.zip || '', name: 'zip' },
    ]

    // Try to fill each field
    for (const mapping of fieldMappings) {
      if (!mapping.value) continue
      
      for (const selector of mapping.selectors) {
        try {
          const locator = page.locator(selector).first()
          if (await locator.count() > 0) {
            await locator.fill(mapping.value)
            formDataSubmitted[mapping.name] = mapping.value
            console.log(`    Filled: ${mapping.name}`)
            break
          }
        } catch (e) {
          // Continue to next selector
        }
      }
    }

    // Look for submit button
    const submitSelectors = [
      'button[type="submit"]',
      'input[type="submit"]',
      'button:has-text("Submit")',
      'button:has-text("Send")',
      'button:has-text("Request")',
      'button:has-text("Opt Out")',
      'button:has-text("Remove")',
    ]

    let submitClicked = false
    for (const selector of submitSelectors) {
      try {
        const locator = page.locator(selector).first()
        if (await locator.count() > 0 && await locator.isVisible()) {
          await locator.click()
          submitClicked = true
          console.log('    Submit button clicked')
          await page.waitForTimeout(3000)
          break
        }
      } catch (e) {
        // Continue to next selector
      }
    }

    // Take final screenshot
    const finalScreenshot = this.generateScreenshotPath(
      request.broker_name, 'final', request.run_id
    )
    await page.screenshot({ path: finalScreenshot, fullPage: true })
    screenshots.push({
      name: 'final',
      path: finalScreenshot,
      description: 'After form submission',
      timestamp: new Date().toISOString(),
    })

    return {
      success: submitClicked,
      status: submitClicked ? 'manual_required' : 'failed',
      message: submitClicked 
        ? 'Generic form handler attempted submission - manual review required'
        : 'Could not locate submit button - manual intervention required',
      screenshots,
      form_data_submitted: formDataSubmitted,
      detected_captcha: false,
      requires_manual: true,
      next_steps: 'Review screenshots and confirm submission manually',
    }
  }

  private async extractConfirmation(page: Page): Promise<string | undefined> {
    try {
      // Look for common confirmation messages
      const selectors = [
        '.confirmation',
        '.success-message',
        '[class*="confirm"]',
        '[class*="success"]',
        'h1:has-text("Thank")',
        'h2:has-text("Thank")',
      ]
      
      for (const selector of selectors) {
        const element = page.locator(selector).first()
        if (await element.count() > 0) {
          return await element.textContent() || undefined
        }
      }
    } catch (e) {
      // Ignore extraction errors
    }
    return undefined
  }

  private async extractError(page: Page): Promise<string | undefined> {
    try {
      const selectors = [
        '.error-message',
        '.error',
        '[class*="error"]',
        '.alert-danger',
      ]
      
      for (const selector of selectors) {
        const element = page.locator(selector).first()
        if (await element.count() > 0) {
          return await element.textContent() || undefined
        }
      }
    } catch (e) {
      // Ignore extraction errors
    }
    return undefined
  }
}
