/**
 * Screenshot Service for Privacy Guardian
 * Captures screenshots from any URL or image source
 */

import { chromium, type Browser, type Page } from 'playwright';

export interface ScreenshotOptions {
  width?: number;
  height?: number;
  fullPage?: boolean;
  format?: 'png' | 'jpeg' | 'webp';
  quality?: number;
  delay?: number;
  hideSelectors?: string[];
  waitForSelector?: string;
  waitForNetwork?: boolean;
}

export interface ScreenshotResult {
  buffer: Buffer;
  base64: string;
  dimensions: { width: number; height: number };
  format: string;
  timestamp: Date;
  url: string;
}

export interface PageContent {
  html: string;
  text: string;
  title: string;
  url: string;
  screenshots: ScreenshotResult[];
}

export class ScreenshotService {
  private browser: Browser | null = null;
  private isHeadless: boolean = true;

  constructor(headless: boolean = true) {
    this.isHeadless = headless;
  }

  async initialize(): Promise<void> {
    if (this.browser) return;

    console.log('[Screenshot] Launching browser...');
    
    this.browser = await chromium.launch({
      headless: this.isHeadless,
      args: [
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        '--disable-accelerated-2d-canvas',
        '--disable-gpu',
      ],
    });

    console.log('[Screenshot] Browser launched successfully');
  }

  async capture(url: string, options: ScreenshotOptions = {}): Promise<ScreenshotResult> {
    if (!this.browser) {
      await this.initialize();
    }

    const page = await this.browser!.newPage();
    
    try {
      await page.setViewportSize({
        width: options.width || 1920,
        height: options.height || 1080,
      });

      console.log(`[Screenshot] Loading: ${url}`);
      await page.goto(url, {
        waitUntil: options.waitForNetwork ? 'networkidle' : 'domcontentloaded',
        timeout: 30000,
      });

      if (options.waitForSelector) {
        await page.waitForSelector(options.waitForSelector, { timeout: 10000 });
      }

      if (options.delay) {
        await page.waitForTimeout(options.delay);
      }

      if (options.hideSelectors && options.hideSelectors.length > 0) {
        for (const selector of options.hideSelectors) {
          await page.addStyleTag({
            content: `${selector} { visibility: hidden !important; }`,
          });
        }
      }

      const buffer = await page.screenshot({
        type: options.format || 'png',
        quality: options.quality,
        fullPage: options.fullPage || false,
      });

      const dimensions = page.viewportSize() || { width: 0, height: 0 };

      console.log(`[Screenshot] Captured: ${dimensions.width}x${dimensions.height}`);

      return {
        buffer: buffer as Buffer,
        base64: buffer.toString('base64'),
        dimensions,
        format: options.format || 'png',
        timestamp: new Date(),
        url,
      };
    } finally {
      await page.close();
    }
  }

  async captureMultiple(urls: string[], options: ScreenshotOptions = {}): Promise<ScreenshotResult[]> {
    const results: ScreenshotResult[] = [];

    for (const url of urls) {
      try {
        const result = await this.capture(url, options);
        results.push(result);
      } catch (error) {
        console.error(`[Screenshot] Failed to capture ${url}:`, error);
      }
    }

    return results;
  }

  async captureWithScroll(url: string, options: ScreenshotOptions = {}): Promise<ScreenshotResult> {
    if (!this.browser) {
      await this.initialize();
    }

    const page = await this.browser!.newPage();
    
    try {
      await page.setViewportSize({
        width: options.width || 1920,
        height: options.height || 1080,
      });

      await page.goto(url, { waitUntil: 'networkidle', timeout: 30000 });

      const totalHeight = await page.evaluate(() => document.body.scrollHeight);
      const viewportHeight = page.viewportSize()?.height || 1080;
      
      const screenshots: Buffer[] = [];
      let currentPosition = 0;

      while (currentPosition < totalHeight) {
        await page.evaluate((pos) => window.scrollTo(0, pos), currentPosition);
        await page.waitForTimeout(500);
        
        const screenshot = await page.screenshot({ type: 'png' });
        screenshots.push(screenshot as Buffer);
        
        currentPosition += viewportHeight;
      }

      await page.evaluate(() => window.scrollTo(0, 0));

      const combined = await page.evaluate(async (imgs) => {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d')!;
        
        const images = await Promise.all(
          imgs.map((src: string) => {
            return new Promise<HTMLImageElement>((resolve, reject) => {
              const img = new Image();
              img.onload = () => resolve(img);
              img.onerror = reject;
              img.src = src;
            });
          })
        );
        
        canvas.height = images.reduce((sum, img) => sum + img.height, 0);
        canvas.width = Math.max(...images.map(img => img.width));
        
        let y = 0;
        for (const img of images) {
          ctx.drawImage(img, 0, y);
          y += img.height;
        }
        
        return canvas.toDataURL('image/png');
      }, screenshots.map(s => `data:image/png;base64,${s.toString('base64')}`));

      const base64Data = combined.split(',')[1];
      const buffer = Buffer.from(base64Data, 'base64');

      return {
        buffer,
        base64: combined,
        dimensions: {
          width: page.viewportSize()?.width || 1920,
          height: totalHeight,
        },
        format: 'png',
        timestamp: new Date(),
        url,
      };
    } finally {
      await page.close();
    }
  }

  async getPageContent(url: string): Promise<PageContent> {
    if (!this.browser) {
      await this.initialize();
    }

    const page = await this.browser!.newPage();
    
    try {
      await page.goto(url, { waitUntil: 'networkidle', timeout: 30000 });

      const [html, text, title] = await Promise.all([
        page.content(),
        page.textContent('body'),
        page.title(),
      ]);

      const screenshot = await page.screenshot({ type: 'png' });

      return {
        html,
        text: text || '',
        title,
        url,
        screenshots: [{
          buffer: screenshot as Buffer,
          base64: (screenshot as Buffer).toString('base64'),
          dimensions: page.viewportSize() || { width: 0, height: 0 },
          format: 'png',
          timestamp: new Date(),
          url,
        }],
      };
    } finally {
      await page.close();
    }
  }

  async captureElement(url: string, selector: string, options: ScreenshotOptions = {}): Promise<ScreenshotResult> {
    if (!this.browser) {
      await this.initialize();
    }

    const page = await this.browser!.newPage();
    
    try {
      await page.setViewportSize({
        width: options.width || 1920,
        height: options.height || 1080,
      });

      await page.goto(url, { waitUntil: 'networkidle', timeout: 30000 });
      await page.waitForSelector(selector, { timeout: 10000 });

      const element = await page.$(selector);
      if (!element) {
        throw new Error(`Element not found: ${selector}`);
      }

      const screenshot = await element.screenshot({
        type: options.format || 'png',
        quality: options.quality,
      });

      const box = await element.boundingBox();

      return {
        buffer: screenshot as Buffer,
        base64: (screenshot as Buffer).toString('base64'),
        dimensions: {
          width: box?.width || 0,
          height: box?.height || 0,
        },
        format: options.format || 'png',
        timestamp: new Date(),
        url,
      };
    } finally {
      await page.close();
    }
  }

  async close(): Promise<void> {
    if (this.browser) {
      await this.browser.close();
      this.browser = null;
      console.log('[Screenshot] Browser closed');
    }
  }
}

export const createScreenshotService = (headless: boolean = true) => new ScreenshotService(headless);
