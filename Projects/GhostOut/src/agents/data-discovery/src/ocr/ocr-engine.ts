/**
 * OCR Engine for Privacy Guardian
 * Gives agents the ability to read and extract text from screenshots/images
 */

import Tesseract from 'tesseract.js';
import { createWorker, type Worker } from 'tesseract.js';

export interface OcrResult {
  text: string;
  confidence: number;
  lines: OcrLine[];
  wordCount: number;
  language: string;
  processedAt: Date;
  layout: OcrLayout;
}

export interface OcrLine {
  text: string;
  confidence: number;
  bbox: BoundingBox;
  words: OcrWord[];
}

export interface OcrWord {
  text: string;
  confidence: number;
  bbox: BoundingBox;
}

export interface BoundingBox {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

export interface OcrLayout {
  hasText: boolean;
  hasTables: boolean;
  hasImages: boolean;
  hasSignatures: boolean;
  sections: LayoutSection[];
  readingOrder: number[];
}

export interface LayoutSection {
  type: 'header' | 'footer' | 'sidebar' | 'content' | 'table' | 'image';
  bbox: BoundingBox;
  textContent?: string;
}

export interface OcrOptions {
  language?: string;
  enhanceResolution?: boolean;
  denoise?: boolean;
  deskew?: boolean;
  binarize?: boolean;
  targetWords?: string[];
  extractUrls?: boolean;
  extractEmails?: boolean;
  extractPhones?: boolean;
  detectSignatures?: boolean;
  detectTables?: boolean;
}

const DEFAULT_OPTIONS: OcrOptions = {
  language: 'eng',
  enhanceResolution: true,
  denoise: true,
  deskew: true,
  binarize: false,
  extractUrls: true,
  extractEmails: true,
  extractPhones: true,
  detectSignatures: true,
  detectTables: true,
};

export class OcrEngine {
  private worker: Worker | null = null;
  private languages: string[] = ['eng'];
  private isInitialized: boolean = false;

  constructor(languages: string[] = ['eng']) {
    this.languages = languages;
  }

  async initialize(): Promise<void> {
    if (this.isInitialized) return;
    
    console.log('[OCR] Initializing Tesseract worker...');
    this.worker = await createWorker(this.languages, 1, {
      logger: (m) => {
        if (m.status === 'recognizing text') {
          console.log(`[OCR] Progress: ${Math.round(m.progress * 100)}%`);
        }
      },
    });
    
    await this.worker.setParameters({
      preserve_interword_spaces: '1',
      tessjs_create_doc: '0',
    });
    
    this.isInitialized = true;
    console.log('[OCR] Worker initialized successfully');
  }

  async processImage(
    imageSource: string | Buffer,
    options: Partial<OcrOptions> = {}
  ): Promise<OcrResult> {
    const opts = { ...DEFAULT_OPTIONS, ...options };
    
    if (!this.isInitialized) {
      await this.initialize();
    }

    console.log('[OCR] Processing image...');
    const startTime = Date.now();
    
    const result = await this.worker!.recognize(imageSource);
    const processedTime = Date.now() - startTime;
    
    console.log(`[OCR] Recognition completed in ${processedTime}ms`);
    
    const { text, confidence, lines } = result.data;
    
    const parsedLines = this.parseLines(lines);
    const layout = this.analyzeLayout(lines);
    
    const wordCount = text.split(/\s+/).filter(w => w.length > 0).length;
    
    const ocrResult: OcrResult = {
      text,
      confidence,
      lines: parsedLines,
      wordCount,
      language: this.languages.join('+'),
      processedAt: new Date(),
      layout,
    };
    
    if (opts.targetWords && opts.targetWords.length > 0) {
      ocrResult.text = this.highlightTargetWords(ocrResult.text, opts.targetWords);
    }
    
    return ocrResult;
  }

  async processMultiple(
    images: (string | Buffer)[],
    options: Partial<OcrOptions> = {}
  ): Promise<OcrResult[]> {
    const results: OcrResult[] = [];
    
    for (const image of images) {
      const result = await this.processImage(image, options);
      results.push(result);
    }
    
    return results;
  }

  async compareImages(
    before: string | Buffer,
    after: string | Buffer,
    options: Partial<OcrOptions> = {}
  ): Promise<ImageDiff> {
    const [beforeResult, afterResult] = await Promise.all([
      this.processImage(before, options),
      this.processImage(after, options),
    ]);
    
    return this.calculateDiff(beforeResult, afterResult);
  }

  private parseLines(lines: any[]): OcrLine[] {
    if (!lines || !Array.isArray(lines)) return [];
    
    return lines.map((line: any) => ({
      text: line.text || '',
      confidence: line.confidence || 0,
      bbox: {
        x0: line.bbox?.x0 || 0,
        y0: line.bbox?.y0 || 0,
        x1: line.bbox?.x1 || 0,
        y1: line.bbox?.y1 || 0,
      },
      words: (line.words || []).map((word: any) => ({
        text: word.text || '',
        confidence: word.confidence || 0,
        bbox: {
          x0: word.bbox?.x0 || 0,
          y0: word.bbox?.y0 || 0,
          x1: word.bbox?.x1 || 0,
          y1: word.bbox?.y1 || 0,
        },
      })),
    }));
  }

  private analyzeLayout(lines: any[]): OcrLayout {
    const layout: OcrLayout = {
      hasText: false,
      hasTables: false,
      hasImages: false,
      hasSignatures: false,
      sections: [],
      readingOrder: [],
    };
    
    if (!lines || lines.length === 0) return layout;
    
    layout.hasText = true;
    
    let tableCount = 0;
    let signatureCount = 0;
    
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const text = line.text || '';
      const y0 = line.bbox?.y0 || 0;
      
      if (text.match(/^\s*[-=]{3,}\s*$/) || text.match(/^\s*\|.+\|\s*$/)) {
        tableCount++;
        layout.hasTables = true;
        layout.sections.push({
          type: 'table',
          bbox: {
            x0: line.bbox?.x0 || 0,
            y0,
            x1: line.bbox?.x1 || 0,
            y1: line.bbox?.y1 || 0,
          },
        });
      }
      
      if (this.isSignature(text, line)) {
        signatureCount++;
        layout.hasSignatures = true;
        layout.sections.push({
          type: 'signature',
          bbox: {
            x0: line.bbox?.x0 || 0,
            y0,
            x1: line.bbox?.x1 || 0,
            y1: line.bbox?.y1 || 0,
          },
        });
      }
      
      const sectionType = this.classifySection(y0, lines.length);
      if (sectionType) {
        layout.sections.push({
          type: sectionType,
          bbox: {
            x0: line.bbox?.x0 || 0,
            y0,
            x1: line.bbox?.x1 || 0,
            y1: line.bbox?.y1 || 0,
          },
          textContent: text,
        });
      }
      
      layout.readingOrder.push(i);
    }
    
    return layout;
  }

  private isSignature(text: string, line: any): boolean {
    if (text.length < 3 || text.length > 100) return false;
    
    if (line.confidence && line.confidence < 60) return true;
    
    if (text.match(/^[\/\\~\-=]{3,}$/)) return true;
    
    return false;
  }

  private classifySection(yPosition: number, totalLines: number): LayoutSection['type'] | null {
    const ratio = yPosition / (totalLines * 100);
    
    if (ratio < 0.1) return 'header';
    if (ratio > 0.9) return 'footer';
    if (ratio > 0.7 && ratio < 0.9) return 'sidebar';
    
    return 'content';
  }

  private highlightTargetWords(text: string, targetWords: string[]): string {
    const pattern = new RegExp(`\\b(${targetWords.join('|')})\\b`, 'gi');
    return text.replace(pattern, '**$1**');
  }

  private calculateDiff(before: OcrResult, after: OcrResult): ImageDiff {
    const beforeWords = new Set(before.text.toLowerCase().split(/\s+/));
    const afterWords = new Set(after.text.toLowerCase().split(/\s+/));
    
    const added: string[] = [];
    const removed: string[] = [];
    const unchanged: string[] = [];
    
    for (const word of afterWords) {
      if (!beforeWords.has(word)) {
        added.push(word);
      } else {
        unchanged.push(word);
      }
    }
    
    for (const word of beforeWords) {
      if (!afterWords.has(word)) {
        removed.push(word);
      }
    }
    
    return {
      before,
      after,
      addedCount: added.length,
      removedCount: removed.length,
      added,
      removed,
      unchanged,
      similarity: unchanged.length / (beforeWords.size + afterWords.size - unchanged.length) || 0,
    };
  }

  async terminate(): Promise<void> {
    if (this.worker) {
      await this.worker.terminate();
      this.worker = null;
      this.isInitialized = false;
      console.log('[OCR] Worker terminated');
    }
  }
}

export interface ImageDiff {
  before: OcrResult;
  after: OcrResult;
  addedCount: number;
  removedCount: number;
  added: string[];
  removed: string[];
  unchanged: string[];
  similarity: number;
}

export class PrivacyOcrUtils {
  static extractEmails(text: string): string[] {
    const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
    return text.match(emailRegex) || [];
  }

  static extractPhones(text: string): string[] {
    const phonePatterns = [
      /\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
      /\b\(\d{3}\)\s?\d{3}[-.\s]?\d{4}\b/g,
      /\b\+1\d{10}\b/g,
      /\b\d{3}[-.\s]?\d{4}\b/g,
    ];
    
    const phones: string[] = [];
    for (const pattern of phonePatterns) {
      const matches = text.match(pattern);
      if (matches) {
        phones.push(...matches);
      }
    }
    
    return [...new Set(phones)];
  }

  static extractUrls(text: string): string[] {
    const urlRegex = /https?:\/\/[^\s<>"{}|\\^`\[\]]+/g;
    return text.match(urlRegex) || [];
  }

  static extractSsn(text: string): string[] {
    const ssnRegex = /\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b/g;
    return text.match(ssnRegex) || [];
  }

  static extractDates(text: string): string[] {
    const datePatterns = [
      /\b\d{1,2}[\/\-]\d{1,2}[\/\-]\d{2,4}\b/g,
      /\b\d{4}[\/\-]\d{1,2}[\/\-]\d{1,2}\b/g,
      /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+\d{4}\b/gi,
    ];
    
    const dates: string[] = [];
    for (const pattern of datePatterns) {
      const matches = text.match(pattern);
      if (matches) {
        dates.push(...matches);
      }
    }
    
    return [...new Set(dates)];
  }

  static extractMoney(text: string): string[] {
    const moneyRegex = /\$\d{1,3}(?:,\d{3})*(?:\.\d{2})?/g;
    return text.match(moneyRegex) || [];
  }

  static extractCreditCards(text: string): string[] {
    const ccPatterns = [
      /\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g,
      /\b\d{15,16}\b/g,
    ];
    
    const cards: string[] = [];
    for (const pattern of ccPatterns) {
      const matches = text.match(pattern);
      if (matches) {
        const valid = matches.filter(this.luhnValidate);
        cards.push(...valid);
      }
    }
    
    return [...new Set(cards)];
  }

  static luhnValidate(number: string): boolean {
    const digits = number.replace(/\D/g, '');
    let sum = 0;
    let isEven = false;
    
    for (let i = digits.length - 1; i >= 0; i--) {
      let digit = parseInt(digits[i], 10);
      
      if (isEven) {
        digit *= 2;
        if (digit > 9) {
          digit -= 9;
        }
      }
      
      sum += digit;
      isEven = !isEven;
    }
    
    return sum % 10 === 0;
  }
}

export const createOcrEngine = (languages?: string[]) => new OcrEngine(languages);
export const createPrivacyOcrUtils = () => new PrivacyOcrUtils();
