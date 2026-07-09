# OCR Engine Specification

## Overview

The OCR Module gives Privacy Guardian agents "vision" - the ability to read text from screenshots, images, and documents. This enables agents to:

- Read opt-out confirmation pages
- Extract data from PDF reports
- Compare screenshots over time
- Archive visual evidence

## Architecture

```
┌─────────────────┐
│  Screenshot     │  ← Playwright captures pages
└────────┬────────┘
         │
┌────────▼────────┐
│  OCR Engine      │  ← Tesseract.js processes images
│  - Text extract  │
│  - Layout detect │
│  - Privacy find  │
└────────┬────────┘
         │
┌────────▼────────┐
│  Utilities      │  ← Email, phone, SSN extraction
│  - PrivacyOcr   │
│  - Utils         │
└─────────────────┘
```

## Components

### 1. OCR Engine (`ocr-engine.ts`)

Core text recognition using Tesseract.js

**Features:**
- Multi-language support (eng, spa, fra, deu, etc.)
- Confidence scoring per word/line
- Layout analysis (headers, tables, signatures)
- Target word highlighting
- Image comparison (before/after)

**Usage:**
```typescript
const engine = createOcrEngine(['eng']);
await engine.initialize();

const result = await engine.processImage('screenshot.png', {
  extractEmails: true,
  extractPhones: true,
  extractUrls: true,
});

console.log(result.text);
console.log(result.confidence);
```

### 2. Screenshot Service (`screenshot-service.ts`)

Captures screenshots from URLs using Playwright

**Features:**
- Custom viewport sizes
- Full-page screenshots
- Element-specific capture
- Scroll-through capture
- Page content extraction

**Usage:**
```typescript
const service = createScreenshotService(true);
const screenshot = await service.capture('https://example.com/opt-out');
console.log(screenshot.base64);
```

### 3. Image Compare (`image-compare.ts`)

Detects changes between screenshots

**Features:**
- Perceptual hashing
- Pixel difference calculation
- Change region detection
- Image archival

**Usage:**
```typescript
const compare = createImageCompare('./archive');
const result = await compare.detectChanges('before.png', 'after.png');
console.log(result.hasChanges);
```

### 4. PDF Generator (`pdf-generator.ts`)

Creates searchable PDFs from screenshots

**Features:**
- Embeds extracted text
- Custom metadata
- Table of contents
- Multi-page support

## Privacy Data Extraction

The OCR engine includes specialized extractors:

| Extractor | Pattern | Example |
|-----------|---------|---------|
| Email | Regex | user@example.com |
| Phone | Multi-format | (555) 123-4567 |
| SSN | XXX-XX-XXXX | 123-45-6789 |
| Credit Card | Luhn validated | 4111-1111-1111-1111 |
| URL | https://... | https://example.com |
| Date | Multiple formats | 01/15/2024 |
| Money | $X,XXX.XX | $1,299.00 |

## Configuration

```typescript
const options: OcrOptions = {
  language: 'eng',
  enhanceResolution: true,
  denoise: true,
  deskew: true,
  extractEmails: true,
  extractPhones: true,
  extractUrls: true,
  detectSignatures: true,
  detectTables: true,
};
```

## Installation

```bash
bun add tesseract.js playwright
```

## Dependencies

- `tesseract.js` - OCR engine
- `playwright` - Screenshot capture

## Future Enhancements

- [ ] GPU acceleration for Tesseract
- [ ] Cloud vision APIs (Google, AWS)
- [ ]手写体识别 (Handwriting recognition)
- [ ] Document structure preservation
- [ ] Multi-column layout support
