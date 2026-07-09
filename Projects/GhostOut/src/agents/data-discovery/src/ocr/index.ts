/**
 * OCR Module - Privacy Guardian
 * Text extraction and image analysis for agents
 */

export { OcrEngine, PrivacyOcrUtils, createOcrEngine, createPrivacyOcrUtils } from './ocr-engine';
export type { OcrResult, OcrOptions, OcrLine, OcrLayout, ImageDiff } from './ocr-engine';

export { ScreenshotService, createScreenshotService } from './screenshot-service';
export type { ScreenshotOptions, ScreenshotResult, PageContent } from './screenshot-service';

export { ImageCompare, createImageCompare } from './image-compare';
export type { ImageHash, ComparisonResult, ChangeDetection, ChangeRegion, ArchiveEntry } from './image-compare';

export { PdfGenerator, createPdfGenerator } from './pdf-generator';
export type { PdfOptions, PdfPage } from './pdf-generator';
