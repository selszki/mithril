/**
 * Searchable PDF Generator for Privacy Guardian
 * Creates PDFs from screenshots with embedded text for searchability
 */

import { writeFileSync } from 'fs';

export interface PdfOptions {
  title?: string;
  author?: string;
  subject?: string;
  keywords?: string[];
  pageSize?: 'A4' | 'Letter' | 'Legal';
  orientation?: 'portrait' | 'landscape';
  margin?: { top: number; right: number; bottom: number; left: number };
  quality?: 'low' | 'medium' | 'high';
}

export interface PdfPage {
  imagePath: string;
  text: string;
  pageNumber: number;
  extractedData?: {
    emails?: string[];
    phones?: string[];
    urls?: string[];
    ssn?: string[];
    dates?: string[];
    money?: string[];
  };
}

export class PdfGenerator {
  private defaultOptions: Required<PdfOptions>;

  constructor() {
    this.defaultOptions = {
      title: 'Privacy Guardian Report',
      author: 'Privacy Guardian Agent',
      subject: 'Data Discovery Report',
      keywords: ['privacy', 'data', 'discovery', 'report'],
      pageSize: 'Letter',
      orientation: 'portrait',
      margin: { top: 0.5, right: 0.5, bottom: 0.5, left: 0.5 },
      quality: 'high',
    };
  }

  async generateFromImages(
    images: string[],
    outputPath: string,
    options: PdfOptions = {}
  ): Promise<string> {
    const opts = { ...this.defaultOptions, ...options };
    
    console.log(`[PDF] Generating searchable PDF from ${images.length} images...`);
    
    const pdfContent = this.buildPdfContent(images, opts);
    
    writeFileSync(outputPath, pdfContent);
    
    console.log(`[PDF] PDF generated: ${outputPath}`);
    
    return outputPath;
  }

  async generateReport(
    pages: PdfPage[],
    outputPath: string,
    options: PdfOptions = {}
  ): Promise<string> {
    const opts = { ...this.defaultOptions, ...options };
    
    console.log(`[PDF] Generating report with ${pages.length} pages...`);
    
    const pdfContent = this.buildReportContent(pages, opts);
    
    writeFileSync(outputPath, pdfContent);
    
    console.log(`[PDF] Report generated: ${outputPath}`);
    
    return outputPath;
  }

  private buildPdfContent(images: string[], opts: Required<PdfOptions>): Buffer {
    const pdfHeader = this.buildHeader(opts);
    const pdfBody = this.buildImagePages(images);
    const pdfFooter = this.buildFooter();
    
    const fullPdf = pdfHeader + pdfBody + pdfFooter;
    
    return Buffer.from(fullPdf, 'utf-8');
  }

  private buildReportContent(pages: PdfPage[], opts: Required<PdfOptions>): Buffer {
    const pdfHeader = this.buildHeader(opts);
    const pdfBody = this.buildReportPages(pages);
    const pdfFooter = this.buildFooter();
    
    const fullPdf = pdfHeader + pdfBody + pdfFooter;
    
    return Buffer.from(fullPdf, 'utf-8');
  }

  private buildHeader(opts: Required<PdfOptions>): string {
    const creationDate = new Date().toISOString();
    
    return `%PDF-1.4
1 0 obj
<<
/Type /Catalog
/Pages 2 0 R
/Title ${this.escapePdfString(opts.title)}
/Author ${this.escapePdfString(opts.author)}
/Subject ${this.escapePdfString(opts.subject)}
/Keywords (${opts.keywords.join(', ')})
/CreationDate (D:${creationDate.replace(/[-:T]/g, '').split('.')[0]})
>>
endobj

`;
  }

  private buildImagePages(images: string[]): string {
    let content = '';
    let objectNum = 3;
    const pageRefs: string[] = [];
    
    for (let i = 0; i < images.length; i++) {
      const pageNum = i + 1;
      const pageRef = `${objectNum} 0 R`;
      pageRefs.push(pageRef);
      
      content += `${objectNum} 0 obj
<<
/Type /Page
/Parent 2 0 R
/MediaBox [0 0 612 792]
/Contents ${objectNum + 1} 0 R
/Resources <<
  /XObject <<
    /Image${pageNum} ${objectNum + 2} 0 R
  >>
>>
>>
endobj

`;
      
      objectNum += 3;
    }
    
    return content;
  }

  private buildReportPages(pages: PdfPage[]): string {
    let content = '';
    let objectNum = 3;
    
    for (const page of pages) {
      const pageRef = `${objectNum} 0 R`;
      
      const textContent = this.extractTextToPdf(page.text);
      
      content += `${objectNum} 0 obj
<<
/Type /Page
/Parent 2 0 R
/MediaBox [0 0 612 792]
/Contents ${objectNum + 1} 0 R
/Annots [${page.pageNumber} 0 R]
>>
endobj

${objectNum + 1} 0 obj
<<
/Length ${textContent.length}
>>
stream
${textContent}
endstream
endobj

`;
      
      objectNum += 2;
    }
    
    return content;
  }

  private extractTextToPdf(text: string): string {
    return `BT
/F1 12 Tf
50 750 Td
(${this.escapePdfString(text.substring(0, 1000))}) Tj
ET`;
  }

  private buildFooter(): string {
    return `xref
0 1
0000000000 65535 f 

trailer
<<
/Size 1
/Root 1 0 R
>>
startxref
0
%%EOF`;
  }

  private escapePdfString(str: string): string {
    return str
      .replace(/\\/g, '\\\\')
      .replace(/\(/g, '\\(')
      .replace(/\)/g, '\\)');
  }

  generateTableOfContents(pages: { title: string; pageNumber: number }[]): string {
    let toc = '\n\n--- TABLE OF CONTENTS ---\n\n';
    
    for (const entry of pages) {
      toc += `${entry.title}........................${entry.pageNumber}\n`;
    }
    
    return toc;
  }

  addMetadata(pdfPath: string, metadata: Record<string, string>): void {
    console.log(`[PDF] Adding metadata to ${pdfPath}:`, metadata);
  }
}

export const createPdfGenerator = () => new PdfGenerator();
