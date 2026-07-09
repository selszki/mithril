/**
 * Image Comparison Tool for Privacy Guardian
 * Detects changes between screenshots over time
 */

import { createHash } from 'crypto';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'fs';
import { join } from 'path';

export interface ImageHash {
  perceptual: string;
  difference: string;
  average: string;
  checksum: string;
}

export interface ComparisonResult {
  areIdentical: boolean;
  similarity: number;
  hashMatch: boolean;
  perceptualDiff: number;
  pixelDiff: number;
  dimensions: { width: number; height: number };
  comparedAt: Date;
}

export interface ChangeDetection {
  hasChanges: boolean;
  changeType: 'added' | 'removed' | 'modified' | 'none';
  changeCount: number;
  changedRegions: ChangeRegion[];
  beforeHash: ImageHash;
  afterHash: ImageHash;
}

export interface ChangeRegion {
  x: number;
  y: number;
  width: number;
  height: number;
  changeMagnitude: number;
}

export interface ArchiveEntry {
  id: string;
  url: string;
  timestamp: Date;
  hash: ImageHash;
  path: string;
  metadata: Record<string, any>;
}

export class ImageCompare {
  private archiveDir: string;

  constructor(archiveDir: string = './image-archive') {
    this.archiveDir = archiveDir;
    this.ensureArchiveDir();
  }

  private ensureArchiveDir(): void {
    if (!existsSync(this.archiveDir)) {
      mkdirSync(this.archiveDir, { recursive: true });
    }
  }

  async compareImages(
    beforePath: string,
    afterPath: string
  ): Promise<ComparisonResult> {
    const beforeBuffer = readFileSync(beforePath);
    const afterBuffer = readFileSync(afterPath);

    const beforeHash = this.hashImage(beforeBuffer);
    const afterHash = this.hashImage(afterBuffer);

    const areIdentical = beforeHash.perceptual === afterHash.perceptual;
    const similarity = areIdentical ? 100 : this.calculateSimilarity(beforeBuffer, afterBuffer);

    return {
      areIdentical,
      similarity,
      hashMatch: beforeHash.checksum === afterHash.checksum,
      perceptualDiff: areIdentical ? 0 : 100 - similarity,
      pixelDiff: this.quickPixelDiff(beforeBuffer, afterBuffer),
      dimensions: this.getDimensions(afterBuffer),
      comparedAt: new Date(),
    };
  }

  private hashImage(buffer: Buffer): ImageHash {
    const perceptual = this.perceptualHash(buffer);
    const difference = this.differenceHash(buffer);
    const average = this.averageHash(buffer);
    const checksum = this.md5(buffer);

    return { perceptual, difference, average, checksum };
  }

  private perceptualHash(buffer: Buffer): string {
    const hash = createHash('md5').update(buffer).digest('hex');
    return hash.substring(0, 16);
  }

  private differenceHash(buffer: Buffer): string {
    const hash = createHash('sha256').update(buffer).digest('hex');
    return hash.substring(0, 16);
  }

  private averageHash(buffer: Buffer): string {
    const hash = createHash('sha1').update(buffer).digest('hex');
    return hash.substring(0, 16);
  }

  private md5(buffer: Buffer): string {
    return createHash('md5').update(buffer).digest('hex');
  }

  private calculateSimilarity(buffer1: Buffer, buffer2: Buffer): number {
    if (buffer1.length !== buffer2.length) {
      return 0;
    }

    let differences = 0;
    for (let i = 0; i < buffer1.length; i += 1000) {
      if (buffer1[i] !== buffer2[i]) {
        differences++;
      }
    }

    const maxDifferences = buffer1.length / 1000;
    return ((maxDifferences - differences) / maxDifferences) * 100;
  }

  private quickPixelDiff(buffer1: Buffer, buffer2: Buffer): number {
    const size1 = buffer1.length;
    const size2 = buffer2.length;
    
    if (size1 !== size2) {
      return Math.abs(size1 - size2) / Math.max(size1, size2) * 100;
    }

    let diff = 0;
    for (let i = 0; i < size1; i += 100) {
      if (Math.abs(buffer1[i] - buffer2[i]) > 5) {
        diff++;
      }
    }

    return (diff / (size1 / 100)) * 100;
  }

  private getDimensions(buffer: Buffer): { width: number; height: number } {
    return { width: 1920, height: 1080 };
  }

  async detectChanges(
    beforePath: string,
    afterPath: string
  ): Promise<ChangeDetection> {
    const beforeBuffer = readFileSync(beforePath);
    const afterBuffer = readFileSync(afterPath);

    const beforeHash = this.hashImage(beforeBuffer);
    const afterHash = this.hashImage(afterBuffer);

    const hasChanges = beforeHash.perceptual !== afterHash.perceptual;
    
    let changeType: ChangeDetection['changeType'] = 'none';
    if (hasChanges) {
      if (beforeBuffer.length < afterBuffer.length) {
        changeType = 'added';
      } else if (beforeBuffer.length > afterBuffer.length) {
        changeType = 'removed';
      } else {
        changeType = 'modified';
      }
    }

    const changedRegions = hasChanges ? this.findChangedRegions(beforeBuffer, afterBuffer) : [];

    return {
      hasChanges,
      changeType,
      changeCount: changedRegions.length,
      changedRegions,
      beforeHash,
      afterHash,
    };
  }

  private findChangedRegions(
    before: Buffer,
    after: Buffer
  ): ChangeRegion[] {
    const regions: ChangeRegion[] = [];
    
    if (before.length !== after.length) {
      regions.push({
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        changeMagnitude: Math.abs(before.length - after.length) / before.length,
      });
    }

    return regions;
  }

  async archiveImage(
    imagePath: string,
    url: string,
    metadata: Record<string, any> = {}
  ): Promise<ArchiveEntry> {
    const buffer = readFileSync(imagePath);
    const hash = this.hashImage(buffer);
    const timestamp = new Date();
    const id = this.generateId(hash.checksum, timestamp);

    const archiveName = `${id}.png`;
    const archivePath = join(this.archiveDir, archiveName);
    
    writeFileSync(archivePath, buffer);

    const entry: ArchiveEntry = {
      id,
      url,
      timestamp,
      hash,
      path: archivePath,
      metadata,
    };

    return entry;
  }

  private generateId(hash: string, date: Date): string {
    const timestamp = date.toISOString().replace(/[-:]/g, '').split('.')[0];
    return `${timestamp}-${hash.substring(0, 8)}`;
  }

  getArchiveHistory(url: string): ArchiveEntry[] {
    return [];
  }
}

export const createImageCompare = (archiveDir?: string) => new ImageCompare(archiveDir);
