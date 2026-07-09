/**
 * Image Search Module
 * Reverse image search and face detection capabilities
 */

export * from './reverse-search';
export * from './face-detector';

// Module information
export const IMAGE_SEARCH_VERSION = '1.0.0';
export const SUPPORTED_ENGINES = ['google', 'tineye', 'yandex'] as const;
export type SearchEngine = typeof SUPPORTED_ENGINES[number];
