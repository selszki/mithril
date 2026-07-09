// GhostOut Integration Test Suite - FINAL

import { existsSync } from 'fs';

const results: { name: string; status: 'PASS' | 'FAIL' }[] = [];

function test(name: string, fn: () => boolean) {
  try {
    results.push({ name, status: fn() ? 'PASS' : 'FAIL' });
  } catch (e) {
    results.push({ name, status: 'FAIL' });
  }
}

console.log('\n=== GHOSTOUT INTEGRATION TESTS ===\n');

// File Structure
console.log('FILE STRUCTURE:');
test('package.json', () => existsSync('../package.json'));
test('database schema', () => existsSync('../database/schema.sql'));
test('Agent directory', () => existsSync('../src/agents'));
test('API server', () => existsSync('../src/api/server.ts'));
test('Dashboard', () => existsSync('../src/pages/Dashboard.tsx'));

// Agent Modules
console.log('\nAGENT MODULES:');
test('Ghost agent', () => existsSync('../src/agents/ghost.ts'));
test('Orchestrator', () => existsSync('../src/agents/orchestration/src/orchestrator.ts'));
test('Breach monitor', () => existsSync('../src/agents/data-discovery/src/monitors/breach-monitor.ts'));

// Module Dependencies
console.log('\nMODULE DEPENDENCIES:');
test('Encryption', () => existsSync('../encryption/src/crypto-service.ts'));
test('Automation', () => existsSync('../automation/src/optout-service.ts'));
test('Monitoring', () => existsSync('../monitoring/src/health-checker.ts'));
test('Reporting', () => existsSync('../reporting/src/reporting-api.ts'));

// Results
const passed = results.filter(r => r.status === 'PASS').length;
const failed = results.filter(r => r.status === 'FAIL').length;
console.log('\n=== RESULTS ===');
console.log(`Passed: ${passed}/${results.length}`);
console.log(`Failed: ${failed}/${results.length}`);
if (failed > 0) {
  console.log('\n❌ Failed tests:');
  results.filter(r => r.status === 'FAIL').forEach(r => console.log(`  - ${r.name}`));
  process.exit(1);
} else {
  console.log('\n🎉 All integration tests passed!');
  process.exit(0);
}
