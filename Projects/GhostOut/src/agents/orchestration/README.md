# Orchestration & AI Integration

This module orchestrates all Privacy Guardian tools into a unified, intelligent agent system.

## Components

| Component | Description |
|-----------|-------------|
| `orchestrator.ts` | Main agent coordinator - manages scan phases |
| `memory-store.ts` | Persistent context, findings, and learning |
| `ai-analyzer.ts` | GPT-4 integration for intelligent decisions |
| `scheduler.ts` | Task scheduling (daily/weekly/monthly) |
| `reporter.ts` | Report generation in multiple formats |

## Quick Start

```typescript
import { PrivacyGuardianAgent } from './zo';

const agent = new PrivacyGuardianAgent({
  profile: {
    fullName: 'John Doe',
    email: 'john@example.com',
    jurisdiction: 'CCPA',
  },
  apiKey: process.env.OPENAI_API_KEY,
});

await agent.initialize();
await agent.scan('full');
const score = await agent.calculatePrivacyScore();
console.log(`Privacy Score: ${score}/100`);
```

## Agent Commands

| Command | Action |
|---------|--------|
| `scan` | Run a privacy scan |
| `full scan` | Run comprehensive scan |
| `report` | Generate weekly report |
| `score` | Calculate privacy score |
| `status` | View agent status |

## Architecture

```
┌─────────────────────────────────────────┐
│           Agent Core (zo.ts)            │
├─────────────────────────────────────────┤
│  ┌─────────┐  ┌─────────┐  ┌─────────┐ │
│  │Orchestr │  │ Memory  │  │   AI    │ │
│  │  ator   │  │  Store  │  │ Analyzer│ │
│  └────┬────┘  └────┬────┘  └────┬────┘ │
│       │            │            │       │
│  ┌────┴────────────┴────────────┴────┐  │
│  │      TOOL REGISTRY              │  │
│  │  - DataDiscovery (A-J)           │  │
│  │  - RemovalAutomation            │  │
│  │  - BreachMonitor                │  │
│  │  - ReportGenerator             │  │
│  └─────────────────────────────────┘  │
└─────────────────────────────────────────┘
```

## Memory Store

The memory store provides persistent storage for:

- **Findings**: Results from discovery scans
- **Actions**: Removal requests and their outcomes
- **Context**: User profile and preferences
- **Learning**: What works and what doesn't
- **Preferences**: User-configured settings

## AI Analyzer

The AI analyzer uses GPT-4 for:

- Classifying findings by severity
- Prioritizing actions
- Suggesting next steps
- Summarizing complex data
- Making decisions when options are unclear
- Analyzing broker responses
- Generating privacy scores

## Task Scheduler

Scheduled tasks include:

| Task | Schedule | Description |
|------|----------|-------------|
| Daily Scan | 9:00 AM | Quick daily privacy check |
| Weekly Full Scan | Monday 8 AM | Comprehensive weekly scan |
| Follow-up Check | 10:00 AM | Check pending removals |
| Weekly Report | Sunday 6 PM | Generate summary report |

## Report Types

| Type | Use Case |
|------|----------|
| `summary` | Quick overview of metrics |
| `detailed` | Deep dive into findings |
| `executive` | High-level summary for management |
| `compliance` | Regulatory compliance documentation |
| `breach` | Incident-specific impact report |

## Environment Variables

| Variable | Description |
|----------|-------------|
| `OPENAI_API_KEY` | GPT-4 API key for AI analysis |
| `ANTHROPIC_API_KEY` | Claude API key (optional) |
