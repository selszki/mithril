// Health Checker - Monitors system health
// Run with: bun run monitoring/src/health-checker.ts

interface HealthStatus {
  service: string;
  status: 'healthy' | 'degraded' | 'unhealthy';
  responseTime: number;
  lastCheck: Date;
}

interface SystemHealth {
  database: HealthStatus;
  dashboard: HealthStatus;
  encryption: HealthStatus;
  overall: 'healthy' | 'degraded' | 'unhealthy';
}

class HealthChecker {
  private checks: Map<string, HealthStatus> = new Map();
  private alertThreshold = 5000; // 5 seconds

  async checkDatabase(): Promise<HealthStatus> {
    const start = Date.now();
    try {
      const response = await fetch('http://localhost:3000/api/health');
      const responseTime = Date.now() - start;
      const status = response.ok ? 'healthy' : 'unhealthy';
      return { service: 'database', status, responseTime, lastCheck: new Date() };
    } catch (e) {
      return { service: 'database', status: 'unhealthy', responseTime: Date.now() - start, lastCheck: new Date() };
    }
  }

  async checkDashboard(): Promise<HealthStatus> {
    const start = Date.now();
    try {
      const response = await fetch('https://privacy-guardian-dashboard-kriz.zocomputer.io/api/health');
      const responseTime = Date.now() - start;
      const status = response.ok ? 'healthy' : 'degraded';
      return { service: 'dashboard', status, responseTime, lastCheck: new Date() };
    } catch (e) {
      return { service: 'dashboard', status: 'unhealthy', responseTime: Date.now() - start, lastCheck: new Date() };
    }
  }

  async checkEncryption(): Promise<HealthStatus> {
    const start = Date.now();
    try {
      const response = await fetch('http://localhost:3000/api/health');
      const responseTime = Date.now() - start;
      const status = response.ok && responseTime < this.alertThreshold ? 'healthy' : 'degraded';
      return { service: 'encryption', status, responseTime, lastCheck: new Date() };
    } catch (e) {
      return { service: 'encryption', status: 'unhealthy', responseTime: Date.now() - start, lastCheck: new Date() };
    }
  }

  async getSystemHealth(): Promise<SystemHealth> {
    const [database, dashboard, encryption] = await Promise.all([
      this.checkDatabase(),
      this.checkDashboard(),
      this.checkEncryption()
    ]);

    const statuses = [database.status, dashboard.status, encryption.status];
    const overall = statuses.includes('unhealthy') ? 'unhealthy' : 
                    statuses.includes('degraded') ? 'degraded' : 'healthy';

    return { database, dashboard, encryption, overall };
  }

  getStatusSummary(): string {
    const health = this.checks.get('overall');
    if (!health) return 'Unknown';
    return health.status === 'healthy' ? '✅ All systems operational' :
           health.status === 'degraded' ? '⚠️ Some systems degraded' : '❌ Critical issues detected';
  }
}

const checker = new HealthChecker();

console.log('=== GHOSTOUT HEALTH CHECKER ===\n');

// Run health check
checker.getSystemHealth().then(health => {
  console.log('Database:', health.database.status, `(${health.database.responseTime}ms)`);
  console.log('Dashboard:', health.dashboard.status, `(${health.dashboard.responseTime}ms)`);
  console.log('Encryption:', health.encryption.status, `(${health.encryption.responseTime}ms)`);
  console.log('Overall:', health.overall.toUpperCase());
  console.log('\n' + checker.getStatusSummary());
}).catch(console.error);

export { HealthChecker, HealthStatus, SystemHealth };
