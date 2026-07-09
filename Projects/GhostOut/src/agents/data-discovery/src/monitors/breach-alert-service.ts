/**
 * Breach Alert Service
 * Manages breach alerts and notifications
 */

import type { Breach, BreachCheckResult, Alert, MonitoredEmail } from './breach-monitor';

export interface AlertChannel {
  type: 'email' | 'sms' | 'push' | 'webhook';
  enabled: boolean;
  config: Record<string, string>;
}

export interface AlertPreferences {
  userId: number;
  email: string;
  channels: AlertChannel[];
  severityThreshold: 'low' | 'medium' | 'high' | 'critical';
  notifyOnNewBreach: boolean;
  notifyOnPaste: boolean;
  dailyDigest: boolean;
  weeklyReport: boolean;
  quietHoursStart?: string; // HH:MM
  quietHoursEnd?: string;
  timezone: string;
}

export interface AlertEvent {
  type: 'new_breach' | 'new_paste' | 'risk_change' | 'monitoring_started' | 'monitoring_stopped';
  email: string;
  breachName?: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  dataExposed?: string[];
  timestamp: Date;
  metadata?: Record<string, unknown>;
}

export class BreachAlertService {
  private alerts: Alert[] = [];
  private alertHistory: AlertEvent[] = [];
  private preferences: Map<number, AlertPreferences> = new Map();
  private webhookQueue: Array<{ url: string; event: AlertEvent }> = [];
  private maxHistory: number = 1000;
  
  constructor() {
    // Load saved alerts from database on startup
    this.loadAlerts();
  }
  
  /**
   * Create a new breach alert
   */
  async createAlert(
    userId: number,
    email: string,
    breach: Breach,
    severity: 'low' | 'medium' | 'high' | 'critical'
  ): Promise<Alert> {
    const alert: Alert = {
      id: Date.now(),
      userId,
      email,
      breachName: breach.name,
      breachDate: breach.breachDate,
      dataExposed: breach.dataClasses,
      severity,
      isRead: false,
      isResolved: false,
      resolvedAt: null,
      createdAt: new Date(),
    };
    
    this.alerts.push(alert);
    this.alertHistory.push({
      type: 'new_breach',
      email,
      breachName: breach.name,
      severity,
      dataExposed: breach.dataClasses,
      timestamp: new Date(),
    });
    
    // Trigger notifications
    await this.sendNotifications(alert);
    
    // Persist to database
    await this.saveAlert(alert);
    
    return alert;
  }
  
  /**
   * Process breach check result and create alerts
   */
  async processBreachResult(result: BreachCheckResult, userId: number): Promise<Alert[]> {
    const newAlerts: Alert[] = [];
    
    // Check for new breaches
    for (const breach of result.breaches) {
      const existingAlert = this.alerts.find(
        a => a.email === result.email && a.breachName === breach.name && !a.isResolved
      );
      
      if (!existingAlert) {
        const alert = await this.createAlert(userId, result.email, breach, result.riskLevel);
        newAlerts.push(alert);
      }
    }
    
    // Check for new pastes
    if (result.pastes.length > 0) {
      const prefs = this.preferences.get(userId);
      if (prefs?.notifyOnPaste) {
        // Create paste alert
        console.log(`[!] ${result.email} found in ${result.pastes.length} paste(s)`);
      }
    }
    
    return newAlerts;
  }
  
  /**
   * Get unread alerts for a user
   */
  getUnreadAlerts(userId: number): Alert[] {
    return this.alerts
      .filter(a => a.userId === userId && !a.isRead)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }
  
  /**
   * Get all alerts for a user
   */
  getAllAlerts(userId: number, limit: number = 50): Alert[] {
    return this.alerts
      .filter(a => a.userId === userId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
      .slice(0, limit);
  }
  
  /**
   * Get alerts by severity
   */
  getAlertsBySeverity(userId: number, severity: string): Alert[] {
    return this.alerts
      .filter(a => a.userId === userId && a.severity === severity)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }
  
  /**
   * Mark alert as read
   */
  async markAsRead(alertId: number): Promise<void> {
    const alert = this.alerts.find(a => a.id === alertId);
    if (alert) {
      alert.isRead = true;
      await this.updateAlert(alert);
    }
  }
  
  /**
   * Mark alert as resolved
   */
  async resolveAlert(alertId: number): Promise<void> {
    const alert = this.alerts.find(a => a.id === alertId);
    if (alert) {
      alert.isResolved = true;
      alert.resolvedAt = new Date();
      await this.updateAlert(alert);
    }
  }
  
  /**
   * Mark all alerts as read
   */
  async markAllAsRead(userId: number): Promise<void> {
    const now = new Date();
    for (const alert of this.alerts) {
      if (alert.userId === userId && !alert.isRead) {
        alert.isRead = true;
      }
    }
    await this.saveAllAlerts();
  }
  
  /**
   * Delete old resolved alerts
   */
  async cleanupOldAlerts(daysOld: number = 90): Promise<number> {
    const cutoff = new Date(Date.now() - daysOld * 24 * 60 * 60 * 1000);
    const initialCount = this.alerts.length;
    
    this.alerts = this.alerts.filter(
      a => !a.isResolved || a.resolvedAt! > cutoff
    );
    
    const deleted = initialCount - this.alerts.length;
    if (deleted > 0) {
      await this.saveAllAlerts();
    }
    
    return deleted;
  }
  
  /**
   * Set alert preferences for a user
   */
  setPreferences(userId: number, prefs: AlertPreferences): void {
    this.preferences.set(userId, prefs);
    this.savePreferences(userId, prefs);
  }
  
  /**
   * Get alert preferences for a user
   */
  getPreferences(userId: number): AlertPreferences | undefined {
    return this.preferences.get(userId);
  }
  
  /**
   * Get alert statistics
   */
  getStats(userId: number): {
    total: number;
    unread: number;
    resolved: number;
    bySeverity: Record<string, number>;
  } {
    const userAlerts = this.alerts.filter(a => a.userId === userId);
    
    return {
      total: userAlerts.length,
      unread: userAlerts.filter(a => !a.isRead).length,
      resolved: userAlerts.filter(a => a.isResolved).length,
      bySeverity: {
        low: userAlerts.filter(a => a.severity === 'low').length,
        medium: userAlerts.filter(a => a.severity === 'medium').length,
        high: userAlerts.filter(a => a.severity === 'high').length,
        critical: userAlerts.filter(a => a.severity === 'critical').length,
      },
    };
  }
  
  /**
   * Get alert history
   */
  getHistory(limit: number = 100): AlertEvent[] {
    return this.alertHistory.slice(-limit);
  }
  
  /**
   * Send notifications via configured channels
   */
  private async sendNotifications(alert: Alert): Promise<void> {
    const prefs = this.preferences.get(alert.userId);
    if (!prefs) return;
    
    // Check if severity meets threshold
    const severityOrder = ['low', 'medium', 'high', 'critical'];
    if (severityOrder.indexOf(alert.severity) < severityOrder.indexOf(prefs.severityThreshold)) {
      return; // Below threshold
    }
    
    // Check quiet hours
    if (this.isInQuietHours(prefs)) {
      console.log(`[i] Alert suppressed due to quiet hours for user ${alert.userId}`);
      return;
    }
    
    // Send to each enabled channel
    for (const channel of prefs.channels) {
      if (!channel.enabled) continue;
      
      switch (channel.type) {
        case 'email':
          await this.sendEmail(alert, channel.config);
          break;
        case 'sms':
          await this.sendSMS(alert, channel.config);
          break;
        case 'push':
          await this.sendPush(alert, channel.config);
          break;
        case 'webhook':
          await this.sendWebhook(alert, channel.config);
          break;
      }
    }
  }
  
  /**
   * Check if current time is in quiet hours
   */
  private isInQuietHours(prefs: AlertPreferences): boolean {
    if (!prefs.quietHoursStart || !prefs.quietHoursEnd) return false;
    
    const now = new Date();
    const currentTime = `${now.getHours().toString().padStart(2, '0')}:${now.getMinutes().toString().padStart(2, '0')}`;
    
    return currentTime >= prefs.quietHoursStart && currentTime <= prefs.quietHoursEnd;
  }
  
  /**
   * Send email notification
   */
  private async sendEmail(alert: Alert, config: Record<string, string>): Promise<void> {
    const { smtpHost, smtpPort, smtpUser, smtpPass, fromAddress } = config;
    
    if (!smtpHost || !smtpUser || !smtpPass) {
      console.warn('SMTP not configured for email alerts');
      return;
    }
    
    // TODO: Implement actual email sending using nodemailer
    console.log(`[EMAIL] Breach alert: ${alert.breachName} for ${alert.email}`);
  }
  
  /**
   * Send SMS notification
   */
  private async sendSMS(alert: Alert, config: Record<string, string>): Promise<void> {
    const { twilioSid, twilioToken, fromNumber, toNumber } = config;
    
    if (!twilioSid || !twilioToken) {
      console.warn('Twilio not configured for SMS alerts');
      return;
    }
    
    // TODO: Implement actual SMS sending using Twilio
    console.log(`[SMS] Breach alert: ${alert.breachName} for ${alert.email}`);
  }
  
  /**
   * Send push notification
   */
  private async sendPush(alert: Alert, config: Record<string, string>): Promise<void> {
    const { pushEndpoint, pushKey } = config;
    
    if (!pushEndpoint) {
      console.warn('Push not configured');
      return;
    }
    
    // TODO: Implement actual push notification
    console.log(`[PUSH] Breach alert: ${alert.breachName} for ${alert.email}`);
  }
  
  /**
   * Queue webhook for sending
   */
  private async sendWebhook(alert: Alert, config: Record<string, string>): Promise<void> {
    const { url, secret } = config;
    
    if (!url) {
      console.warn('Webhook URL not configured');
      return;
    }
    
    this.webhookQueue.push({
      url,
      event: {
        type: 'new_breach',
        email: alert.email,
        breachName: alert.breachName,
        severity: alert.severity,
        dataExposed: alert.dataExposed,
        timestamp: new Date(),
      },
    });
    
    // Process webhook queue
    this.processWebhookQueue();
  }
  
  /**
   * Process queued webhooks
   */
  private async processWebhookQueue(): Promise<void> {
    while (this.webhookQueue.length > 0) {
      const item = this.webhookQueue.shift()!;
      
      try {
        await fetch(item.url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Breach-Alert-Secret': item.event.breachName || '',
          },
          body: JSON.stringify(item.event),
        });
        console.log(`[WEBHOOK] Sent to ${item.url}`);
      } catch (error) {
        console.error(`[WEBHOOK] Failed to send to ${item.url}:`, error);
        // Re-queue for retry
        this.webhookQueue.push(item);
      }
    }
  }
  
  /**
   * Generate daily digest
   */
  async generateDailyDigest(userId: number): Promise<string> {
    const userAlerts = this.alerts
      .filter(a => a.userId === userId && !a.isRead)
      .filter(a => {
        const today = new Date();
        const alertDate = new Date(a.createdAt);
        return alertDate.toDateString() === today.toDateString();
      });
    
    if (userAlerts.length === 0) {
      return 'No new breach alerts today. Your data appears safe!';
    }
    
    const bySeverity = {
      critical: userAlerts.filter(a => a.severity === 'critical').length,
      high: userAlerts.filter(a => a.severity === 'high').length,
      medium: userAlerts.filter(a => a.severity === 'medium').length,
      low: userAlerts.filter(a => a.severity === 'low').length,
    };
    
    let digest = `# Daily Breach Digest\n\n`;
    digest += `Found ${userAlerts.length} new breach alert(s) today:\n\n`;
    
    if (bySeverity.critical > 0) digest += `🚨 **CRITICAL**: ${bySeverity.critical} breach(es)\n`;
    if (bySeverity.high > 0) digest += `⚠️ **HIGH**: ${bySeverity.high} breach(es)\n`;
    if (bySeverity.medium > 0) digest += `⚡ **MEDIUM**: ${bySeverity.medium} breach(es)\n`;
    if (bySeverity.low > 0) digest += `ℹ️ **LOW**: ${bySeverity.low} breach(es)\n`;
    
    digest += `\nReview your alerts in the Privacy Guardian dashboard.`;
    
    return digest;
  }
  
  /**
   * Generate weekly report
   */
  async generateWeeklyReport(userId: number): Promise<string> {
    const weekAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
    const userAlerts = this.alerts.filter(a => a.userId === userId);
    const weeklyAlerts = userAlerts.filter(a => new Date(a.createdAt) > weekAgo);
    const resolvedAlerts = weeklyAlerts.filter(a => a.isResolved);
    
    const uniqueBreaches = [...new Set(weeklyAlerts.map(a => a.breachName))];
    const mostAffected = uniqueBreaches.slice(0, 5);
    
    let report = `# Weekly Privacy Report\n\n`;
    report += `## Summary\n`;
    report += `- New alerts this week: ${weeklyAlerts.length}\n`;
    report += `- Resolved alerts: ${resolvedAlerts.length}\n`;
    report += `- Unique breaches: ${uniqueBreaches.length}\n\n`;
    
    if (mostAffected.length > 0) {
      report += `## Most Affected Services\n`;
      for (const breach of mostAffected) {
        report += `- ${breach}\n`;
      }
      report += `\n`;
    }
    
    report += `## Recommendations\n`;
    report += `- Change passwords for affected accounts\n`;
    report += `- Enable 2FA where available\n`;
    report += `- Review recent activity on affected services\n`;
    
    return report;
  }
  
  // Database persistence methods (placeholder implementations)
  
  private async loadAlerts(): Promise<void> {
    // TODO: Load from database
    // const rows = await db.query('SELECT * FROM breach_alerts ORDER BY created_at DESC LIMIT 1000');
    // this.alerts = rows;
  }
  
  private async saveAlert(alert: Alert): Promise<void> {
    // TODO: Save to database
    // await db.query('INSERT INTO breach_alerts ...', [alert]);
  }
  
  private async updateAlert(alert: Alert): Promise<void> {
    // TODO: Update in database
    // await db.query('UPDATE breach_alerts SET ...', [alert]);
  }
  
  private async saveAllAlerts(): Promise<void> {
    // TODO: Batch save to database
    // await db.query('DELETE FROM breach_alerts');
    // for (const alert of this.alerts) { await saveAlert(alert); }
  }
  
  private async savePreferences(userId: number, prefs: AlertPreferences): Promise<void> {
    // TODO: Save to database
    // await db.query('INSERT INTO alert_preferences ...', [userId, JSON.stringify(prefs)]);
  }
}

export default BreachAlertService;
