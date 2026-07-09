/**
 * Task Scheduler
 * Manages scheduled privacy scans and follow-ups
 */
import { v4 as uuidv4 } from 'uuid';

export type ScheduleType = 'once' | 'daily' | 'weekly' | 'monthly' | 'custom';
export type TaskStatus = 'pending' | 'scheduled' | 'running' | 'completed' | 'failed' | 'cancelled';

export interface ScheduledTask {
  id: string;
  name: string;
  type: ScheduleType;
  status: TaskStatus;
  taskType: 'scan' | 'followup' | 'verify' | 'report' | 'custom';
  schedule: string; // cron expression or natural language
  nextRun?: Date;
  lastRun?: Date;
  config: Record<string, unknown>;
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export interface ScheduleQuery {
  status?: TaskStatus;
  type?: ScheduleType;
  taskType?: string;
  enabled?: boolean;
  due?: boolean;
}

export class TaskScheduler {
  private tasks: Map<string, ScheduledTask> = new Map();
  private timers: Map<string, NodeJS.Timeout> = new Map();
  private handlers: Map<string, Function> = new Map();

  constructor() {
    // Start the scheduler loop
    this.startSchedulerLoop();
  }

  /**
   * Schedule a task
   */
  schedule(params: {
    name: string;
    type: ScheduleType;
    taskType: ScheduledTask['taskType'];
    schedule: string;
    config?: Record<string, unknown>;
  }): ScheduledTask {
    const task: ScheduledTask = {
      id: uuidv4(),
      name: params.name,
      type: params.type,
      status: 'pending',
      taskType: params.taskType,
      schedule: params.schedule,
      config: params.config || {},
      enabled: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    this.tasks.set(task.id, task);
    this.scheduleTask(task);

    return task;
  }

  /**
   * Schedule a task for execution
   */
  private scheduleTask(task: ScheduledTask): void {
    if (!task.enabled) return;

    const delay = this.calculateDelay(task);
    if (delay === null) return;

    task.nextRun = new Date(Date.now() + delay);
    task.status = 'scheduled';

    // Clear existing timer
    const existingTimer = this.timers.get(task.id);
    if (existingTimer) {
      clearTimeout(existingTimer);
    }

    // Set new timer
    const timer = setTimeout(async () => {
      await this.executeTask(task);
    }, delay);

    this.timers.set(task.id, timer);
  }

  /**
   * Calculate delay until next run
   */
  private calculateDelay(task: ScheduledTask): number | null {
    const now = Date.now();

    switch (task.type) {
      case 'once':
        const onceTime = new Date(task.schedule).getTime();
        if (onceTime <= now) return null; // Past
        return onceTime - now;

      case 'daily':
        const dailyHour = parseInt(task.schedule) || 9; // Default 9 AM
        const dailyNext = new Date();
        dailyNext.setHours(dailyHour, 0, 0, 0);
        if (dailyNext.getTime() <= now) {
          dailyNext.setDate(dailyNext.getDate() + 1);
        }
        return dailyNext.getTime() - now;

      case 'weekly':
        const [weekday = 'monday', hour = '9'] = task.schedule.split(':');
        const weekDays = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'];
        const targetDay = weekDays.indexOf(weekday.toLowerCase());
        const weeklyNext = new Date();
        weeklyNext.setHours(parseInt(hour), 0, 0, 0);
        const currentDay = weeklyNext.getDay();
        let daysUntil = targetDay - currentDay;
        if (daysUntil <= 0) daysUntil += 7;
        weeklyNext.setDate(weeklyNext.getDate() + daysUntil);
        return weeklyNext.getTime() - now;

      case 'monthly':
        const dayOfMonth = parseInt(task.schedule) || 1;
        const monthlyNext = new Date();
        monthlyNext.setDate(dayOfMonth);
        monthlyNext.setHours(9, 0, 0, 0);
        if (monthlyNext.getTime() <= now) {
          monthlyNext.setMonth(monthlyNext.getMonth() + 1);
        }
        return monthlyNext.getTime() - now;

      case 'custom':
        // For custom, schedule is a cron expression - simplified handling
        const customNext = new Date();
        customNext.setHours(customNext.getHours() + 1);
        return customNext.getTime() - now;

      default:
        return null;
    }
  }

  /**
   * Execute a task
   */
  private async executeTask(task: ScheduledTask): Promise<void> {
    task.status = 'running';
    task.lastRun = new Date();

    try {
      const handler = this.handlers.get(task.taskType);
      if (handler) {
        await handler(task);
      }
      task.status = 'completed';
    } catch (error) {
      task.status = 'failed';
      console.error(`Task ${task.id} failed:`, error);
    }

    task.updatedAt = new Date();

    // Reschedule if recurring
    if (task.type !== 'once' && task.enabled) {
      this.scheduleTask(task);
    }
  }

  /**
   * Register a task handler
   */
  onTask(taskType: ScheduledTask['taskType'], handler: Function): void {
    this.handlers.set(taskType, handler);
  }

  /**
   * Get task by ID
   */
  getTask(id: string): ScheduledTask | undefined {
    return this.tasks.get(id);
  }

  /**
   * Query tasks
   */
  queryTasks(query: ScheduleQuery): ScheduledTask[] {
    let results = Array.from(this.tasks.values());

    if (query.status) {
      results = results.filter(t => t.status === query.status);
    }
    if (query.type) {
      results = results.filter(t => t.type === query.type);
    }
    if (query.taskType) {
      results = results.filter(t => t.taskType === query.taskType);
    }
    if (query.enabled !== undefined) {
      results = results.filter(t => t.enabled === query.enabled);
    }
    if (query.due) {
      const now = new Date();
      results = results.filter(t => t.nextRun && t.nextRun <= now && t.enabled);
    }

    return results.sort((a, b) => {
      if (!a.nextRun) return 1;
      if (!b.nextRun) return -1;
      return a.nextRun.getTime() - b.nextRun.getTime();
    });
  }

  /**
   * Update a task
   */
  updateTask(id: string, updates: Partial<ScheduledTask>): ScheduledTask | undefined {
    const task = this.tasks.get(id);
    if (!task) return undefined;

    Object.assign(task, updates, { updatedAt: new Date() });
    
    if (updates.schedule || updates.enabled !== undefined) {
      this.scheduleTask(task);
    }

    return task;
  }

  /**
   * Cancel a task
   */
  cancelTask(id: string): boolean {
    const task = this.tasks.get(id);
    if (!task) return false;

    task.status = 'cancelled';
    task.enabled = false;

    const timer = this.timers.get(id);
    if (timer) {
      clearTimeout(timer);
      this.timers.delete(id);
    }

    task.updatedAt = new Date();
    return true;
  }

  /**
   * Delete a task
   */
  deleteTask(id: string): boolean {
    this.cancelTask(id);
    return this.tasks.delete(id);
  }

  /**
   * Get due tasks
   */
  getDueTasks(): ScheduledTask[] {
    return this.queryTasks({ due: true, enabled: true });
  }

  /**
   * Get upcoming tasks
   */
  getUpcomingTasks(limit = 10): ScheduledTask[] {
    const all = this.queryTasks({ enabled: true });
    return all.slice(0, limit);
  }

  /**
   * Get task statistics
   */
  getStats(): {
    total: number;
    byStatus: Record<string, number>;
    byType: Record<string, number>;
    dueCount: number;
  } {
    const tasks = Array.from(this.tasks.values());
    
    const byStatus: Record<string, number> = {};
    const byType: Record<string, number> = {};

    for (const task of tasks) {
      byStatus[task.status] = (byStatus[task.status] || 0) + 1;
      byType[task.taskType] = (byType[task.taskType] || 0) + 1;
    }

    return {
      total: tasks.length,
      byStatus,
      byType,
      dueCount: this.getDueTasks().length,
    };
  }

  /**
   * Start default scheduled tasks
   */
  startDefaultSchedules(): void {
    // Daily scan at 9 AM
    this.schedule({
      name: 'Daily Privacy Scan',
      type: 'daily',
      taskType: 'scan',
      schedule: '9',
      config: { scanType: 'quick' },
    });

    // Weekly full scan on Monday at 8 AM
    this.schedule({
      name: 'Weekly Full Scan',
      type: 'weekly',
      taskType: 'scan',
      schedule: 'monday:8',
      config: { scanType: 'full' },
    });

    // Daily follow-up check
    this.schedule({
      name: 'Daily Follow-up Check',
      type: 'daily',
      taskType: 'followup',
      schedule: '10',
    });

    // Weekly report on Sunday
    this.schedule({
      name: 'Weekly Privacy Report',
      type: 'weekly',
      taskType: 'report',
      schedule: 'sunday:18',
    });
  }

  /**
   * Start scheduler loop (for checking due tasks)
   */
  private startSchedulerLoop(): void {
    setInterval(() => {
      const dueTasks = this.getDueTasks();
      for (const task of dueTasks) {
        if (task.status !== 'running') {
          this.scheduleTask(task);
        }
      }
    }, 60000); // Check every minute
  }
}

export const taskScheduler = new TaskScheduler();
