/**
 * Auto-deprovision employees who have been suspended/disabled for longer than the grace period.
 * Directory sync suspends within a connector cycle; this job removes them after the grace window.
 */
import { query, queryOne } from '../db/connection.js';
import { withSchedLock } from '../utils/sched-lock.js';
import { deprovisionUser } from './user-lifecycle.js';
import logger from '../utils/logger.js';

let timer: ReturnType<typeof setInterval> | null = null;

const TICK_MS = 5 * 60 * 1000;
const LOCK_TTL_MS = 270_000;
const MIN_GRACE_MINUTES = 1;
const MAX_GRACE_MINUTES = 10_080; // 7 days

let cachedMinutes: number | null = null;
let cachedAt = 0;
const CACHE_MS = 60_000;

/** Env-only fallback when general_settings column is missing or unreadable. */
export function resolveDeprovisionGraceMinutesFromEnv(): number {
  const minRaw = process.env['DEPROVISION_AFTER_MINUTES'];
  if (minRaw !== undefined && minRaw.trim() !== '') {
    const m = parseInt(minRaw, 10);
    if (Number.isFinite(m) && m >= MIN_GRACE_MINUTES) return Math.min(MAX_GRACE_MINUTES, m);
  }
  const hrRaw = process.env['DEPROVISION_AFTER_HOURS'];
  if (hrRaw !== undefined && hrRaw.trim() !== '') {
    const h = parseInt(hrRaw, 10);
    if (Number.isFinite(h) && h >= 1) return Math.min(MAX_GRACE_MINUTES, h * 60);
  }
  return 30;
}

export function invalidateDeprovisionGraceCache(): void {
  cachedMinutes = null;
  cachedAt = 0;
}

function clampGraceMinutes(value: number): number {
  if (!Number.isFinite(value)) return 30;
  return Math.min(MAX_GRACE_MINUTES, Math.max(MIN_GRACE_MINUTES, Math.floor(value)));
}

/** Effective grace period: General Settings → env → default 30. */
export async function getDeprovisionGraceMinutes(): Promise<number> {
  const now = Date.now();
  if (cachedMinutes !== null && now - cachedAt < CACHE_MS) return cachedMinutes;

  try {
    const row = await queryOne<{ deprovision_after_minutes: number }>(
      `SELECT deprovision_after_minutes FROM general_settings WHERE id = 1`,
      [],
    );
    if (row?.deprovision_after_minutes != null && Number(row.deprovision_after_minutes) >= MIN_GRACE_MINUTES) {
      cachedMinutes = clampGraceMinutes(Number(row.deprovision_after_minutes));
      cachedAt = now;
      return cachedMinutes;
    }
  } catch {
    // column missing on older DBs
  }

  cachedMinutes = clampGraceMinutes(resolveDeprovisionGraceMinutesFromEnv());
  cachedAt = now;
  return cachedMinutes;
}

export function startDeprovisionScheduler(): void {
  if (timer) return;
  setTimeout(() => {
    void withSchedLock('deprovision-sweep', LOCK_TTL_MS, sweep);
  }, 30_000).unref?.();
  timer = setInterval(() => {
    void withSchedLock('deprovision-sweep', LOCK_TTL_MS, sweep);
  }, TICK_MS);
  timer.unref?.();
  logger.info({ tickMs: TICK_MS }, 'Deprovision scheduler started');
}

export function stopDeprovisionScheduler(): void {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

async function sweep(): Promise<void> {
  try {
    const graceMinutes = await getDeprovisionGraceMinutes();
    const rows = await query<{ emp_id: string; ilg_state: string }>(
      `SELECT emp_id, ilg_state
         FROM employees
        WHERE ilg_state IN ('SUSPENDED_AUTO', 'SUSPENDED_HR', 'DEPARTED')
          AND ilg_state_since <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? MINUTE)
        ORDER BY ilg_state_since ASC
        LIMIT 200`,
      [graceMinutes],
    );

    if (!rows.length) return;

    let deprovisioned = 0;
    let failed = 0;
    const reason = `AUTO_DEPROVISION_${graceMinutes}M`;

    for (const row of rows) {
      try {
        await deprovisionUser(row.emp_id, reason, 'deprovision-scheduler');
        deprovisioned++;
      } catch (err) {
        failed++;
        logger.warn(
          { empId: row.emp_id, ilg_state: row.ilg_state, err },
          'Deprovision sweep: failed to deprovision employee',
        );
      }
    }

    logger.info(
      { candidates: rows.length, deprovisioned, failed, deprovisionAfterMinutes: graceMinutes },
      'Deprovision sweep complete',
    );
  } catch (err) {
    logger.warn({ err }, 'Deprovision sweep failed');
  }
}