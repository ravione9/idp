/**
 * Auto-deprovision employees who have been suspended/disabled for longer than the grace period.
 * Directory sync suspends within a connector cycle; this job removes them after the grace window.
 */
import { query } from '../db/connection.js';
import { withSchedLock } from '../utils/sched-lock.js';
import { deprovisionUser } from './user-lifecycle.js';
import logger from '../utils/logger.js';

let timer: ReturnType<typeof setInterval> | null = null;

const TICK_MS = 5 * 60 * 1000;
const LOCK_TTL_MS = 270_000;

/** Grace period before AUTO deprovision (minutes). Default 30. `DEPROVISION_AFTER_HOURS` overrides when set. */
export function resolveDeprovisionGraceMinutes(): number {
  const minRaw = process.env['DEPROVISION_AFTER_MINUTES'];
  if (minRaw !== undefined && minRaw.trim() !== '') {
    const m = parseInt(minRaw, 10);
    if (Number.isFinite(m) && m >= 1) return m;
  }
  const hrRaw = process.env['DEPROVISION_AFTER_HOURS'];
  if (hrRaw !== undefined && hrRaw.trim() !== '') {
    const h = parseInt(hrRaw, 10);
    if (Number.isFinite(h) && h >= 1) return h * 60;
  }
  return 30;
}

const DEPROVISION_AFTER_MINUTES = resolveDeprovisionGraceMinutes();

function deprovisionReasonLabel(): string {
  if (process.env['DEPROVISION_AFTER_MINUTES']?.trim()) {
    return `AUTO_DEPROVISION_${DEPROVISION_AFTER_MINUTES}M`;
  }
  if (process.env['DEPROVISION_AFTER_HOURS']?.trim()) {
    return `AUTO_DEPROVISION_${process.env['DEPROVISION_AFTER_HOURS']}H`;
  }
  return `AUTO_DEPROVISION_${DEPROVISION_AFTER_MINUTES}M`;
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
  logger.info(
    { tickMs: TICK_MS, deprovisionAfterMinutes: DEPROVISION_AFTER_MINUTES },
    'Deprovision scheduler started',
  );
}

export function stopDeprovisionScheduler(): void {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

async function sweep(): Promise<void> {
  try {
    const rows = await query<{ emp_id: string; ilg_state: string }>(
      `SELECT emp_id, ilg_state
         FROM employees
        WHERE ilg_state IN ('SUSPENDED_AUTO', 'SUSPENDED_HR', 'DEPARTED')
          AND ilg_state_since <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? MINUTE)
        ORDER BY ilg_state_since ASC
        LIMIT 200`,
      [DEPROVISION_AFTER_MINUTES],
    );

    if (!rows.length) return;

    let deprovisioned = 0;
    let failed = 0;
    const reason = deprovisionReasonLabel();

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
      {
        candidates: rows.length,
        deprovisioned,
        failed,
        deprovisionAfterMinutes: DEPROVISION_AFTER_MINUTES,
      },
      'Deprovision sweep complete',
    );
  } catch (err) {
    logger.warn({ err }, 'Deprovision sweep failed');
  }
}