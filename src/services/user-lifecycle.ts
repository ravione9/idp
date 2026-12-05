/**
 * User Lifecycle Service
 * ----------------------
 * Handles suspend, unsuspend, and terminate operations for employees.
 * - Revokes all active sessions (DB + Redis)
 * - Enqueues outbox ops to downstream identity systems
 * - Records lifecycle events in the lifecycle_events table
 * - Writes to the audit log
 */

import { query, queryOne, execute } from '../db/connection.js';
import { enqueueOutboxOps, getIdentityLinksForEmp } from '../utils/outbox.js';
import { redis } from '../auth/session-store.js';
import { appendAuditLog } from '../utils/audit-log.js';
import { EmployeeStateMachine } from '../fsm/employee-state-machine.js';
import { ILGState, TransitionActor, TransitionOrigin, isPortalAccessible, isValidTransition } from '../fsm/states.js';
import { emitPlatformEvent } from './event-dispatcher.js';
import {
  isAdOutboundLifecycleOp,
  isAdInboundOnlyConnector,
  propagatePortalDisableToAd,
  propagatePortalEnableToAd,
} from './connector-adapters.js';
import { revokeAllUserAppAccess } from './app-access-policy.js';
import logger from '../utils/logger.js';

const fsm = new EmployeeStateMachine();

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

async function filterInboundAdOutboundOps<T extends { system: string; op: string }>(
  ops: T[],
): Promise<T[]> {
  if (!(await isAdInboundOnlyConnector())) return ops;
  const filtered = ops.filter((o) => !isAdOutboundLifecycleOp(o.system, o.op));
  if (filtered.length < ops.length) {
    logger.info(
      { skipped: ops.length - filtered.length },
      'Lifecycle: skipped AD outbound ops — INBOUND only connector',
    );
  }
  return filtered;
}

async function revokeAllSessions(empId: string): Promise<void> {
  const sessions = await query<{ session_id: string }>(
    'SELECT session_id FROM idp_sessions WHERE emp_id = ? AND revoked_at IS NULL',
    [empId],
  );

  if (sessions.length > 0) {
    await query(
      'UPDATE idp_sessions SET revoked_at = UTC_TIMESTAMP() WHERE emp_id = ? AND revoked_at IS NULL',
      [empId],
    );

    for (const s of sessions) {
      await redis.del(`idp:session:${s.session_id}`).catch((err) =>
        logger.warn({ sessionId: s.session_id, err }, 'Failed to delete session from Redis'),
      );
    }

    logger.info({ empId, count: sessions.length }, 'Revoked all active sessions');
  }
}

// ---------------------------------------------------------------------------
// suspendUser
// ---------------------------------------------------------------------------
export async function suspendUser(empId: string, reason: string, initiatedBy: string): Promise<void> {
  const emp = await queryOne<{ emp_id: string; ilg_state: string }>(
    'SELECT emp_id, ilg_state FROM employees WHERE emp_id = ?',
    [empId],
  );

  if (!emp) {
    throw new Error('Employee not found');
  }

  if (emp.ilg_state === ILGState.SUSPENDED_HR) {
    logger.info({ empId }, 'suspendUser: employee already SUSPENDED_HR, skipping');
    return;
  }

  const oldState = emp.ilg_state;

  if (isValidTransition(oldState as ILGState, ILGState.SUSPENDED_HR)) {
    await fsm.transition({
      empId,
      toState: ILGState.SUSPENDED_HR,
      actor: TransitionActor.ADMIN,
      actorId: initiatedBy,
      origin: TransitionOrigin.LILG,
      reasonCode: reason,
      evidence: { action: 'USER_SUSPEND' },
    });
  } else {
    await execute(
      'UPDATE employees SET ilg_state = ?, ilg_state_since = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP() WHERE emp_id = ?',
      [ILGState.SUSPENDED_HR, empId],
    );
    const links = await getIdentityLinksForEmp(empId);
    const activeLinks = links.filter((l) => l.status === 'ACTIVE');
    if (activeLinks.length > 0) {
      const ops = await filterInboundAdOutboundOps(
        activeLinks.map((l) => ({
          system: l.system,
          op: 'DISABLE',
          payload: { externalId: l.external_id },
          priority: 'HIGH' as const,
        })),
      );
      if (ops.length > 0) {
        await enqueueOutboxOps(empId, ops);
      }
    }
  }

  await revokeAllSessions(empId);

  await revokeAllUserAppAccess({
    empId,
    revokedBy: initiatedBy,
    source: 'USER_SUSPEND',
    reason,
  }).catch((err) => logger.warn({ empId, err }, 'suspendUser: app access revoke failed'));

  await propagatePortalDisableToAd(empId).catch((err) =>
    logger.warn({ empId, err }, 'suspendUser: immediate AD disable failed'),
  );

  await query(
    `INSERT INTO lifecycle_events (emp_id, event_type, old_state, new_state, reason, initiated_by)
     VALUES (?, 'SUSPEND', ?, ?, ?, ?)`,
    [empId, oldState, ILGState.SUSPENDED_HR, reason, initiatedBy],
  );

  await appendAuditLog(
    initiatedBy,
    'USER_SUSPEND',
    `employee:${empId}`,
    { empId, reason, oldState, newState: ILGState.SUSPENDED_HR },
  ).catch((err) => logger.warn({ err }, 'Failed to write audit log for USER_SUSPEND'));

  emitPlatformEvent('SUSPEND', { empId, initiatedBy, context: { reason, oldState } });

  logger.info({ empId, oldState, initiatedBy }, 'Employee suspended');
}

// ---------------------------------------------------------------------------
// unsuspendUser
// ---------------------------------------------------------------------------
export async function unsuspendUser(empId: string, reason: string, initiatedBy: string): Promise<void> {
  const emp = await queryOne<{ emp_id: string; ilg_state: string }>(
    'SELECT emp_id, ilg_state FROM employees WHERE emp_id = ?',
    [empId],
  );

  if (!emp) {
    throw new Error('Employee not found');
  }

  // Idempotent: only unsuspend if currently admin-suspended
  if (emp.ilg_state !== ILGState.SUSPENDED_HR) {
    logger.info({ empId, ilg_state: emp.ilg_state }, 'unsuspendUser: employee is not SUSPENDED_HR, skipping');
    return;
  }

  const oldState = emp.ilg_state;

  // Update employee state
  await query(
    'UPDATE employees SET ilg_state = ?, updated_at = UTC_TIMESTAMP() WHERE emp_id = ?',
    [ILGState.ACTIVE, empId],
  );

  // Enqueue ENABLE outbox ops for all identity links
  const links = await getIdentityLinksForEmp(empId);

  if (links.length > 0) {
    const ops = await filterInboundAdOutboundOps(
      links.map((l) => ({
        system:   l.system,
        op:       'ENABLE',
        payload:  { externalId: l.external_id },
        priority: 'HIGH' as const,
      })),
    );
    if (ops.length > 0) {
      await enqueueOutboxOps(empId, ops);
    }
  }

  await propagatePortalEnableToAd(empId).catch((err) =>
    logger.warn({ empId, err }, 'unsuspendUser: immediate AD enable failed'),
  );

  // Record lifecycle event
  await query(
    `INSERT INTO lifecycle_events (emp_id, event_type, old_state, new_state, reason, initiated_by)
     VALUES (?, 'UNSUSPEND', ?, ?, ?, ?)`,
    [empId, oldState, ILGState.ACTIVE, reason, initiatedBy],
  );

  // Write audit log
  await appendAuditLog(
    initiatedBy,
    'USER_UNSUSPEND',
    `employee:${empId}`,
    { empId, reason, oldState, newState: ILGState.ACTIVE },
  ).catch((err) => logger.warn({ err }, 'Failed to write audit log for USER_UNSUSPEND'));

  emitPlatformEvent('UNSUSPEND', { empId, initiatedBy, context: { reason, oldState } });

  logger.info({ empId, initiatedBy }, 'Employee unsuspended');
}

// ---------------------------------------------------------------------------
// terminateUser
// ---------------------------------------------------------------------------
export async function terminateUser(empId: string, reason: string, initiatedBy: string): Promise<void> {
  const emp = await queryOne<{ emp_id: string; ilg_state: string }>(
    'SELECT emp_id, ilg_state FROM employees WHERE emp_id = ?',
    [empId],
  );

  if (!emp) {
    throw new Error('Employee not found');
  }

  // Idempotent: already departed
  if (emp.ilg_state === ILGState.DEPARTED || emp.ilg_state === ILGState.DEPROVISIONED) {
    logger.info({ empId, ilg_state: emp.ilg_state }, 'terminateUser: employee already departed, skipping');
    return;
  }

  const oldState = emp.ilg_state;

  // Update employee state
  await query(
    'UPDATE employees SET ilg_state = ?, updated_at = UTC_TIMESTAMP() WHERE emp_id = ?',
    [ILGState.DEPARTED, empId],
  );

  // Revoke all sessions
  await revokeAllSessions(empId);

  await revokeAllUserAppAccess({
    empId,
    revokedBy: initiatedBy,
    source: 'USER_TERMINATE',
    reason,
  }).catch((err) => logger.warn({ empId, err }, 'terminateUser: app access revoke failed'));

  await propagatePortalDisableToAd(empId).catch((err) =>
    logger.warn({ empId, err }, 'terminateUser: immediate AD disable failed'),
  );

  // Enqueue DISABLE + REVOKE_TOKENS + REVOKE_BINDINGS for all active identity links
  const links = await getIdentityLinksForEmp(empId);
  const activeLinks = links.filter((l) => l.status === 'ACTIVE');

  if (activeLinks.length > 0) {
    const outboxOps = await filterInboundAdOutboundOps(
      activeLinks.flatMap((l) => [
        { system: l.system, op: 'DISABLE',         payload: { externalId: l.external_id }, priority: 'HIGH' as const },
        { system: l.system, op: 'REVOKE_TOKENS',   payload: { externalId: l.external_id }, priority: 'HIGH' as const },
        { system: l.system, op: 'REVOKE_BINDINGS', payload: { externalId: l.external_id }, priority: 'HIGH' as const },
      ]),
    );
    if (outboxOps.length > 0) {
      await enqueueOutboxOps(empId, outboxOps);
    }
  }

  // Record lifecycle event
  await query(
    `INSERT INTO lifecycle_events (emp_id, event_type, old_state, new_state, reason, initiated_by)
     VALUES (?, 'TERMINATE', ?, ?, ?, ?)`,
    [empId, oldState, ILGState.DEPARTED, reason, initiatedBy],
  );

  // Write audit log
  await appendAuditLog(
    initiatedBy,
    'USER_TERMINATE',
    `employee:${empId}`,
    { empId, reason, oldState, newState: ILGState.DEPARTED },
  ).catch((err) => logger.warn({ err }, 'Failed to write audit log for USER_TERMINATE'));

  emitPlatformEvent('LEAVER', { empId, initiatedBy, context: { reason, oldState } });

  logger.info({ empId, oldState, initiatedBy }, 'Employee terminated');
}

// ---------------------------------------------------------------------------
// Directory sync — propagate disable/enable from AD / Google within sync cycle
// ---------------------------------------------------------------------------

async function getDirectoryLinkStats(empId: string): Promise<{ total: number; active: number }> {
  const row = await queryOne<{ total: number; active: number }>(
    `SELECT COUNT(*) AS total,
            SUM(CASE WHEN status = 'ACTIVE' THEN 1 ELSE 0 END) AS active
       FROM identity_links
      WHERE emp_id = ?
        AND \`system\` IN ('AD', 'GOOGLE')
        AND status != 'DELETED'`,
    [empId],
  );
  return {
    total: Number(row?.total ?? 0),
    active: Number(row?.active ?? 0),
  };
}

/** True when the employee has AD/Google links and none are ACTIVE (all DISABLED, etc.). */
export async function allDirectoryLinksDisabled(empId: string): Promise<boolean> {
  const { total, active } = await getDirectoryLinkStats(empId);
  return total > 0 && active === 0;
}

/** Suspend portal when every AD/Google identity link is disabled (bypasses skip-suspend-if-active-elsewhere). */
export async function suspendPortalIfAllDirectoryLinksDisabled(empId: string): Promise<boolean> {
  if (!(await allDirectoryLinksDisabled(empId))) return false;
  return applyDirectorySourceDisabled(
    empId,
    'AD',
    'all_directory_links_disabled',
    { detail: 'All AD and Google identity links are disabled — suspending portal access' },
    { force: true },
  );
}

/**
 * Suspend portal users who are still ACTIVE but have no ACTIVE AD/Google links (dual-directory drift).
 */
export async function reconcilePortalSuspendWhenAllDirectoryLinksDisabled(
  empId?: string,
): Promise<number> {
  const rows = empId
    ? [{ emp_id: empId }]
    : await query<{ emp_id: string }>(
      `SELECT DISTINCT e.emp_id
         FROM employees e
        WHERE e.ilg_state IN ('ACTIVE', 'REACTIVATED')
          AND EXISTS (
            SELECT 1 FROM identity_links il
             WHERE il.emp_id = e.emp_id
               AND il.\`system\` IN ('AD', 'GOOGLE')
               AND il.status != 'DELETED'
          )
          AND NOT EXISTS (
            SELECT 1 FROM identity_links il
             WHERE il.emp_id = e.emp_id
               AND il.\`system\` IN ('AD', 'GOOGLE')
               AND il.status = 'ACTIVE'
          )`,
      [],
    );

  let suspended = 0;
  for (const row of rows) {
    try {
      if (await suspendPortalIfAllDirectoryLinksDisabled(row.emp_id)) suspended++;
    } catch (err) {
      logger.warn({ empId: row.emp_id, err }, 'reconcilePortalSuspendWhenAllDirectoryLinksDisabled failed');
    }
  }
  if (suspended > 0) {
    logger.info({ suspended }, 'Directory sync: portal suspended for users with all directory links disabled');
  }
  return suspended;
}

/** Suspend portal access when AD or Google marks a user disabled (sets ilg_state_since for 24h cleanup).
 *  @returns true when an FSM suspend was applied; false when skipped (already non-accessible or
 *  admin opted to keep portal active while another directory link is still ACTIVE). */
export async function applyDirectorySourceDisabled(
  empId: string,
  source: 'AD' | 'GOOGLE',
  reason: string,
  evidenceExtra?: Record<string, unknown>,
  options?: { force?: boolean },
): Promise<boolean> {
  const emp = await queryOne<{ emp_id: string; ilg_state: string }>(
    'SELECT emp_id, ilg_state FROM employees WHERE emp_id = ?',
    [empId],
  );
  if (!emp) return false;

  if (!isPortalAccessible(emp.ilg_state)) {
    logger.debug({ empId, source, ilg_state: emp.ilg_state }, 'Directory disable: already suspended, skipping side effects');
    return false;
  }

  // Dual-directory rollout: keep portal ACTIVE if another AD/Google link is still ACTIVE.
  if (!options?.force && await shouldSkipSuspendBecauseActiveElsewhere(empId, source)) {
    logger.info(
      { empId, source, reason },
      'Directory disable: skip portal suspend — still ACTIVE in another directory (admin setting)',
    );
    return false;
  }

  const detail = typeof evidenceExtra?.['detail'] === 'string'
    ? String(evidenceExtra['detail'])
    : `${source} account disabled (${reason})`;

  await fsm.transition({
    empId,
    toState: ILGState.SUSPENDED_AUTO,
    actor: TransitionActor.SYSTEM,
    actorId: 'directory-sync',
    origin: TransitionOrigin.EXTERNAL,
    reasonCode: `DIRECTORY_DISABLED:${source}`,
    evidence: { source, reason, detail, ...evidenceExtra },
  });

  await revokeAllSessions(empId);

  // App/SCIM revoke is handled once by the FSM transition to SUSPENDED_* (avoid duplicate SKIPPED rows).

  logger.info({ empId, source, ilg_state: emp.ilg_state, detail }, 'Directory source disabled — portal access revoked');
  return true;
}

/**
 * When general_settings.skip_suspend_if_active_elsewhere is on, do not portal-suspend
 * if the employee still has an ACTIVE AD or Google identity link on a different system.
 */
async function shouldSkipSuspendBecauseActiveElsewhere(
  empId: string,
  disablingSource: 'AD' | 'GOOGLE',
): Promise<boolean> {
  try {
    const setting = await queryOne<{ skip_suspend_if_active_elsewhere: number | boolean }>(
      `SELECT skip_suspend_if_active_elsewhere FROM general_settings WHERE id = 1`,
      [],
    );
    if (!setting || !Number(setting.skip_suspend_if_active_elsewhere)) return false;

    const { total, active } = await getDirectoryLinkStats(empId);
    if (total > 0 && active === 0) return false;

    const other = await queryOne<{ c: number }>(
      `SELECT COUNT(*) AS c
         FROM identity_links
        WHERE emp_id = ?
          AND status = 'ACTIVE'
          AND \`system\` IN ('AD', 'GOOGLE')
          AND \`system\` <> ?`,
      [empId, disablingSource],
    );
    return Number(other?.c ?? 0) > 0;
  } catch (err) {
    // Column missing on older DBs before migration — fail open to previous behaviour (suspend).
    logger.debug({ empId, disablingSource, err }, 'Directory disable: could not evaluate skip-suspend setting');
    return false;
  }
}

/** Re-enable portal access when directory source reports user active again (does not override admin suspend).
 *  Only unsuspends if the latest auto-suspend was from the same directory source (AD/Google).
 *  @returns true when an FSM unsuspend was applied. */
export async function applyDirectorySourceEnabled(
  empId: string,
  source: 'AD' | 'GOOGLE',
  evidenceExtra?: Record<string, unknown>,
): Promise<boolean> {
  const emp = await queryOne<{ emp_id: string; ilg_state: string }>(
    'SELECT emp_id, ilg_state FROM employees WHERE emp_id = ?',
    [empId],
  );
  if (!emp || emp.ilg_state !== ILGState.SUSPENDED_AUTO) return false;

  if (await allDirectoryLinksDisabled(empId)) {
    logger.debug(
      { empId, source },
      'Directory enable: refusing portal unsuspend — all AD/Google identity links are disabled',
    );
    return false;
  }

  // Do not wake users suspended by Attendance IGA, Google, or the other directory.
  let lastSuspend: { reason_code: string } | null = null;
  try {
    lastSuspend = await queryOne<{ reason_code: string }>(
      `SELECT reason_code FROM state_transitions
        WHERE emp_id = ? AND to_state = ?
        ORDER BY ts DESC
        LIMIT 1`,
      [empId, ILGState.SUSPENDED_AUTO],
    );
  } catch (err) {
    logger.warn({ empId, source, err }, 'Directory enable: could not read state_transitions — leaving suspended');
    return false;
  }
  const expectedPrefix = `DIRECTORY_DISABLED:${source}`;
  if (!lastSuspend || !lastSuspend.reason_code.startsWith(expectedPrefix)) {
    logger.debug(
      {
        empId,
        source,
        lastReason: lastSuspend?.reason_code ?? null,
        expectedPrefix,
      },
      'Directory enable: SUSPENDED_AUTO not from this source — leaving suspended',
    );
    return false;
  }

  const detail = typeof evidenceExtra?.['detail'] === 'string'
    ? String(evidenceExtra['detail'])
    : `${source} account enabled`;

  await fsm.transition({
    empId,
    toState: ILGState.ACTIVE,
    actor: TransitionActor.SYSTEM,
    actorId: 'directory-sync',
    origin: TransitionOrigin.EXTERNAL,
    reasonCode: `DIRECTORY_ENABLED:${source}`,
    evidence: { source, detail, ...evidenceExtra },
  });

  logger.info({ empId, source, detail }, 'Directory source enabled — employee reactivated');
  return true;
}

/** Whether inbound sync should preserve a non-active admin/terminal/auto-suspend state. */
export function preserveIlgStateOnDirectoryImport(currentState: string): string {
  if (
    currentState === ILGState.SUSPENDED_AUTO
    || currentState === ILGState.SUSPENDED_HR
    || currentState === ILGState.DEPARTED
    || currentState === ILGState.DEPROVISIONED
    || currentState === ILGState.PENDING_MGR
    || currentState === ILGState.ESCALATED_HRBP
  ) {
    return currentState;
  }
  return ILGState.ACTIVE;
}

// ---------------------------------------------------------------------------
// deprovisionUser — remove from application and enqueue DELETE to directories
// ---------------------------------------------------------------------------
export async function deprovisionUser(empId: string, reason: string, initiatedBy: string): Promise<void> {
  const emp = await queryOne<{ emp_id: string; ilg_state: string }>(
    'SELECT emp_id, ilg_state FROM employees WHERE emp_id = ?',
    [empId],
  );

  if (!emp) {
    throw new Error('Employee not found');
  }

  if (emp.ilg_state === ILGState.DEPROVISIONED) {
    logger.info({ empId }, 'deprovisionUser: employee already DEPROVISIONED, skipping');
    return;
  }

  const oldState = emp.ilg_state;
  const fromState = oldState as ILGState;

  if (!isValidTransition(fromState, ILGState.DEPROVISIONED)) {
    if (isValidTransition(fromState, ILGState.SUSPENDED_HR)) {
      await fsm.transition({
        empId,
        toState: ILGState.SUSPENDED_HR,
        actor: TransitionActor.SYSTEM,
        actorId: initiatedBy,
        origin: TransitionOrigin.LILG,
        reasonCode: `${reason}:pre_deprovision`,
      });
    } else if (isValidTransition(fromState, ILGState.SUSPENDED_AUTO)) {
      await fsm.transition({
        empId,
        toState: ILGState.SUSPENDED_AUTO,
        actor: TransitionActor.SYSTEM,
        actorId: initiatedBy,
        origin: TransitionOrigin.LILG,
        reasonCode: `${reason}:pre_deprovision`,
      });
    }
  }

  await fsm.transition({
    empId,
    toState: ILGState.DEPROVISIONED,
    actor: TransitionActor.SYSTEM,
    actorId: initiatedBy,
    origin: TransitionOrigin.LILG,
    reasonCode: reason,
    evidence: { oldState },
  });

  await revokeAllSessions(empId);

  await revokeAllUserAppAccess({
    empId,
    revokedBy: initiatedBy,
    source: 'USER_DEPROVISION',
    reason,
  }).catch((err) => logger.warn({ empId, err }, 'deprovisionUser: app access revoke failed'));

  await execute('UPDATE local_accounts SET active = 0 WHERE emp_id = ?', [empId]);

  await query(
    `INSERT INTO lifecycle_events (emp_id, event_type, old_state, new_state, reason, initiated_by)
     VALUES (?, 'DEPROVISION', ?, ?, ?, ?)`,
    [empId, oldState, ILGState.DEPROVISIONED, reason, initiatedBy],
  );

  await appendAuditLog(
    initiatedBy,
    'USER_DEPROVISION',
    `employee:${empId}`,
    { empId, reason, oldState, newState: ILGState.DEPROVISIONED },
  ).catch((err) => logger.warn({ err }, 'Failed to write audit log for USER_DEPROVISION'));

  emitPlatformEvent('LEAVER', { empId, initiatedBy, context: { reason, oldState } });

  logger.info({ empId, oldState, initiatedBy }, 'Employee deprovisioned');
}

export type EnableByEmailResult =
  | { email: string; status: 'enabled'; empId: string; fromState: string }
  | { email: string; status: 'already_enabled'; empId: string }
  | { email: string; status: 'not_found' }
  | { email: string; status: 'failed'; error: string };

/**
 * Enable an already-present ILG user by corporate email (unsuspend / reactivate / restore).
 * Does not create users — email must match employees.email_corp.
 */
export async function enableExistingUserByEmail(
  email: string,
  initiatedBy: string,
): Promise<EnableByEmailResult> {
  const normalized = email.trim().toLowerCase();
  if (!normalized || !normalized.includes('@')) {
    return { email: normalized || email, status: 'failed', error: 'Invalid email' };
  }

  const emp = await queryOne<{ emp_id: string; ilg_state: string; email_corp: string }>(
    `SELECT emp_id, ilg_state, email_corp FROM employees WHERE LOWER(email_corp) = ? LIMIT 1`,
    [normalized],
  );
  if (!emp) {
    return { email: normalized, status: 'not_found' };
  }

  const empId = emp.emp_id;
  const fromState = emp.ilg_state as ILGState;
  if (fromState === ILGState.ACTIVE) {
    return { email: normalized, status: 'already_enabled', empId };
  }

  try {
    // Restore local login after deprovision; revive soft-disabled directory links for ENABLE outbox.
    await execute('UPDATE local_accounts SET active = 1 WHERE emp_id = ?', [empId]);
    await execute(
      `UPDATE identity_links SET status = 'ACTIVE', last_synced_at = UTC_TIMESTAMP()
        WHERE emp_id = ? AND status = 'DISABLED'`,
      [empId],
    );

    const reason = `Admin enable by email (${fromState} → ACTIVE)`;

    if (fromState === ILGState.REACTIVATED) {
      await fsm.transition({
        empId,
        toState: ILGState.ACTIVE,
        actor: TransitionActor.ADMIN,
        actorId: initiatedBy,
        origin: TransitionOrigin.LILG,
        reasonCode: 'ENABLE_BY_EMAIL:ACTIVE',
        evidence: { email: normalized, fromState, action: 'USER_ENABLE_BY_EMAIL' },
      });
    } else if (isValidTransition(fromState, ILGState.REACTIVATED)) {
      await fsm.transition({
        empId,
        toState: ILGState.REACTIVATED,
        actor: TransitionActor.ADMIN,
        actorId: initiatedBy,
        origin: TransitionOrigin.LILG,
        reasonCode: `ENABLE_BY_EMAIL:${fromState}`,
        evidence: { email: normalized, action: 'USER_ENABLE_BY_EMAIL' },
      });
      await fsm.transition({
        empId,
        toState: ILGState.ACTIVE,
        actor: TransitionActor.ADMIN,
        actorId: initiatedBy,
        origin: TransitionOrigin.LILG,
        reasonCode: 'ENABLE_BY_EMAIL:ACTIVE',
        evidence: { email: normalized, fromState, action: 'USER_ENABLE_BY_EMAIL' },
      });
    } else if (isValidTransition(fromState, ILGState.ACTIVE)) {
      await fsm.transition({
        empId,
        toState: ILGState.ACTIVE,
        actor: TransitionActor.ADMIN,
        actorId: initiatedBy,
        origin: TransitionOrigin.LILG,
        reasonCode: 'ENABLE_BY_EMAIL:ACTIVE',
        evidence: { email: normalized, fromState, action: 'USER_ENABLE_BY_EMAIL' },
      });
    } else {
      return {
        email: normalized,
        status: 'failed',
        error: `Cannot enable from state ${fromState}`,
      };
    }

    await propagatePortalEnableToAd(empId).catch((err) =>
      logger.warn({ empId, err }, 'enableExistingUserByEmail: immediate AD enable failed'),
    );

    await query(
      `INSERT INTO lifecycle_events (emp_id, event_type, old_state, new_state, reason, initiated_by)
       VALUES (?, 'ENABLE_BY_EMAIL', ?, ?, ?, ?)`,
      [empId, fromState, ILGState.ACTIVE, reason, initiatedBy],
    );

    await appendAuditLog(
      initiatedBy,
      'USER_ENABLE_BY_EMAIL',
      `employee:${empId}`,
      { empId, email: normalized, fromState, toState: ILGState.ACTIVE },
    ).catch((err) => logger.warn({ err }, 'Failed to write audit log for USER_ENABLE_BY_EMAIL'));

    logger.info({ empId, email: normalized, fromState, initiatedBy }, 'Employee enabled by email');
    return { email: normalized, status: 'enabled', empId, fromState };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    logger.warn({ err, email: normalized, empId, fromState }, 'Enable by email failed');
    return { email: normalized, status: 'failed', error: message };
  }
}

/**
 * Bulk-enable already-present users from a list of emails (deduped, case-insensitive).
 */
export async function bulkEnableUsersByEmails(
  emails: string[],
  initiatedBy: string,
): Promise<{
  total: number;
  enabled: number;
  alreadyEnabled: number;
  notFound: number;
  failed: number;
  results: EnableByEmailResult[];
}> {
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const raw of emails) {
    const e = String(raw || '').trim().toLowerCase();
    if (!e || !e.includes('@') || seen.has(e)) continue;
    seen.add(e);
    unique.push(e);
  }

  const results: EnableByEmailResult[] = [];
  let enabled = 0;
  let alreadyEnabled = 0;
  let notFound = 0;
  let failed = 0;

  for (const email of unique) {
    const r = await enableExistingUserByEmail(email, initiatedBy);
    results.push(r);
    if (r.status === 'enabled') enabled++;
    else if (r.status === 'already_enabled') alreadyEnabled++;
    else if (r.status === 'not_found') notFound++;
    else failed++;
  }

  return {
    total: unique.length,
    enabled,
    alreadyEnabled,
    notFound,
    failed,
    results,
  };
}
