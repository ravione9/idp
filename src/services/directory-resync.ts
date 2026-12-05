/**
 * On-demand re-sync of a single employee against every configured directory.
 *
 * The scheduled connector runs walk the whole directory; this is the admin
 * "Sync from directory" path for one person. It probes Active Directory and
 * Google Workspace, writes whatever each one reports, and — when no configured
 * directory still holds the account — deprovisions the employee so they drop
 * out of the Universal Directory.
 */
import { execute, query, queryOne } from '../db/connection.js';
import { resyncAdUserByEmpId, type AdResyncResult } from './ad-sync.js';
import { resyncGoogleUserByEmpId, type GoogleResyncResult } from './google-sync.js';
import {
  applyDirectorySourceEnabled,
  deprovisionUser,
  reconcilePortalSuspendWhenAllDirectoryLinksDisabled,
} from './user-lifecycle.js';
import { ILGState } from '../fsm/states.js';
import logger from '../utils/logger.js';

export interface DirectoryResyncResult {
  empId: string;
  ad: AdResyncResult;
  google: GoogleResyncResult;
  /** True when at least one directory updated the row. */
  changed: boolean;
  previousEmail: string | null;
  email: string | null;
  /** True when AD or Google reported the account disabled/suspended (portal may be SUSPENDED_AUTO). */
  directoryDisabled: boolean;
  /** Set when the employee was deprovisioned for being absent everywhere. */
  removed: boolean;
  removedReason?: string;
  /** Why removal was skipped even though no directory held the account. */
  removalSkippedReason?: string;
  messages: string[];
}

const SOURCE_LABEL: Record<string, string> = { AD: 'Active Directory', GOOGLE: 'Google Workspace' };

/** Drop a stale AD/Google identity link when that directory no longer has the account. */
async function clearAbsentDirectoryLink(empId: string, system: 'AD' | 'GOOGLE'): Promise<boolean> {
  const result = await execute(
    `UPDATE identity_links SET status = 'DELETED', last_synced_at = UTC_TIMESTAMP()
      WHERE emp_id = ? AND \`system\` = ? AND status != 'DELETED'`,
    [empId, system],
  );
  return (result.affectedRows ?? 0) > 0;
}

/**
 * If the directory that auto-suspended the user is now gone (NOT_FOUND) but another
 * directory still has an enabled account, restore portal access.
 */
async function reenableIfSuspendSourceAbsent(
  empId: string,
  ad: AdResyncResult,
  google: GoogleResyncResult,
): Promise<boolean> {
  const emp = await queryOne<{ ilg_state: string }>(
    `SELECT ilg_state FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!emp || emp.ilg_state !== ILGState.SUSPENDED_AUTO) return false;

  const lastSuspend = await queryOne<{ reason_code: string }>(
    `SELECT reason_code FROM state_transitions
      WHERE emp_id = ? AND to_state = ?
      ORDER BY ts DESC LIMIT 1`,
    [empId, ILGState.SUSPENDED_AUTO],
  ).catch(() => null);
  if (!lastSuspend?.reason_code.startsWith('DIRECTORY_DISABLED:')) return false;

  const suspendSource = lastSuspend.reason_code.slice('DIRECTORY_DISABLED:'.length) as 'AD' | 'GOOGLE';
  const absentProbe = suspendSource === 'AD' ? ad : google;
  const otherProbe = suspendSource === 'AD' ? google : ad;
  if (absentProbe.outcome !== 'NOT_FOUND') return false;
  if (otherProbe.outcome !== 'UPDATED') return false;
  if (suspendSource === 'AD' ? google.suspended === true : ad.disabled === true) return false;

  return applyDirectorySourceEnabled(empId, suspendSource, {
    detail: `${SOURCE_LABEL[suspendSource]} account is gone; remaining directory reports active`,
  });
}

/**
 * Decide whether an absent account should be deprovisioned.
 *
 * Only ever true when every configured directory answered NOT_FOUND. A missing
 * connector, a bind failure, or an email clash is inconclusive, and local-only
 * or portal-admin accounts are never touched.
 */
async function resolveRemoval(
  empId: string,
  ad: AdResyncResult,
  google: GoogleResyncResult,
): Promise<{ remove: boolean; reason?: string; skipped?: string }> {
  const probes = [
    { system: 'AD', outcome: ad.outcome },
    { system: 'GOOGLE', outcome: google.outcome },
  ];
  const checked = probes.filter((p) => p.outcome !== 'NO_CONNECTOR');
  const inconclusive = checked.filter((p) => p.outcome === 'ERROR' || p.outcome === 'CONFLICT');
  const found = checked.filter((p) => p.outcome === 'UPDATED');

  if (!checked.length) return { remove: false, skipped: 'No directory connector is configured' };
  if (found.length) return { remove: false };
  if (inconclusive.length) {
    return {
      remove: false,
      skipped: `${inconclusive.map((p) => SOURCE_LABEL[p.system] ?? p.system).join(' and ')} lookup was inconclusive`,
    };
  }

  // Never strip an account that can still sign in to the console on its own.
  const localAdmin = await queryOne<{ id: number }>(
    `SELECT id FROM local_accounts WHERE emp_id = ? AND active = 1`,
    [empId],
  ).catch(() => null);
  if (localAdmin) {
    return { remove: false, skipped: 'Employee has a local portal account — remove that first' };
  }

  // A user who never came from a directory has nothing to be absent from.
  const links = await query<{ system: string }>(
    `SELECT \`system\` FROM identity_links
      WHERE emp_id = ? AND \`system\` IN ('AD', 'GOOGLE') AND status != 'DELETED'`,
    [empId],
  ).catch(() => [] as { system: string }[]);
  const looksDirectorySourced = links.length > 0
    || empId.startsWith('AD-')
    || empId.startsWith('GW-');
  if (!looksDirectorySourced) {
    return { remove: false, skipped: 'Employee is not linked to any directory (local record)' };
  }

  return {
    remove: true,
    reason: `Not found in ${checked.map((p) => SOURCE_LABEL[p.system] ?? p.system).join(' or ')}`,
  };
}

export async function resyncEmployeeFromDirectories(
  empId: string,
  actorEmpId: string,
  opts: { allowRemoval?: boolean } = {},
): Promise<DirectoryResyncResult> {
  const before = await queryOne<{ emp_id: string; email_corp: string | null; ilg_state: string }>(
    `SELECT emp_id, email_corp, ilg_state FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!before) throw new Error('Employee not found');

  // AD first: it is authoritative for sAMAccountName and department/title, and
  // it re-homes the row before Google asserts its primary email.
  const ad = await resyncAdUserByEmpId(empId);
  const google = await resyncGoogleUserByEmpId(empId);

  // Clear stale ACTIVE/DISABLED badges when a reachable directory no longer has the account.
  let linksCleared = false;
  if (ad.outcome === 'NOT_FOUND') {
    if (await clearAbsentDirectoryLink(empId, 'AD')) {
      linksCleared = true;
      logger.info({ empId }, 'Directory resync: cleared stale AD identity link (NOT_FOUND)');
    }
  }
  if (google.outcome === 'NOT_FOUND') {
    if (await clearAbsentDirectoryLink(empId, 'GOOGLE')) {
      linksCleared = true;
      logger.info({ empId }, 'Directory resync: cleared stale Google identity link (NOT_FOUND)');
    }
  }

  const messages: string[] = [];
  for (const [system, result] of [['AD', ad], ['GOOGLE', google]] as const) {
    const label = SOURCE_LABEL[system] ?? system;
    if (result.outcome === 'UPDATED') {
      if (system === 'GOOGLE' && result.suspended) {
        messages.push(`${label}: account suspended — portal access revoked`);
      } else if (system === 'AD' && result.disabled) {
        messages.push(`${label}: account disabled — portal access revoked`);
      } else {
        messages.push(`${label}: updated`);
      }
    } else if (result.outcome === 'NO_CONNECTOR') messages.push(`${label}: not configured`);
    else if (result.outcome === 'NOT_FOUND') messages.push(`${label}: no account`);
    else messages.push(`${label}: ${result.reason || result.outcome.toLowerCase()}`);
  }

  let changed = ad.changed || google.changed || linksCleared;
  let removed = false;
  let removedReason: string | undefined;
  let removalSkippedReason: string | undefined;

  const decision = await resolveRemoval(empId, ad, google);
  if (decision.remove && opts.allowRemoval !== false) {
    if (before.ilg_state === ILGState.DEPROVISIONED) {
      messages.push('Already deprovisioned');
    } else {
      await deprovisionUser(empId, 'directory_resync_missing', actorEmpId);
      await execute(
        `UPDATE identity_links SET status = 'DELETED', last_synced_at = UTC_TIMESTAMP()
          WHERE emp_id = ? AND \`system\` IN ('AD', 'GOOGLE') AND status != 'DELETED'`,
        [empId],
      );
      removed = true;
      removedReason = decision.reason;
      messages.push(`Removed from the directory — ${decision.reason}`);
      logger.warn(
        { empId, actorEmpId, reason: decision.reason },
        'Directory resync: employee deprovisioned — absent from every configured directory',
      );
    }
  } else if (decision.remove) {
    removalSkippedReason = 'Removal was not requested';
  } else if (decision.skipped) {
    removalSkippedReason = decision.skipped;
    messages.push(decision.skipped);
  }

  // Suspending directory gone + other directory still enabled → restore access.
  if (!removed) {
    const reenabled = await reenableIfSuspendSourceAbsent(empId, ad, google);
    if (reenabled) {
      changed = true;
      messages.push('Portal access restored — suspending directory no longer has the account');
    }

    const reconciled = await reconcilePortalSuspendWhenAllDirectoryLinksDisabled(empId);
    if (reconciled > 0) {
      changed = true;
      messages.push('Portal suspended — all Active Directory and Google identity links are disabled');
    }
  }

  const after = await queryOne<{ email_corp: string | null }>(
    `SELECT email_corp FROM employees WHERE emp_id = ?`,
    [empId],
  );

  const directoryDisabled = google.suspended === true || ad.disabled === true;

  return {
    empId,
    ad,
    google,
    changed,
    previousEmail: before.email_corp,
    email: after?.email_corp ?? before.email_corp,
    directoryDisabled,
    removed,
    ...(removedReason ? { removedReason } : {}),
    ...(removalSkippedReason ? { removalSkippedReason } : {}),
    messages,
  };
}
