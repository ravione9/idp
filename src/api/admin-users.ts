/**
 * Admin — Unified User Directory API
 * Mounted at /api/admin/users
 *
 * Endpoints:
 *   GET    /                              — list employees with linked identity sources
 *   GET    /:empId                        — full profile with identity links + login history
 *   POST   /local                         — create a brand-new local employee + local account
 *   POST   /:empId/reset-password         — admin-initiated password reset with multi-source writeback
 *   POST   /:empId/link-identity          — manually attach an identity link (AD / Google / etc.)
 *   DELETE /:empId/identity-links/:linkId — remove an identity link
 */
import { Router, Request, Response } from 'express';
import { v4 as uuidv4 } from 'uuid';
import bcrypt from 'bcryptjs';
import { requireAuth } from '../auth/middleware.js';
import { requireRole, requirePortalModule } from '../auth/rbac.js';
import { query, queryOne, execute } from '../db/connection.js';
import { resetEmployeePassword } from '../services/admin-password-reset.js';
import { reconcileDynamicGroupsForEmployee } from '../services/dynamic-groups.js';
import { backfillAdIdentityLinkIfMissing } from '../services/ad-sync.js';
import { resyncEmployeeFromDirectories } from '../services/directory-resync.js';
import { assignPortalRole, revokePortalRole } from '../services/local-admin.js';
import { asyncHandler } from '../utils/async-handler.js';
import logger from '../utils/logger.js';
import { z } from 'zod';
import qrcode from 'qrcode';
import {
  getMfaStatus,
  startEnrollment,
  confirmEnrollment,
  disableMfa,
  regenerateBackupCodes,
} from '../auth/mfa.js';
import { clearMfaGrace } from '../auth/mfa-grace.js';
import {
  MFA_METHOD_KEYS,
  listMfaGroupPolicies,
  serializeGroupPolicy,
  type MfaMethodKey,
} from '../auth/mfa-methods.js';
import { PORTAL_ACCESSIBLE_STATES } from '../fsm/states.js';
import { enforcePasswordPolicy } from '../services/password-policy.js';
import { suspendUser, deprovisionUser, bulkEnableUsersByEmails } from '../services/user-lifecycle.js';
import { appendAuditLog } from '../utils/audit-log.js';
import { writeDirectoryUserAudit } from '../services/google-attr-map.js';
import crypto from 'crypto';

const MFA_METHOD_ENUM = z.enum(
  MFA_METHOD_KEYS as unknown as [MfaMethodKey, ...MfaMethodKey[]],
);
const router = Router();
router.use(requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), requirePortalModule('identity_users'));

function parsePolicyStringArray(raw: unknown): string[] {
  const normalize = (arr: unknown[]): string[] => arr
    .map((v) => String(v ?? '').trim())
    .filter((v) => v.length > 0);

  if (Array.isArray(raw)) return normalize(raw);
  if (typeof raw !== 'string') return [];
  const trimmed = raw.trim();
  if (!trimmed) return [];

  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (Array.isArray(parsed)) return normalize(parsed);
  } catch {
    // Fall back to comma-separated parsing.
  }
  return normalize(trimmed.split(','));
}

async function isUserExcludedFromPolicyMfa(empId: string): Promise<boolean> {
  try {
    const excludedRow = await queryOne<{ policy_value: string }>(
      `SELECT policy_value
         FROM mfa_policy
        WHERE policy_key = 'excluded_group_ids'
        LIMIT 1`,
      [],
    );
    if (!excludedRow?.policy_value) return false;

    const excludedGroupIds = parsePolicyStringArray(excludedRow.policy_value);
    if (excludedGroupIds.length === 0) return false;

    const placeholders = excludedGroupIds.map(() => '?').join(', ');
    const row = await queryOne<{ n: number }>(
      `SELECT COUNT(*) AS n
         FROM group_members
        WHERE emp_id = ?
          AND group_id IN (${placeholders})`,
      [empId, ...excludedGroupIds],
    );
    return Number(row?.n ?? 0) > 0;
  } catch (err) {
    logger.warn({ empId, err }, 'MFA group exclusion lookup failed');
    return false;
  }
}

type DirectorySearchParsed =
  | { mode: 'domain'; domain: string; text: string }
  | { mode: 'email'; localPart: string; domain: string; text: string }
  | { mode: 'general'; text: string };

/** True for corporate domain filters (e.g. lenskart.com, fos.lenskart.in) — not dotted names like vaneet.goyal. */
function looksLikeEmailDomain(candidate: string, opts: { hadAtPrefix?: boolean } = {}): boolean {
  if (!candidate.includes('.') || candidate.includes(' ') || candidate.includes('@')) return false;
  if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(candidate)) {
    return false;
  }
  if (!/\.(com|co|in|sg|net|org|io|ai|cloud|corp|local|internal|edu|gov)$/i.test(candidate)) {
    return false;
  }
  const labels = candidate.split('.');
  // Single-dot: lenskart.com
  if (labels.length === 2) return true;
  // Classic 3-label corp domain: fos.lenskart.in
  if (labels.length === 3) return true;
  // Longer hosts only when explicitly marked with @ (avoids john.fos.lenskart.in as domain mode)
  return opts.hadAtPrefix === true;
}

/** Escape LIKE wildcards in user search input. */
function escapeLike(raw: string): string {
  return raw.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

/**
 * Classify Universal Directory search:
 * - domain: `@fos.lenskart.in` / `lenskart.com` → mailbox suffix match
 * - email:  `user@domain` → exact / local-part / domain-aware match
 * - general: name, emp id, username, AD/Google external id
 */
function parseDirectorySearchQuery(raw: string): DirectorySearchParsed {
  const text = raw.trim();
  if (!text) return { mode: 'general', text };

  const emailMatch = text.match(/^([^@\s]+)@([^@\s]+)$/i);
  if (emailMatch?.[1] && emailMatch[2] && looksLikeEmailDomain(emailMatch[2].toLowerCase())) {
    return {
      mode: 'email',
      localPart: emailMatch[1].toLowerCase(),
      domain: emailMatch[2].toLowerCase(),
      text,
    };
  }

  const hadAtPrefix = text.startsWith('@');
  const candidate = text.replace(/^@+/, '').toLowerCase();
  if (looksLikeEmailDomain(candidate, { hadAtPrefix })) {
    return { mode: 'domain', domain: candidate, text };
  }

  return { mode: 'general', text };
}

/** Shared name / id / directory-link predicates for a LIKE pattern. */
function pushGeneralDirectorySearch(
  where: string[],
  params: unknown[],
  like: string,
): void {
  where.push(`(
    LOWER(COALESCE(e.full_name, '')) LIKE ? ESCAPE '\\\\'
    OR LOWER(COALESCE(e.first_name, '')) LIKE ? ESCAPE '\\\\'
    OR LOWER(COALESCE(e.last_name, '')) LIKE ? ESCAPE '\\\\'
    OR LOWER(COALESCE(e.email_corp, '')) LIKE ? ESCAPE '\\\\'
    OR LOWER(COALESCE(e.emp_id, '')) LIKE ? ESCAPE '\\\\'
    OR LOWER(COALESCE(e.employee_number, '')) LIKE ? ESCAPE '\\\\'
    OR LOWER(COALESCE(e.username, '')) LIKE ? ESCAPE '\\\\'
    OR EXISTS (
      SELECT 1 FROM identity_links ilx
       WHERE ilx.emp_id = e.emp_id
         AND ilx.status != 'DELETED'
         AND LOWER(COALESCE(ilx.external_id, '')) LIKE ? ESCAPE '\\\\'
    )
  )`);
  params.push(like, like, like, like, like, like, like, like);
}

/** Build WHERE clauses shared by the Users list and CSV export. */
function buildDirectoryUserFilters(query: Request['query']): { where: string[]; params: unknown[] } {
  const search = (query['q'] as string)?.trim() ?? '';
  const state = (query['state'] as string)?.trim() ?? '';
  const source = (query['source'] as string)?.trim() ?? '';
  const department = (query['department'] as string)?.trim() ?? '';
  const manager = (query['manager'] as string)?.trim() ?? '';
  const location = (query['location'] as string)?.trim() ?? '';
  const empType = (query['employeeType'] as string)?.trim() ?? '';
  const employeeId = (query['employeeId'] as string)?.trim() ?? '';
  const includeInactive = query['includeInactive'] === '1';

  const where: string[] = [];
  const params: unknown[] = [];

  if (search) {
    const parsed = parseDirectorySearchQuery(search);
    if (parsed.mode === 'domain') {
      where.push(`(
        LOWER(COALESCE(e.email_corp, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.full_name, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.emp_id, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.employee_number, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.username, '')) LIKE ? ESCAPE '\\\\'
        OR EXISTS (
          SELECT 1 FROM identity_links ilx
           WHERE ilx.emp_id = e.emp_id
             AND ilx.status != 'DELETED'
             AND LOWER(COALESCE(ilx.external_id, '')) LIKE ? ESCAPE '\\\\'
        )
      )`);
      const like = `%${escapeLike(parsed.text.toLowerCase())}%`;
      const domainSuffix = `%@${escapeLike(parsed.domain)}`;
      params.push(domainSuffix, like, like, like, like, domainSuffix);
    } else if (parsed.mode === 'email') {
      where.push(`(
        LOWER(COALESCE(e.email_corp, '')) = ?
        OR LOWER(COALESCE(e.email_corp, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.email_corp, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.full_name, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.first_name, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.last_name, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.emp_id, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.employee_number, '')) LIKE ? ESCAPE '\\\\'
        OR LOWER(COALESCE(e.username, '')) LIKE ? ESCAPE '\\\\'
        OR EXISTS (
          SELECT 1 FROM identity_links ilx
           WHERE ilx.emp_id = e.emp_id
             AND ilx.status != 'DELETED'
             AND LOWER(COALESCE(ilx.external_id, '')) LIKE ? ESCAPE '\\\\'
        )
      )`);
      const exact = `${parsed.localPart}@${parsed.domain}`;
      const localAtDomain = `${escapeLike(parsed.localPart)}%@${escapeLike(parsed.domain)}`;
      const contains = `%${escapeLike(parsed.text.toLowerCase())}%`;
      const localLike = `%${escapeLike(parsed.localPart)}%`;
      params.push(
        exact,
        localAtDomain,
        contains,
        localLike,
        localLike,
        localLike,
        localLike,
        localLike,
        localLike,
        localLike,
      );
    } else {
      const tokens = parsed.text.toLowerCase().split(/\s+/).filter((t) => t.length > 0);
      if (tokens.length > 1) {
        for (const token of tokens) {
          pushGeneralDirectorySearch(where, params, `%${escapeLike(token)}%`);
        }
      } else {
        pushGeneralDirectorySearch(where, params, `%${escapeLike(parsed.text.toLowerCase())}%`);
      }
    }
  }
  if (employeeId) {
    where.push('(e.emp_id = ? OR e.employee_number = ?)');
    params.push(employeeId, employeeId);
  }
  if (department) {
    where.push('e.dept_id = ?');
    params.push(department);
  }
  if (manager) {
    where.push('(e.manager_emp_id = ? OR e.manager_emp_id IN (SELECT emp_id FROM employees WHERE email_corp = ? OR full_name LIKE ?))');
    params.push(manager, manager.toLowerCase(), `%${manager}%`);
  }
  if (location) {
    where.push('(e.location LIKE ? OR e.city LIKE ?)');
    params.push(`%${location}%`, `%${location}%`);
  }
  if (empType) {
    where.push('e.employment_type = ?');
    params.push(empType);
  }
  if (state === 'SUSPENDED') {
    where.push(`e.ilg_state IN ('SUSPENDED_AUTO', 'SUSPENDED_HR')`);
  } else if (state) {
    where.push('e.ilg_state = ?');
    params.push(state);
  } else if (!includeInactive) {
    const placeholders = PORTAL_ACCESSIBLE_STATES.map(() => '?').join(', ');
    where.push(`e.ilg_state IN (${placeholders})`);
    params.push(...PORTAL_ACCESSIBLE_STATES);
  }
  if (source === 'LOCAL') {
    where.push(`la.id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM identity_links ilx
       WHERE ilx.emp_id = e.emp_id
         AND ilx.\`system\` IN ('AD', 'GOOGLE')
         AND ilx.status = 'ACTIVE'
    )`);
  } else if (source) {
    where.push(`EXISTS (SELECT 1 FROM identity_links il WHERE il.emp_id = e.emp_id AND il.\`system\` = ? AND il.status = 'ACTIVE')`);
    params.push(source);
  }

  return { where, params };
}

// ---------------------------------------------------------------------------
// GET /  — paginated employee list with linked identity sources
// ---------------------------------------------------------------------------
router.get('/', async (req: Request, res: Response): Promise<void> => {
  const limit  = Math.min(parseInt((req.query['limit']  as string) ?? '100', 10), 1000);
  const offset = parseInt((req.query['offset'] as string) ?? '0', 10);
  const { where, params } = buildDirectoryUserFilters(req.query);
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

  const rows = await query<Record<string, unknown>>(
    `SELECT e.emp_id, e.employee_number, e.full_name, e.first_name, e.last_name, e.username,
            e.email_corp, e.dept_id, e.role AS designation, e.employment_type,
            e.ilg_state, e.ilg_state_since, e.hire_date, e.manager_emp_id,
            e.mobile, e.location, e.cost_center, e.photo_url, e.attrs_synced_at, e.sync_status,
            CASE WHEN la.role IN ('ADMIN','SUPER_ADMIN','APP_CONTRIBUTOR','USER_GROUP_MANAGER','CUSTOM') THEN la.role ELSE NULL END AS portal_role,
            la.last_login_at, la.active AS local_active,
            CAST(COALESCE(
              GROUP_CONCAT(DISTINCT il.\`system\` ORDER BY il.\`system\` SEPARATOR ','), ''
            ) AS CHAR CHARACTER SET utf8mb4) AS identity_sources,
            MAX(il.last_synced_at) AS last_synced_at,
            COUNT(DISTINCT il.id) AS identity_link_count
       FROM employees e
       LEFT JOIN local_accounts la ON la.emp_id = e.emp_id AND la.active = 1
       LEFT JOIN identity_links il ON il.emp_id = e.emp_id AND il.status = 'ACTIVE'
       ${whereSql}
       GROUP BY e.emp_id, e.employee_number, e.full_name, e.first_name, e.last_name, e.username,
                e.email_corp, e.dept_id, e.role, e.employment_type,
                e.ilg_state, e.ilg_state_since, e.hire_date, e.manager_emp_id,
                e.mobile, e.location, e.cost_center, e.photo_url, e.attrs_synced_at, e.sync_status,
                la.role, la.last_login_at, la.active
       ORDER BY e.full_name ASC
       LIMIT ? OFFSET ?`,
    [...params, limit, offset],
  );

  const total = await queryOne<{ n: number }>(
    `SELECT COUNT(DISTINCT e.emp_id) AS n
       FROM employees e
       LEFT JOIN local_accounts la ON la.emp_id = e.emp_id AND la.active = 1
       ${whereSql}`,
    params,
  );

  // Aggregate source counts for the same filter (not just the current page)
  const sourceStats = await queryOne<{ with_ad: number; with_google: number; local_only: number }>(
    `SELECT
       COUNT(DISTINCT CASE WHEN EXISTS (
         SELECT 1 FROM identity_links il2
          WHERE il2.emp_id = e.emp_id AND il2.\`system\` = 'AD' AND il2.status != 'DELETED'
       ) THEN e.emp_id END) AS with_ad,
       COUNT(DISTINCT CASE WHEN EXISTS (
         SELECT 1 FROM identity_links il2
          WHERE il2.emp_id = e.emp_id AND il2.\`system\` = 'GOOGLE' AND il2.status = 'ACTIVE'
       ) THEN e.emp_id END) AS with_google,
       COUNT(DISTINCT CASE WHEN NOT EXISTS (
         SELECT 1 FROM identity_links il2
          WHERE il2.emp_id = e.emp_id AND il2.status = 'ACTIVE'
       ) AND la.id IS NOT NULL THEN e.emp_id END) AS local_only
       FROM employees e
       LEFT JOIN local_accounts la ON la.emp_id = e.emp_id AND la.active = 1
       ${whereSql}`,
    params,
  ).catch(() => null);

  const adAccountTotal = await queryOne<{ n: number }>(
    `SELECT COUNT(*) AS n FROM identity_links WHERE \`system\` = 'AD' AND status != 'DELETED'`,
    [],
  ).catch(() => null);

  res.json({
    // Always stringify identity_sources — mysql2 may still surface GROUP_CONCAT as Buffer.
    data: rows.map((row) => ({
      ...row,
      identity_sources: coerceIdentitySources(row['identity_sources']),
    })),
    total: total?.n ?? 0,
    limit,
    offset,
    stats: {
      withAd: Number(sourceStats?.with_ad ?? 0),
      adAccounts: Number(adAccountTotal?.n ?? 0),
      withGoogle: Number(sourceStats?.with_google ?? 0),
      localOnly: Number(sourceStats?.local_only ?? 0),
    },
  });
});

/** Normalize GROUP_CONCAT / BLOB identity_sources to a plain CSV string for the SPA. */
function coerceIdentitySources(raw: unknown): string {
  if (raw == null) return '';
  if (typeof raw === 'string') return raw;
  if (Array.isArray(raw)) return raw.map(String).filter(Boolean).join(',');
  if (Buffer.isBuffer(raw)) return raw.toString('utf8');
  if (raw instanceof Uint8Array) return Buffer.from(raw).toString('utf8');
  if (typeof raw === 'object' && Array.isArray((raw as { data?: unknown }).data)) {
    try {
      return Buffer.from((raw as { data: number[] }).data).toString('utf8');
    } catch {
      return '';
    }
  }
  return String(raw);
}

// ---------------------------------------------------------------------------
// GET /export  — CSV export of directory users (must be before /:empId)
// ---------------------------------------------------------------------------
router.get('/export', asyncHandler(async (req: Request, res: Response) => {
  const { where, params } = buildDirectoryUserFilters(req.query);
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const limit = Math.min(parseInt((req.query['limit'] as string) ?? '100000', 10), 100000);

  const rows = await query<Record<string, unknown>>(
    `SELECT e.emp_id, e.employee_number, e.first_name, e.last_name, e.full_name, e.username,
            e.email_corp, e.dept_id, e.role, e.ilg_state, e.manager_emp_id, e.mobile,
            e.location, e.cost_center, e.employment_type, e.hire_date, e.sync_status, e.attrs_synced_at,
            CAST(COALESCE(
              GROUP_CONCAT(DISTINCT il.\`system\` ORDER BY il.\`system\` SEPARATOR ','), ''
            ) AS CHAR CHARACTER SET utf8mb4) AS identity_sources
       FROM employees e
       LEFT JOIN local_accounts la ON la.emp_id = e.emp_id AND la.active = 1
       LEFT JOIN identity_links il ON il.emp_id = e.emp_id AND il.status = 'ACTIVE'
       ${whereSql}
       GROUP BY e.emp_id, e.employee_number, e.first_name, e.last_name, e.full_name, e.username,
                e.email_corp, e.dept_id, e.role, e.ilg_state, e.manager_emp_id, e.mobile,
                e.location, e.cost_center, e.employment_type, e.hire_date, e.sync_status, e.attrs_synced_at
       ORDER BY e.full_name ASC
       LIMIT ?`,
    [...params, limit],
  );

  const headers = [
    'emp_id', 'employee_number', 'first_name', 'last_name', 'full_name', 'username',
    'email', 'department', 'designation', 'state', 'sources', 'manager', 'mobile', 'location',
    'cost_center', 'employee_type', 'joining_date', 'sync_status', 'last_sync',
  ];
  const lines = [headers.join(',')];
  for (const r of rows) {
    lines.push([
      r['emp_id'], r['employee_number'], r['first_name'], r['last_name'], r['full_name'], r['username'],
      r['email_corp'], r['dept_id'], r['role'], r['ilg_state'], coerceIdentitySources(r['identity_sources']),
      r['manager_emp_id'], r['mobile'],
      r['location'], r['cost_center'], r['employment_type'], r['hire_date'], r['sync_status'], r['attrs_synced_at'],
    ].map((v) => JSON.stringify(v ?? '')).join(','));
  }
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="directory-users.csv"');
  res.send(`\uFEFF${lines.join('\n')}`);
}));

// ---------------------------------------------------------------------------
// POST /bulk-action  — enable/disable/delete/reset/assign/export/welcome
// ---------------------------------------------------------------------------
const bulkActionSchema = z.object({
  action: z.enum([
    'enable', 'disable', 'delete', 'reset_password',
    'assign_groups', 'assign_roles', 'assign_apps',
    'export', 'send_welcome',
  ]),
  empIds: z.array(z.string().min(1).max(20)).min(1).max(500),
  groupIds: z.array(z.string()).optional(),
  roleIds: z.array(z.string()).optional(),
  appIds: z.array(z.string()).optional(),
  password: z.string().min(10).optional(),
});

router.post('/bulk-action', asyncHandler(async (req: Request, res: Response) => {
  const parsed = bulkActionSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId ?? 'system';
  const { action, empIds, groupIds, password } = parsed.data;
  const results: Array<{ empId: string; ok: boolean; error?: string }> = [];

  for (const empId of empIds) {
    try {
      if (action === 'enable') {
        await execute(`UPDATE employees SET ilg_state = 'ACTIVE', ilg_state_since = UTC_TIMESTAMP(), updated_at = UTC_TIMESTAMP() WHERE emp_id = ?`, [empId]);
      } else if (action === 'disable') {
        await suspendUser(empId, 'Bulk disable from Universal Directory', adminId);
      } else if (action === 'delete') {
        await deprovisionUser(empId, 'Bulk delete from Universal Directory', adminId);
      } else if (action === 'reset_password') {
        const pwd = password || `Tmp!${uuidv4().replace(/-/g, '').slice(0, 10)}`;
        const policyErr = await enforcePasswordPolicy(pwd);
        if (policyErr) throw new Error(policyErr);
        const hash = await bcrypt.hash(pwd, 10);
        await execute(
          `UPDATE local_accounts SET password_hash = ? WHERE emp_id = ? AND active = 1`,
          [hash, empId],
        );
      } else if (action === 'assign_groups' && groupIds?.length) {
        for (const gid of groupIds) {
          await execute(
            `INSERT IGNORE INTO group_members (group_id, emp_id, added_by) VALUES (?, ?, ?)`,
            [gid, empId, adminId],
          );
        }
      } else if (action === 'send_welcome') {
        logger.info({ empId, adminId }, 'Bulk welcome email requested (delivery pending)');
      }
      results.push({ empId, ok: true });
    } catch (err) {
      results.push({ empId, ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  }

  await appendAuditLog(adminId, `BULK_${action.toUpperCase()}`, 'employees', {
    count: empIds.length,
    ok: results.filter((r) => r.ok).length,
  });

  res.json({
    success: results.every((r) => r.ok),
    action,
    processed: results.length,
    succeeded: results.filter((r) => r.ok).length,
    failed: results.filter((r) => !r.ok).length,
    results,
  });
}));

const bulkEnableByEmailSchema = z.object({
  emails: z.array(z.string().min(1)).min(1).max(5000),
});

/** Enable already-present users by corporate email (no create). Must be before /:empId. */
router.post('/bulk-enable-by-email', asyncHandler(async (req: Request, res: Response) => {
  const parsed = bulkEnableByEmailSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId ?? 'system';
  const summary = await bulkEnableUsersByEmails(parsed.data.emails, adminId);
  await appendAuditLog(adminId, 'BULK_ENABLE_BY_EMAIL', 'employees', {
    total: summary.total,
    enabled: summary.enabled,
    alreadyEnabled: summary.alreadyEnabled,
    notFound: summary.notFound,
    failed: summary.failed,
  }).catch((err) => logger.warn({ err }, 'Failed to write audit log for BULK_ENABLE_BY_EMAIL'));
  res.json(summary);
}));

// ---------------------------------------------------------------------------
// Static MFA admin routes — MUST be registered before /:empId or Express
// treats "mfa-policy" / "mfa-delivery-status" as employee IDs (404 on GET).
// ---------------------------------------------------------------------------
router.get('/mfa-policy', async (_req: Request, res: Response): Promise<void> => {
  try {
    const rows = await query<{ policy_key: string; policy_value: string }>(
      `SELECT policy_key, policy_value FROM mfa_policy`,
      [],
    );
    const policy: Record<string, unknown> = {};
    for (const r of rows) {
      try { policy[r.policy_key] = JSON.parse(r.policy_value); } catch { policy[r.policy_key] = r.policy_value; }
    }
    res.json({ data: policy });
  } catch {
    res.json({ data: {} });
  }
});

router.post('/mfa-policy', async (req: Request, res: Response): Promise<void> => {
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId
    ?? (req as unknown as { session?: { emp_id?: string } }).session?.emp_id
    ?? 'system';
  const updates = req.body as Record<string, unknown>;
  const allowed = new Set([
    'global_enforce',
    'enforce_for_admins',
    'grace_period_hours',
    'remember_device_hours',
    'allowed_methods',
    'excluded_group_ids',
    'critical_app_mfa',
    'critical_app_mfa_max_age_seconds',
  ]);
  for (const [key, val] of Object.entries(updates)) {
    if (!allowed.has(key)) continue;
    await execute(
      `INSERT INTO mfa_policy (policy_key, policy_value, updated_by)
       VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE policy_value = VALUES(policy_value), updated_by = VALUES(updated_by)`,
      [key, JSON.stringify(val), String(adminId).slice(0, 20)],
    );
  }
  logger.info({ by: adminId, updates }, 'Admin updated MFA global policy');
  res.json({ success: true });
});

/** List apps with critical-MFA flags (for Strong Auth policy UI). */
router.get('/mfa-critical-apps', async (_req: Request, res: Response): Promise<void> => {
  try {
    const { listCriticalApps } = await import('../services/app-mfa-stepup.js');
    const data = await listCriticalApps();
    res.json({ data });
  } catch (err) {
    logger.warn({ err }, 'mfa-critical-apps list failed');
    res.json({ data: [] });
  }
});

const criticalAppSchema = z.object({
  requireMfa: z.boolean(),
  maxAgeSeconds: z.number().int().min(0).max(86400).optional(),
});

/** Mark / unmark an application as requiring MFA at SSO launch. */
router.put('/mfa-critical-apps/:id', async (req: Request, res: Response): Promise<void> => {
  const id = String(req.params['id'] ?? '').trim();
  if (!id) {
    res.status(400).json({ error: 'Missing application id' });
    return;
  }
  const parsed = criticalAppSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }
  try {
    const { setApplicationRequireMfa } = await import('../services/app-mfa-stepup.js');
    const ok = await setApplicationRequireMfa(
      id,
      parsed.data.requireMfa,
      parsed.data.maxAgeSeconds,
    );
    if (!ok) {
      res.status(404).json({ error: 'Application not found' });
      return;
    }
    const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId ?? 'system';
    logger.info({ by: adminId, id, ...parsed.data }, 'Admin updated critical-app MFA flag');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Update failed' });
  }
});

router.get('/mfa-delivery-status', async (_req: Request, res: Response): Promise<void> => {
  try {
    const { getMfaDeliveryConfig, publicDeliveryStatus } = await import('../services/mfa-delivery-config.js');
    const cfg = await getMfaDeliveryConfig();
    res.json({ data: publicDeliveryStatus(cfg) });
  } catch (err) {
    logger.warn({ err }, 'mfa-delivery-status failed');
    res.json({ data: { emailOtp: { ready: false, mode: 'none' }, smsOtp: { ready: false, mode: 'none' } } });
  }
});

const mfaDeliverySchema = z.object({
  emailTransport: z.enum(['smtp', 'api']).optional(),
  smtpHost:    z.string().max(255).optional(),
  smtpPort:    z.coerce.number().int().min(1).max(65535).optional(),
  smtpUser:    z.string().max(255).optional(),
  smtpPass:    z.string().max(2000).optional(),
  smtpFrom:    z.string().max(255).optional(),
  smtpSecure:  z.boolean().optional(),
  emailApiUrl: z.string().max(1000).optional(),
  emailApiKey: z.string().max(2000).optional(),
  smsApiUrl:   z.string().max(1000).optional(),
  smsApiKey:   z.string().max(2000).optional(),
  otpDevLog:   z.boolean().optional(),
  smsDevLog:   z.boolean().optional(),
  clearSmtp:   z.boolean().optional(),
  clearEmailApi: z.boolean().optional(),
  clearSms:    z.boolean().optional(),
});

function assertHttpUrl(raw: string, label: string): string | null {
  try {
    // eslint-disable-next-line no-new
    new URL(raw);
    return null;
  } catch {
    return `${label} must be a valid URL.`;
  }
}

router.put('/mfa-delivery', async (req: Request, res: Response): Promise<void> => {
  const parsed = mfaDeliverySchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid payload' });
    return;
  }
  const d = parsed.data;
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId
    ?? (req as unknown as { session?: { emp_id?: string } }).session?.emp_id
    ?? 'system';

  const { getMfaDeliveryConfig, publicDeliveryStatus } = await import('../services/mfa-delivery-config.js');
  const existing = await getMfaDeliveryConfig();

  if (d.emailTransport) {
    await execute(
      `INSERT INTO general_settings (id, email_transport, updated_by, updated_at)
       VALUES (1, ?, ?, UTC_TIMESTAMP())
       ON DUPLICATE KEY UPDATE
         email_transport = VALUES(email_transport),
         updated_by = VALUES(updated_by),
         updated_at = UTC_TIMESTAMP()`,
      [d.emailTransport, adminId],
    );
  }

  if (d.clearSmtp) {
    await execute(
      `UPDATE general_settings SET
         smtp_host = NULL, smtp_port = 587, smtp_user = NULL, smtp_pass = NULL,
         smtp_from = NULL, smtp_secure = 0, updated_by = ?, updated_at = UTC_TIMESTAMP()
       WHERE id = 1`,
      [adminId],
    );
  } else if (d.smtpHost !== undefined || d.smtpFrom !== undefined || d.smtpUser !== undefined
    || d.smtpPort !== undefined || d.smtpPass !== undefined || d.smtpSecure !== undefined) {
    const host = (d.smtpHost ?? existing.smtp.host).trim();
    const port = d.smtpPort ?? existing.smtp.port ?? 587;
    const user = (d.smtpUser ?? existing.smtp.user).trim();
    const from = (d.smtpFrom ?? existing.smtp.from).trim();
    const secure = d.smtpSecure ?? existing.smtp.secure;
    const pass = d.smtpPass !== undefined && d.smtpPass !== ''
      ? d.smtpPass
      : existing.smtp.pass;

    if (host && !from) {
      res.status(400).json({ error: 'From address is required when SMTP host is set.' });
      return;
    }

    await execute(
      `INSERT INTO general_settings
         (id, smtp_host, smtp_port, smtp_user, smtp_pass, smtp_from, smtp_secure, updated_by, updated_at)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())
       ON DUPLICATE KEY UPDATE
         smtp_host = VALUES(smtp_host),
         smtp_port = VALUES(smtp_port),
         smtp_user = VALUES(smtp_user),
         smtp_pass = VALUES(smtp_pass),
         smtp_from = VALUES(smtp_from),
         smtp_secure = VALUES(smtp_secure),
         updated_by = VALUES(updated_by),
         updated_at = UTC_TIMESTAMP()`,
      [host || null, port, user || null, pass || null, from || null, secure ? 1 : 0, adminId],
    );
  }

  if (d.clearEmailApi) {
    await execute(
      `UPDATE general_settings SET
         email_api_url = NULL, email_api_key = NULL, updated_by = ?, updated_at = UTC_TIMESTAMP()
       WHERE id = 1`,
      [adminId],
    );
  } else if (d.emailApiUrl !== undefined || d.emailApiKey !== undefined) {
    const url = (d.emailApiUrl ?? existing.emailApi.apiUrl).trim();
    const key = d.emailApiKey !== undefined && d.emailApiKey !== ''
      ? d.emailApiKey
      : existing.emailApi.apiKey;
    const from = (d.smtpFrom ?? existing.smtp.from).trim();

    if (url) {
      const urlErr = assertHttpUrl(url, 'Email API URL');
      if (urlErr) {
        res.status(400).json({ error: urlErr });
        return;
      }
      if (!from) {
        res.status(400).json({ error: 'From address is required when Email API URL is set.' });
        return;
      }
    }

    await execute(
      `INSERT INTO general_settings
         (id, email_api_url, email_api_key, smtp_from, updated_by, updated_at)
       VALUES (1, ?, ?, ?, ?, UTC_TIMESTAMP())
       ON DUPLICATE KEY UPDATE
         email_api_url = VALUES(email_api_url),
         email_api_key = VALUES(email_api_key),
         smtp_from = VALUES(smtp_from),
         updated_by = VALUES(updated_by),
         updated_at = UTC_TIMESTAMP()`,
      [url || null, key || null, from || null, adminId],
    );
  }

  if (d.clearSms) {
    await execute(
      `UPDATE general_settings SET
         sms_api_url = NULL, sms_api_key = NULL, updated_by = ?, updated_at = UTC_TIMESTAMP()
       WHERE id = 1`,
      [adminId],
    );
  } else if (d.smsApiUrl !== undefined || d.smsApiKey !== undefined) {
    const url = (d.smsApiUrl ?? existing.sms.apiUrl).trim();
    const key = d.smsApiKey !== undefined && d.smsApiKey !== ''
      ? d.smsApiKey
      : existing.sms.apiKey;

    if (url) {
      const urlErr = assertHttpUrl(url, 'SMS API URL');
      if (urlErr) {
        res.status(400).json({ error: urlErr });
        return;
      }
    }

    await execute(
      `INSERT INTO general_settings
         (id, sms_api_url, sms_api_key, updated_by, updated_at)
       VALUES (1, ?, ?, ?, UTC_TIMESTAMP())
       ON DUPLICATE KEY UPDATE
         sms_api_url = VALUES(sms_api_url),
         sms_api_key = VALUES(sms_api_key),
         updated_by = VALUES(updated_by),
         updated_at = UTC_TIMESTAMP()`,
      [url || null, key || null, adminId],
    );
  }

  if (d.otpDevLog !== undefined || d.smsDevLog !== undefined) {
    const otpDev = d.otpDevLog !== undefined ? (d.otpDevLog ? 1 : 0) : (existing.otpDevLog ? 1 : 0);
    const smsDev = d.smsDevLog !== undefined ? (d.smsDevLog ? 1 : 0) : (existing.smsDevLog ? 1 : 0);
    await execute(
      `INSERT INTO general_settings (id, mfa_otp_dev_log, sms_dev_log, updated_by, updated_at)
       VALUES (1, ?, ?, ?, UTC_TIMESTAMP())
       ON DUPLICATE KEY UPDATE
         mfa_otp_dev_log = VALUES(mfa_otp_dev_log),
         sms_dev_log = VALUES(sms_dev_log),
         updated_by = VALUES(updated_by),
         updated_at = UTC_TIMESTAMP()`,
      [otpDev, smsDev, adminId],
    );
  }

  logger.info({ by: adminId }, 'Admin updated MFA delivery settings');
  const cfg = await getMfaDeliveryConfig();
  res.json({ success: true, data: publicDeliveryStatus(cfg) });
});

router.post('/mfa-delivery/test', async (req: Request, res: Response): Promise<void> => {
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId
    ?? (req as unknown as { session?: { emp_id?: string } }).session?.emp_id;
  const toRaw = typeof req.body?.to === 'string' ? req.body.to.trim() : '';

  let toEmail = toRaw;
  if (!toEmail && adminId) {
    const admin = await queryOne<{ email_corp: string | null }>(
      `SELECT email_corp FROM employees WHERE emp_id = ? LIMIT 1`,
      [adminId],
    );
    toEmail = admin?.email_corp?.trim() ?? '';
  }

  if (!toEmail) {
    res.status(400).json({
      error: 'No test recipient — enter an address or ensure your employee profile has email_corp.',
    });
    return;
  }

  const { deliverEmail } = await import('../services/notification.js');
  const { getMfaDeliveryConfig, publicDeliveryStatus } = await import('../services/mfa-delivery-config.js');
  const cfg = await getMfaDeliveryConfig();
  if (cfg.emailMode === 'none') {
    res.status(400).json({
      error: 'Email delivery is not configured — save SMTP or Email API settings first.',
      data: publicDeliveryStatus(cfg),
    });
    return;
  }

  const subject = 'Lenskart IdP — test email';
  const body = [
    'This is a test message from the Lenskart IdP portal.',
    '',
    `Sent at: ${new Date().toISOString()}`,
    `Transport: ${cfg.emailTransport}`,
    '',
    'If you received this, outbound email from the portal is working.',
  ].join('\n');

  try {
    await deliverEmail(toEmail, subject, body);
    logger.info({ by: adminId, toEmail }, 'MFA delivery test email sent');
    res.json({ success: true, sentTo: toEmail, transport: cfg.emailTransport });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    logger.warn({ by: adminId, toEmail, error: msg }, 'MFA delivery test email failed');
    res.status(502).json({ error: `Email delivery failed: ${msg}` });
  }
});

// ---------------------------------------------------------------------------
// Group-wise MFA method policies
// ---------------------------------------------------------------------------
const mfaGroupPolicySchema = z.object({
  groupId: z.string().min(1).max(36),
  allowedMethods: z.array(MFA_METHOD_ENUM).min(1),
  enforce: z.boolean().optional(),
  active: z.boolean().optional(),
  notes: z.string().max(500).optional().nullable(),
});

router.get('/mfa-group-policies', asyncHandler(async (_req: Request, res: Response) => {
  const rows = await listMfaGroupPolicies();
  res.json({ data: rows.map(serializeGroupPolicy) });
}));

router.post('/mfa-group-policies', asyncHandler(async (req: Request, res: Response) => {
  const parsed = mfaGroupPolicySchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid payload' });
    return;
  }
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId
    ?? (req as unknown as { session?: { emp_id?: string } }).session?.emp_id
    ?? 'system';
  const { groupId, allowedMethods, enforce = false, active = true, notes = null } = parsed.data;

  const group = await queryOne<{ id: string }>(`SELECT id FROM \`groups\` WHERE id = ? LIMIT 1`, [groupId]);
  if (!group) {
    res.status(404).json({ error: 'Group not found' });
    return;
  }

  const existing = await queryOne<{ id: number }>(
    `SELECT id FROM mfa_group_policies WHERE group_id = ? LIMIT 1`,
    [groupId],
  );
  if (existing) {
    res.status(409).json({ error: 'A policy already exists for this group. Edit it instead.' });
    return;
  }

  await execute(
    `INSERT INTO mfa_group_policies (group_id, allowed_methods, enforce, active, notes, updated_by)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [
      groupId,
      JSON.stringify(allowedMethods),
      enforce ? 1 : 0,
      active ? 1 : 0,
      notes || null,
      String(adminId).slice(0, 64),
    ],
  );

  const rows = await listMfaGroupPolicies();
  const created = rows.find((r) => r.group_id === groupId);
  logger.info({ by: adminId, groupId, allowedMethods }, 'Created MFA group policy');
  res.status(201).json({ success: true, data: created ? serializeGroupPolicy(created) : null });
}));

router.put('/mfa-group-policies/:id', asyncHandler(async (req: Request, res: Response) => {
  const id = parseInt(String(req.params['id']), 10);
  if (!Number.isFinite(id)) {
    res.status(400).json({ error: 'Invalid policy id' });
    return;
  }
  const parsed = mfaGroupPolicySchema.partial().safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid payload' });
    return;
  }
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId
    ?? (req as unknown as { session?: { emp_id?: string } }).session?.emp_id
    ?? 'system';

  const current = await queryOne<{ id: number; group_id: string }>(
    `SELECT id, group_id FROM mfa_group_policies WHERE id = ? LIMIT 1`,
    [id],
  );
  if (!current) {
    res.status(404).json({ error: 'Policy not found' });
    return;
  }

  const d = parsed.data;
  if (d.groupId && d.groupId !== current.group_id) {
    const clash = await queryOne<{ id: number }>(
      `SELECT id FROM mfa_group_policies WHERE group_id = ? AND id != ? LIMIT 1`,
      [d.groupId, id],
    );
    if (clash) {
      res.status(409).json({ error: 'Another policy already targets that group' });
      return;
    }
    const group = await queryOne<{ id: string }>(`SELECT id FROM \`groups\` WHERE id = ? LIMIT 1`, [d.groupId]);
    if (!group) {
      res.status(404).json({ error: 'Group not found' });
      return;
    }
  }

  const sets: string[] = [];
  const params: unknown[] = [];
  if (d.groupId !== undefined) { sets.push('group_id = ?'); params.push(d.groupId); }
  if (d.allowedMethods !== undefined) {
    sets.push('allowed_methods = ?');
    params.push(JSON.stringify(d.allowedMethods));
  }
  if (d.enforce !== undefined) { sets.push('enforce = ?'); params.push(d.enforce ? 1 : 0); }
  if (d.active !== undefined) { sets.push('active = ?'); params.push(d.active ? 1 : 0); }
  if (d.notes !== undefined) { sets.push('notes = ?'); params.push(d.notes || null); }
  sets.push('updated_by = ?');
  params.push(String(adminId).slice(0, 64));
  sets.push('updated_at = UTC_TIMESTAMP()');
  params.push(id);

  if (sets.length <= 2) {
    res.status(400).json({ error: 'No fields to update' });
    return;
  }

  await execute(`UPDATE mfa_group_policies SET ${sets.join(', ')} WHERE id = ?`, params);

  const rows = await listMfaGroupPolicies();
  const updated = rows.find((r) => Number(r.id) === id);
  logger.info({ by: adminId, id, updates: d }, 'Updated MFA group policy');
  res.json({ success: true, data: updated ? serializeGroupPolicy(updated) : null });
}));

router.delete('/mfa-group-policies/:id', asyncHandler(async (req: Request, res: Response) => {
  const id = parseInt(String(req.params['id']), 10);
  if (!Number.isFinite(id)) {
    res.status(400).json({ error: 'Invalid policy id' });
    return;
  }
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId
    ?? (req as unknown as { session?: { emp_id?: string } }).session?.emp_id
    ?? 'system';
  const result = await execute(`DELETE FROM mfa_group_policies WHERE id = ?`, [id]);
  if (result.affectedRows === 0) {
    res.status(404).json({ error: 'Policy not found' });
    return;
  }
  logger.info({ by: adminId, id }, 'Deleted MFA group policy');
  res.json({ success: true });
}));

// ---------------------------------------------------------------------------
// GET /:empId  — full profile: employee + all identity links + recent logins
// ---------------------------------------------------------------------------
router.get('/:empId', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;

  const employeeRow = await queryOne<Record<string, unknown>>(
    `SELECT e.*,
            m.full_name  AS manager_name,
            m.email_corp AS manager_email,
            CASE WHEN la.role IN ('ADMIN','SUPER_ADMIN','APP_CONTRIBUTOR','USER_GROUP_MANAGER','CUSTOM') THEN la.role ELSE NULL END AS portal_role,
            la.last_login_at,
            la.active    AS local_active
       FROM employees e
       LEFT JOIN employees    m  ON m.emp_id = e.manager_emp_id
       LEFT JOIN local_accounts la ON la.emp_id = e.emp_id AND la.active = 1
      WHERE e.emp_id = ?`,
    [empId],
  );
  if (!employeeRow) { res.status(404).json({ error: 'Employee not found' }); return; }

  let employee = employeeRow;

  // Secondary queries are wrapped individually — a missing table never breaks the profile.
  let identityLinks: Record<string, unknown>[] = [];
  try {
    identityLinks = await query<Record<string, unknown>>(
      `SELECT id, \`system\`, external_id, status, last_synced_at, drift_flag, auth_kind
         FROM identity_links WHERE emp_id = ? AND status != 'DELETED' ORDER BY \`system\` ASC`,
      [empId],
    );
  } catch (err) {
    logger.warn({ empId, err }, 'identity_links query failed (table may not exist yet)');
  }

  if (
    typeof employee['email_corp'] === 'string'
    && employee['email_corp']
    && (empId.startsWith('AD-') || identityLinks.every((l) => l['system'] !== 'AD'))
  ) {
    const backfill = await backfillAdIdentityLinkIfMissing(empId, employee['email_corp']);
    if (backfill.changed) {
      const effectiveEmpId = backfill.empId;
      if (effectiveEmpId !== empId) {
        const migrated = await queryOne<Record<string, unknown>>(
          `SELECT e.*,
                  m.full_name  AS manager_name,
                  m.email_corp AS manager_email,
                  CASE WHEN la.role IN ('ADMIN','SUPER_ADMIN','APP_CONTRIBUTOR','USER_GROUP_MANAGER','CUSTOM') THEN la.role ELSE NULL END AS portal_role,
                  la.last_login_at,
                  la.active    AS local_active
             FROM employees e
             LEFT JOIN employees    m  ON m.emp_id = e.manager_emp_id
             LEFT JOIN local_accounts la ON la.emp_id = e.emp_id AND la.active = 1
            WHERE e.emp_id = ?`,
          [effectiveEmpId],
        );
        if (migrated) employee = migrated;
      }
      identityLinks = await query<Record<string, unknown>>(
        `SELECT id, \`system\`, external_id, status, last_synced_at, drift_flag, auth_kind
           FROM identity_links WHERE emp_id = ? AND status != 'DELETED' ORDER BY \`system\` ASC`,
        [backfill.empId],
      );
    }
  }

  const profileEmpId = String(employee['emp_id'] ?? empId);

  let recentLogins: Record<string, unknown>[] = [];
  try {
    recentLogins = await query<Record<string, unknown>>(
      `SELECT session_id, iss, ip, user_agent, device_info, geo_location,
              created_at AS started_at, last_active_at
         FROM idp_sessions WHERE emp_id = ? AND revoked_at IS NULL
         ORDER BY created_at DESC LIMIT 10`,
      [profileEmpId],
    );
  } catch (err) {
    logger.warn({ empId: profileEmpId, err }, 'idp_sessions query failed');
  }

  let writebackLog: Record<string, unknown>[] = [];
  try {
    writebackLog = await query<Record<string, unknown>>(
      `SELECT target_system, status, error, initiated_by, ts AS created_at
         FROM password_writeback_log WHERE emp_id = ? ORDER BY ts DESC LIMIT 10`,
      [profileEmpId],
    );
  } catch (err) {
    logger.warn({ empId: profileEmpId, err }, 'password_writeback_log query failed');
  }

  let mfaStatus: Record<string, unknown> = {
    enrolled: false,
    enabled: false,
    remainingBackupCodes: 0,
    lastUsedAt: null,
    policyExcludedByGroup: false,
  };
  try {
    const [status, policyExcludedByGroup] = await Promise.all([
      getMfaStatus(profileEmpId),
      isUserExcludedFromPolicyMfa(profileEmpId),
    ]);
    mfaStatus = {
      ...(status as unknown as Record<string, unknown>),
      policyExcludedByGroup,
    };
  } catch (err) {
    logger.warn({ empId: profileEmpId, err }, 'mfa status query failed');
  }

  res.json({
    employee,
    identityLinks,
    recentLogins,
    writebackLog,
    mfaStatus,
    ...(profileEmpId !== empId ? { migratedFrom: empId } : {}),
  });
});

// ---------------------------------------------------------------------------
// PUT /:empId/profile — manual directory profile edit (when sync does not fill fields)
// ---------------------------------------------------------------------------
const updateProfileSchema = z.object({
  firstName: z.string().max(100).optional().nullable(),
  lastName: z.string().max(100).optional().nullable(),
  displayName: z.string().min(1).max(200).optional(),
  fullName: z.string().min(1).max(200).optional(),
  employeeNumber: z.string().max(64).optional().nullable(),
  username: z.string().max(100).optional().nullable(),
  department: z.string().max(100).optional().nullable(),
  designation: z.string().max(200).optional().nullable(),
  mobile: z.string().max(40).optional().nullable(),
  location: z.string().max(200).optional().nullable(),
  costCenter: z.string().max(80).optional().nullable(),
  officeAddress: z.string().max(500).optional().nullable(),
  managerEmpId: z.string().max(64).optional().nullable(),
});

router.put('/:empId/profile', asyncHandler(async (req: Request, res: Response) => {
  const empId = String(req.params['empId'] || '');
  const parsed = updateProfileSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid payload' });
    return;
  }
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId
    ?? (req as unknown as { session?: { emp_id?: string } }).session?.emp_id
    ?? 'system';

  const existing = await queryOne<Record<string, unknown>>(
    `SELECT emp_id, full_name, first_name, last_name, employee_number, username,
            dept_id, role, mobile, location, cost_center, office_address, manager_emp_id
       FROM employees WHERE emp_id = ? LIMIT 1`,
    [empId],
  );
  if (!existing) {
    res.status(404).json({ error: 'Employee not found' });
    return;
  }

  const d = parsed.data;
  const fullName = (d.displayName ?? d.fullName)?.trim();
  const sets: string[] = [];
  const params: unknown[] = [];
  const changes: Record<string, { old: unknown; new: unknown }> = {};

  const put = (col: string, val: unknown) => {
    if (val === undefined) return;
    const next = val === null || val === '' ? null : val;
    const old = existing[col];
    if (String(old ?? '') === String(next ?? '')) return;
    changes[col] = { old: old ?? null, new: next };
    sets.push(`${col} = ?`);
    params.push(next);
  };

  put('first_name', d.firstName);
  put('last_name', d.lastName);
  if (fullName !== undefined) put('full_name', fullName || null);
  put('employee_number', d.employeeNumber);
  put('username', d.username);
  put('dept_id', d.department);
  put('role', d.designation);
  put('mobile', d.mobile);
  put('location', d.location);
  put('cost_center', d.costCenter);
  put('office_address', d.officeAddress);
  put('manager_emp_id', d.managerEmpId);

  if (!sets.length) {
    res.json({ success: true, updated: false, employee: existing });
    return;
  }

  sets.push(`sync_status = 'MANUAL'`, 'updated_at = UTC_TIMESTAMP()');
  await execute(`UPDATE employees SET ${sets.join(', ')} WHERE emp_id = ?`, [...params, empId]);

  if (changes.dept_id) {
    await reconcileDynamicGroupsForEmployee(empId, String(adminId)).catch((err) =>
      logger.warn({ err, empId }, 'Dynamic group reconcile after profile dept change failed'),
    );
  }

  await writeDirectoryUserAudit({
    empId,
    action: 'MANUAL_PROFILE_UPDATE',
    adminEmpId: String(adminId),
    source: 'ADMIN',
    changedFields: Object.keys(changes),
    oldValues: Object.fromEntries(Object.entries(changes).map(([k, v]) => [k, v.old])),
    newValues: Object.fromEntries(Object.entries(changes).map(([k, v]) => [k, v.new])),
  });

  const employee = await queryOne<Record<string, unknown>>(
    `SELECT e.*,
            m.full_name  AS manager_name,
            m.email_corp AS manager_email
       FROM employees e
       LEFT JOIN employees m ON m.emp_id = e.manager_emp_id
      WHERE e.emp_id = ?`,
    [empId],
  );

  logger.info({ empId, by: adminId, fields: Object.keys(changes) }, 'Admin updated directory user profile');
  res.json({ success: true, updated: true, employee });
}));

// ---------------------------------------------------------------------------
// MFA admin endpoints — manage MFA for a specific employee
// ---------------------------------------------------------------------------
const mfaConfirmSchema = z.object({ code: z.string().regex(/^\d{6}$/) });

router.get('/:empId/mfa', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const emp = await queryOne<{ emp_id: string; email_corp: string }>(
    `SELECT emp_id, email_corp FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }
  const [status, policyExcludedByGroup] = await Promise.all([
    getMfaStatus(emp.emp_id),
    isUserExcludedFromPolicyMfa(emp.emp_id),
  ]);
  res.json({ ...status, policyExcludedByGroup });
});

router.post('/:empId/mfa/enroll', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const emp = await queryOne<{ emp_id: string; email_corp: string }>(
    `SELECT emp_id, email_corp FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }

  const result = await startEnrollment(emp.emp_id, emp.email_corp || emp.emp_id);
  const qrDataUrl = await qrcode.toDataURL(result.otpauthUrl, { margin: 1, width: 220 });
  logger.info({ empId: emp.emp_id }, 'Admin started MFA enrollment for user');
  res.json({
    secret: result.secret,
    otpauthUrl: result.otpauthUrl,
    qrDataUrl,
  });
});

router.post('/:empId/mfa/confirm', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const parsed = mfaConfirmSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Code must be 6 digits' });
    return;
  }

  const emp = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }

  try {
    const { backupCodes } = await confirmEnrollment(emp.emp_id, parsed.data.code);
    logger.info({ empId: emp.emp_id }, 'Admin confirmed MFA enrollment for user');
    res.json({ success: true, backupCodes });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Verification failed' });
  }
});

router.post('/:empId/mfa/disable', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const emp = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }

  await disableMfa(emp.emp_id);
  logger.info({ empId: emp.emp_id }, 'Admin disabled MFA for user');
  res.json({ success: true });
});

router.post('/:empId/mfa/reset', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const enforce = req.body?.enforce !== false;
  const emp = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }

  const adminId = (req as unknown as { session?: { emp_id?: string } }).session?.emp_id ?? 'system';
  await disableMfa(emp.emp_id);
  await clearMfaGrace(emp.emp_id);

  if (enforce) {
    await query(
      `UPDATE employees SET mfa_enforced = 1, mfa_enforced_at = NOW(), mfa_enforced_by = ? WHERE emp_id = ?`,
      [adminId, emp.emp_id],
    );
  }

  logger.info({ empId: emp.emp_id, enforce, by: adminId }, 'Admin reset MFA for user');
  res.json({ success: true, mfa_enforced: enforce });
});

router.post('/:empId/mfa/regenerate-codes', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const emp = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }

  try {
    const codes = await regenerateBackupCodes(emp.emp_id);
    logger.info({ empId: emp.emp_id }, 'Admin regenerated MFA backup codes for user');
    res.json({ backupCodes: codes });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed' });
  }
});

// ---------------------------------------------------------------------------
// POST /:empId/mfa/enforce  — set or clear MFA enforcement for one user
// ---------------------------------------------------------------------------
router.post('/:empId/mfa/enforce', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const enforce: boolean = req.body?.enforce !== false;
  const emp = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }

  const adminId = (req as unknown as { session?: { emp_id?: string } }).session?.emp_id ?? 'system';
  if (enforce) {
    await query(
      `UPDATE employees SET mfa_enforced = 1, mfa_enforced_at = NOW(), mfa_enforced_by = ? WHERE emp_id = ?`,
      [adminId, emp.emp_id],
    );
  } else {
    await query(
      `UPDATE employees SET mfa_enforced = 0, mfa_enforced_at = NULL, mfa_enforced_by = NULL WHERE emp_id = ?`,
      [emp.emp_id],
    );
  }
  logger.info({ empId: emp.emp_id, enforce, by: adminId }, 'Admin set MFA enforcement for user');
  res.json({ success: true, mfa_enforced: enforce });
});

// ---------------------------------------------------------------------------
// POST /local  — create a brand-new local employee + local account
// ---------------------------------------------------------------------------
const createLocalSchema = z.object({
  employeeId:     z.string().min(1).max(20).optional(),
  username:       z.string().min(1).max(100).optional(),
  firstName:      z.string().min(1).max(100).optional(),
  lastName:       z.string().min(1).max(100).optional(),
  displayName:    z.string().max(200).optional(),
  email:          z.string().email(),
  department:     z.string().max(100).optional(),
  designation:    z.string().max(200).optional(),
  managerId:      z.string().max(20).optional(),
  mobile:         z.string().max(40).optional(),
  location:       z.string().max(200).optional(),
  country:        z.string().max(80).optional(),
  costCenter:     z.string().max(80).optional(),
  empType:        z.enum(['CORPORATE', 'STORE', 'PLANT', 'DC']).default('CORPORATE'),
  joiningDate:    z.string().max(32).optional(),
  status:         z.enum(['ACTIVE', 'SUSPENDED_HR', 'INACTIVE']).default('ACTIVE'),
  // Legacy aliases
  fullName:       z.string().min(2).max(200).optional(),
  password:       z.string().min(10).optional(),
  generatePassword: z.boolean().optional(),
  sendWelcomeEmail: z.boolean().optional(),
  portalRole:     z.enum(['USER', 'MANAGER', 'HRBP', 'ADMIN', 'SUPER_ADMIN']).default('USER'),
  role:           z.enum(['USER', 'MANAGER', 'HRBP', 'ADMIN', 'SUPER_ADMIN']).optional(),
  deptId:         z.string().max(50).optional(),
  groupIds:       z.array(z.string()).optional(),
  businessRoleIds: z.array(z.string()).optional(),
  appIds:         z.array(z.string()).optional(),
}).refine((d) => !!(d.fullName || (d.firstName && d.lastName) || d.displayName), {
  message: 'Name is required',
});

router.post('/local', async (req: Request, res: Response): Promise<void> => {
  const parsed = createLocalSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }
  const d = parsed.data;
  const portalRole = d.portalRole || d.role || 'USER';

  if (portalRole === 'SUPER_ADMIN' && req.user?.role !== 'SUPER_ADMIN') {
    res.status(403).json({ error: 'Only Super Admins can create Super Admin accounts', code: 'INSUFFICIENT_ROLE' });
    return;
  }

  const password = d.generatePassword || !d.password
    ? `Lk!${crypto.randomBytes(9).toString('base64url').slice(0, 12)}`
    : d.password;

  const policyErr = await enforcePasswordPolicy(password);
  if (policyErr) {
    res.status(400).json({ error: policyErr, code: 'PASSWORD_POLICY' });
    return;
  }

  const firstName = d.firstName || (d.fullName || d.displayName || '').trim().split(/\s+/)[0] || 'User';
  const lastName = d.lastName || (d.fullName || d.displayName || '').trim().split(/\s+/).slice(1).join(' ') || '';
  const fullName = d.displayName?.trim() || d.fullName?.trim() || `${firstName} ${lastName}`.trim();
  const empId = d.employeeId || `LOC-${uuidv4().replace(/-/g, '').slice(0, 12).toUpperCase()}`;
  const username = d.username || d.email.split('@')[0] || empId;

  const existing = await queryOne<{ c: number }>(
    `SELECT COUNT(*) AS c FROM employees WHERE email_corp = ? OR emp_id = ? OR employee_number = ?`,
    [d.email, empId, empId],
  );
  if ((existing?.c ?? 0) > 0) {
    res.status(409).json({ error: 'An employee with this email or Employee ID already exists' });
    return;
  }

  if (d.managerId) {
    const mgr = await queryOne<{ emp_id: string }>(`SELECT emp_id FROM employees WHERE emp_id = ?`, [d.managerId]);
    if (!mgr) {
      res.status(400).json({ error: 'Manager not found', code: 'INVALID_MANAGER' });
      return;
    }
  }

  const hash = await bcrypt.hash(password, 10);
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId ?? 'system';
  const ilgState = d.status === 'INACTIVE' ? 'SUSPENDED_HR' : d.status;
  const department = d.department || d.deptId || null;

  await execute(
    `INSERT INTO employees
       (emp_id, employee_number, full_name, first_name, last_name, username, email_corp,
        role, employment_type, dept_id, manager_emp_id, mobile, location, country, cost_center,
        ilg_state, hrms_status, hire_date)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', COALESCE(?, UTC_DATE()))`,
    [
      empId, empId, fullName, firstName, lastName || null, username, d.email,
      d.designation ?? null, d.empType, department, d.managerId ?? null,
      d.mobile ?? null, d.location ?? null, d.country ?? null, d.costCenter ?? null,
      ilgState, d.joiningDate ?? null,
    ],
  );

  await execute(
    `INSERT INTO local_accounts (emp_id, email, password_hash, role, created_by, active)
     VALUES (?, ?, ?, ?, ?, 1)`,
    [empId, d.email, hash, portalRole, adminId],
  );

  if (d.groupIds?.length) {
    for (const gid of d.groupIds) {
      await execute(
        `INSERT IGNORE INTO group_members (group_id, emp_id, added_by) VALUES (?, ?, ?)`,
        [gid, empId, adminId],
      );
    }
  }

  await reconcileDynamicGroupsForEmployee(empId, adminId).catch((err) =>
    logger.warn({ err, empId }, 'Dynamic group reconcile after local user create failed'),
  );

  await writeDirectoryUserAudit({
    empId,
    action: 'USER_CREATED',
    adminEmpId: adminId,
    source: 'LOCAL',
    newValues: { email: d.email, username, department },
  });
  await appendAuditLog(adminId, 'USER_CREATED', empId, { email: d.email, source: 'LOCAL' });

  if (d.sendWelcomeEmail) {
    logger.info({ empId, email: d.email }, 'Welcome email requested (delivery pending)');
  }

  logger.info({ empId, email: d.email, createdBy: adminId }, 'Local user created');
  res.status(201).json({
    empId,
    email: d.email,
    username,
    generatedPassword: d.generatePassword || !d.password ? password : undefined,
  });
});

// ---------------------------------------------------------------------------
// POST /:empId/reset-password  — admin reset + multi-source writeback
// ---------------------------------------------------------------------------
const resetPwdSchema = z.object({
  newPassword:  z.string().min(10),
  notifyUser:   z.boolean().default(false),
});

router.post('/:empId/reset-password', asyncHandler(async (req: Request, res: Response) => {
  const { empId: requestedEmpId } = req.params;
  const parsed = resetPwdSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }
  const { newPassword, notifyUser } = parsed.data;
  const adminId = (req as unknown as { user?: { empId?: string } }).user?.empId ?? 'admin';

  const employee = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`,
    [requestedEmpId],
  );
  if (!employee) {
    res.status(404).json({ error: 'Employee not found' });
    return;
  }

  const reset = await resetEmployeePassword({
    empId: requestedEmpId,
    newPassword,
    adminId,
  });

  if (notifyUser) {
    logger.info({ empId: reset.empId, adminId }, 'Password reset notifyUser requested (email delivery not yet implemented)');
  }

  if (!reset.success) {
    res.status(400).json({
      success: false,
      results: reset.results,
      summary: reset.results.find((r) => r.system === 'POLICY')?.error
        ?? 'Password was not updated in any system — check results below',
    });
    return;
  }

  res.json({
    success: !reset.partialFailure,
    results: reset.results,
    summary: !reset.partialFailure
      ? 'Password reset across all linked systems'
      : 'Password reset with some failures — check results',
  });
}));

// ---------------------------------------------------------------------------
// POST /:empId/link-identity  — manually attach an identity link
// ---------------------------------------------------------------------------
const linkSchema = z.object({
  system:      z.enum(['GOOGLE','AD','ZOHO','SLACK','GITHUB','HRMS','NEXSID','SALESMAN_OTP','BIGQUERY','AWS_IDC']),
  externalId:  z.string().min(1).max(255),
  authKind:    z.enum(['OIDC','SAML','LDAP','OTP','BIOMETRIC']).default('LDAP'),
});

router.post('/:empId/link-identity', async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const parsed = linkSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
    return;
  }
  const { system, externalId, authKind } = parsed.data;

  // Verify employee exists
  const emp = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`, [empId],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }

  await execute(
    `INSERT INTO identity_links (emp_id, \`system\`, external_id, status, auth_kind)
     VALUES (?, ?, ?, 'ACTIVE', ?)
     ON DUPLICATE KEY UPDATE status='ACTIVE', auth_kind=VALUES(auth_kind), last_synced_at=UTC_TIMESTAMP()`,
    [empId, system, externalId, authKind],
  );

  logger.info({ empId, system, externalId }, 'Identity link added by admin');
  res.status(201).json({ success: true });
});

// ---------------------------------------------------------------------------
// POST /:empId/resync-directory — re-read one user from AD + Google Workspace
// ---------------------------------------------------------------------------
router.post('/:empId/resync-directory', asyncHandler(async (req: Request, res: Response) => {
  const { empId } = req.params;
  const emp = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`,
    [empId!],
  );
  if (!emp) { res.status(404).json({ error: 'Employee not found' }); return; }

  // Removal is opt-out so a caller can probe without deprovisioning anyone.
  const allowRemoval = req.body?.allowRemoval !== false;
  const result = await resyncEmployeeFromDirectories(empId!, req.user!.empId, { allowRemoval });

  if (!result.changed && !result.removed) {
    // Probe completed with no row writes (e.g. already clean) — not a client error.
    res.json({
      success: true,
      noOp: true,
      message: result.messages.join(' · ') || 'Directory re-sync made no changes',
      ...result,
    });
    return;
  }

  logger.info(
    {
      empId,
      actor: req.user?.empId,
      ad: result.ad.outcome,
      google: result.google.outcome,
      removed: result.removed,
    },
    'Admin triggered single-user directory re-sync',
  );
  res.json({ success: true, ...result });
}));

// ---------------------------------------------------------------------------
// PATCH /:empId/role  — assign or revoke portal administrator access
// ---------------------------------------------------------------------------
const patchRoleSchema = z.object({
  /** USER = revoke; otherwise portal role id or system key (ADMIN, APP_CONTRIBUTOR, custom uuid, …) */
  role: z.string().min(1),
});

router.patch('/:empId/role', requireRole('SUPER_ADMIN'), asyncHandler(async (req: Request, res: Response): Promise<void> => {
  const { empId } = req.params;
  const parsed = patchRoleSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid role', details: parsed.error.flatten() });
    return;
  }
  const { role } = parsed.data;
  const adminId = req.user!.empId;

  const emp = await queryOne<{ emp_id: string }>(
    `SELECT emp_id FROM employees WHERE emp_id = ?`, [empId],
  );
  if (!emp) {
    res.status(404).json({ error: 'User not found' });
    return;
  }

  if (role === 'USER' || role === 'NONE' || role === 'REVOKE') {
    await revokePortalRole(empId);
    logger.info({ empId, role: null, adminId }, 'Portal administrator role revoked');
    res.json({ success: true, empId, portalRole: null });
    return;
  }

  try {
    const assigned = await assignPortalRole(empId, role, adminId);
    logger.info({ empId, role: assigned.roleKey, roleId: assigned.roleId, adminId }, 'Portal administrator role updated');
    res.json({ success: true, empId, portalRole: assigned.roleKey, portalRoleId: assigned.roleId });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Assign failed' });
  }
}));

// ---------------------------------------------------------------------------
// DELETE /:empId/identity-links/:linkId  — remove an identity link
// ---------------------------------------------------------------------------
router.delete('/:empId/identity-links/:linkId', async (req: Request, res: Response): Promise<void> => {
  const { empId, linkId } = req.params;
  await execute(
    `UPDATE identity_links SET status='DELETED' WHERE id = ? AND emp_id = ?`,
    [linkId, empId],
  );
  logger.info({ empId, linkId }, 'Identity link removed by admin');
  res.json({ success: true });
});

export default router;
