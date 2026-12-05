/**
 * AD Sync Service
 * ---------------
 * Reconciliation between the IDP employee database and Active Directory.
 *
 * INBOUND  — import AD users under the search base into employees + identity_links
 * OUTBOUND — provision / disable / re-enable AD accounts for IdP employees
 * BIDIRECTIONAL — both phases (default connector direction)
 */

import crypto from 'crypto';
import { ADAdapter, resolveAdDirectoryConfig, getLdapAttr, readAdEmployeeId, cleanAdDisplayName, readAdObjectGuid, type AdDirectoryConfig } from '../adapters/ad-adapter.js';
import { parseCsvList } from './google-directory-config.js';
import { resolveAdSyncScope, employeeEligibleForAdProvision, resolveAdCorporateEmail, resolveAdDefaultEmailDomain, parseAdUpnDomains, resolveUpnSuffixForProvision, isImportableAdDirectoryUser, resolveAdSearchBases, resolveAdLdapScope } from './ad-directory-config.js';
import type { GroupSyncSummary } from './group-sync.js';
import { query, queryOne, execute, transaction } from '../db/connection.js';
import { config } from '../config.js';
import { redis } from '../auth/session-store.js';
import logger from '../utils/logger.js';
import {
  connectAdAdapter,
  createAdAdapterFromConfig as buildAdAdapterFromConfig,
  describeAdLdapMode,
  parseAndNormalizeAdConnectorConfig,
} from './ad-ldap-connect.js';
import {
  allDirectoryLinksDisabled,
  applyDirectorySourceDisabled,
  applyDirectorySourceEnabled,
  preserveIlgStateOnDirectoryImport,
  reconcilePortalSuspendWhenAllDirectoryLinksDisabled,
  suspendPortalIfAllDirectoryLinksDisabled,
} from './user-lifecycle.js';
import { updateConnectorRunProgress } from './connector-run-lifecycle.js';
import { ILGState, isPortalAccessible } from '../fsm/states.js';
import { v4 as uuidv4 } from 'uuid';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------
export interface SyncResult {
  runId: string;
  connectorId: string;
  itemsProcessed: number;
  itemsSucceeded: number;
  itemsFailed: number;
  errors: string[];
}

interface EmployeeRow {
  emp_id: string;
  full_name: string;
  email_corp: string;
  dept_id: string | null;
  role: string | null;
  ilg_state: string;
}

interface IdentityLinkRow {
  id: number;
  external_id: string;
  status: string;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function generateSamAccountName(fullName: string): string {
  const parts = fullName.toLowerCase().replace(/[^a-z\s]/g, '').trim().split(/\s+/).filter(Boolean);
  const first = parts[0]?.slice(0, 10) ?? 'user';
  const last = parts.length > 1 ? parts[parts.length - 1]?.slice(0, 9) ?? '' : '';
  let sam = last ? `${first}.${last}` : first;
  sam = sam.replace(/[^a-z0-9._-]/g, '').replace(/^\.+|\.+$/g, '');
  if (!sam) sam = 'user';
  return sam.slice(0, 20);
}

function formatAdGroupSyncSummary(cfg: Record<string, unknown>, gs: GroupSyncSummary): string {
  const keys = parseCsvList(cfg['syncGroups']);
  const mode = keys.length ? '' : ' (auto-all)';
  let line = ` | Groups: ${gs.groupsSynced} synced, ${gs.membersSynced} members`;
  line += mode;
  if (gs.errors.length) {
    const preview = gs.errors.slice(0, 2).join('; ');
    line += ` (${gs.errors.length} errors: ${preview}${gs.errors.length > 2 ? '…' : ''})`;
  } else if (gs.groupsSynced === 0) {
    line += ' (none matched — verify group names or use * for all security groups)';
  }
  return line;
}

function generateTempPassword(): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*';
  let pw = '';
  const buf = crypto.randomBytes(16);
  for (let i = 0; i < 16; i++) {
    pw += chars[buf[i] % chars.length];
  }
  return pw;
}

function deriveEmpIdHashFromSam(adUser: Record<string, unknown>): string {
  const sam = getLdapAttr(adUser, 'sAMAccountName') || 'user';
  const hash = crypto.createHash('md5').update(sam).digest('hex').slice(0, 12).toUpperCase();
  return `AD-${hash}`;
}

function isDuplicateKeyError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as { code?: string }).code;
  return code === 'ER_DUP_ENTRY' || /duplicate entry/i.test(err.message);
}

function readAdNameParts(
  adUser: Record<string, unknown>,
  fullName: string,
  sam: string,
): { firstName: string | null; lastName: string | null } {
  const given = getLdapAttr(adUser, 'givenName').trim();
  const sn = getLdapAttr(adUser, 'sn').trim();
  if (given || sn) {
    return {
      firstName: given.slice(0, 100) || null,
      lastName: sn.slice(0, 100) || null,
    };
  }
  const parts = fullName.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return { firstName: sam.slice(0, 100), lastName: null };
  if (parts.length === 1) return { firstName: parts[0].slice(0, 100), lastName: null };
  return {
    firstName: parts[0].slice(0, 100),
    lastName: parts.slice(1).join(' ').slice(0, 100),
  };
}

/**
 * Rename an employees row's primary key, cascading to every child table that
 * has a FK to employees(emp_id). Used when an AD-XXXX placeholder emp_id is
 * being replaced with the real employeeID returned by Active Directory.
 *
 * Why: none of the FK constraints declare ON UPDATE CASCADE, so a plain
 * UPDATE on the PK would fail. We discover the referencing columns from
 * information_schema and update each within a single transaction.
 */
async function migrateEmpId(oldId: string, newId: string): Promise<void> {
  if (oldId === newId) return;
  await transaction(async (conn) => {
    const fkCols = await query<{ TABLE_NAME: string; COLUMN_NAME: string }>(
      `SELECT TABLE_NAME, COLUMN_NAME
         FROM information_schema.KEY_COLUMN_USAGE
        WHERE REFERENCED_TABLE_SCHEMA = DATABASE()
          AND REFERENCED_TABLE_NAME   = 'employees'
          AND REFERENCED_COLUMN_NAME  = 'emp_id'`,
      [],
      conn,
    );

    await execute(`SET FOREIGN_KEY_CHECKS = 0`, [], conn);
    try {
      for (const { TABLE_NAME, COLUMN_NAME } of fkCols) {
        await execute(
          `UPDATE \`${TABLE_NAME}\` SET \`${COLUMN_NAME}\` = ? WHERE \`${COLUMN_NAME}\` = ?`,
          [newId, oldId],
          conn,
        );
      }
      await execute(`UPDATE employees SET emp_id = ? WHERE emp_id = ?`, [newId, oldId], conn);
      // adapter_outbox holds emp_id but has no FK
      await execute(`UPDATE adapter_outbox SET emp_id = ? WHERE emp_id = ?`, [newId, oldId], conn);
    } finally {
      await execute(`SET FOREIGN_KEY_CHECKS = 1`, [], conn);
    }
  });
}

type MigrateEmpIdOutcome = 'migrated' | 'merged' | 'skipped' | 'noop';

/** Drop a placeholder row when the canonical emp_id row already exists for the same email. */
async function absorbPlaceholderEmployee(oldId: string, newId: string): Promise<void> {
  await transaction(async (conn) => {
    const links = await query<{ external_id: string; status: string }>(
      `SELECT external_id, status FROM identity_links
        WHERE emp_id = ? AND \`system\` = 'AD' AND status != 'DELETED'`,
      [oldId],
      conn,
    );
    for (const link of links) {
      await execute(
        `INSERT INTO identity_links (emp_id, \`system\`, external_id, status, auth_kind, last_synced_at)
         VALUES (?, 'AD', ?, ?, 'LDAP', UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE
           emp_id = VALUES(emp_id),
           status = VALUES(status),
           last_synced_at = UTC_TIMESTAMP()`,
        [newId, link.external_id, link.status],
        conn,
      );
    }

    const fkCols = await query<{ TABLE_NAME: string; COLUMN_NAME: string }>(
      `SELECT TABLE_NAME, COLUMN_NAME
         FROM information_schema.KEY_COLUMN_USAGE
        WHERE REFERENCED_TABLE_SCHEMA = DATABASE()
          AND REFERENCED_TABLE_NAME   = 'employees'
          AND REFERENCED_COLUMN_NAME  = 'emp_id'`,
      [],
      conn,
    );

    await execute(`SET FOREIGN_KEY_CHECKS = 0`, [], conn);
    try {
      for (const { TABLE_NAME, COLUMN_NAME } of fkCols) {
        if (TABLE_NAME === 'employees') continue;
        await execute(
          `UPDATE \`${TABLE_NAME}\` SET \`${COLUMN_NAME}\` = ? WHERE \`${COLUMN_NAME}\` = ?`,
          [newId, oldId],
          conn,
        );
      }
      await execute(`UPDATE adapter_outbox SET emp_id = ? WHERE emp_id = ?`, [newId, oldId], conn);
      await execute(`DELETE FROM employees WHERE emp_id = ?`, [oldId], conn);
    } finally {
      await execute(`SET FOREIGN_KEY_CHECKS = 1`, [], conn);
    }
  });
}

/**
 * Migrate AD-XXXX → real employeeID when safe. Skips when the target emp_id belongs
 * to a different person; merges duplicate rows when email matches.
 */
async function tryMigrateEmpId(
  oldId: string,
  newId: string,
  contextEmail?: string,
): Promise<MigrateEmpIdOutcome> {
  if (oldId === newId) return 'noop';

  const target = await queryOne<{ emp_id: string; email_corp: string | null }>(
    `SELECT emp_id, email_corp FROM employees WHERE emp_id = ?`,
    [newId],
  );
  if (!target) {
    await migrateEmpId(oldId, newId);
    return 'migrated';
  }

  const source = await queryOne<{ email_corp: string | null }>(
    `SELECT email_corp FROM employees WHERE emp_id = ?`,
    [oldId],
  );
  if (!source) return 'noop';

  const srcEmail = (contextEmail ?? source.email_corp ?? '').trim().toLowerCase();
  const tgtEmail = (target.email_corp ?? '').trim().toLowerCase();
  if (srcEmail && tgtEmail && srcEmail === tgtEmail) {
    await absorbPlaceholderEmployee(oldId, newId);
    return 'merged';
  }

  logger.warn(
    { from: oldId, to: newId, srcEmail: source.email_corp, tgtEmail: target.email_corp },
    'AD sync: skipped emp_id migration — target emp_id already assigned to another employee',
  );
  return 'skipped';
}

function isTrustedPrimaryEmpId(adEmpId: string): boolean {
  return /^LSP\d{4,8}$/i.test(adEmpId.trim());
}

function isAdHashEmpId(empId: string): boolean {
  return /^AD-[A-F0-9]{12}$/i.test(empId.trim());
}

interface CachedEmployee {
  emp_id: string;
  ilg_state: string;
  email_corp: string | null;
  sync_status: string | null;
  full_name: string | null;
  dept_id: string | null;
  role: string | null;
  ad_object_guid: string | null;
}

interface AdInboundSyncCache {
  empById: Map<string, CachedEmployee>;
  empByEmail: Map<string, string>;
  empByAdSam: Map<string, string>;
  /** objectGUID is immutable in AD, so it survives mail/UPN changes. */
  empByAdGuid: Map<string, string>;
}

async function buildAdInboundSyncCache(): Promise<AdInboundSyncCache> {
  const rows = await query<CachedEmployee>(
    `SELECT emp_id, ilg_state, email_corp, sync_status, full_name, dept_id, role, ad_object_guid
       FROM employees`,
    [],
  );
  const empById = new Map<string, CachedEmployee>();
  const empByEmail = new Map<string, string>();
  const empByAdGuid = new Map<string, string>();
  for (const row of rows) {
    empById.set(row.emp_id, row);
    const email = row.email_corp?.trim().toLowerCase();
    if (email) empByEmail.set(email, row.emp_id);
    const guid = row.ad_object_guid?.trim().toLowerCase();
    if (guid) empByAdGuid.set(guid, row.emp_id);
  }
  const linkRows = await query<{ emp_id: string; external_id: string }>(
    `SELECT emp_id, external_id FROM identity_links
      WHERE \`system\` = 'AD' AND status != 'DELETED'`,
    [],
  );
  const empByAdSam = new Map<string, string>();
  for (const link of linkRows) {
    empByAdSam.set(link.external_id.trim().toLowerCase(), link.emp_id);
  }
  return { empById, empByEmail, empByAdSam, empByAdGuid };
}

function rememberCachedEmployee(
  cache: AdInboundSyncCache,
  row: CachedEmployee,
): void {
  cache.empById.set(row.emp_id, row);
  const email = row.email_corp?.trim().toLowerCase();
  if (email) cache.empByEmail.set(email, row.emp_id);
  const guid = row.ad_object_guid?.trim().toLowerCase();
  if (guid) cache.empByAdGuid.set(guid, row.emp_id);
}

function employeeProfileChanged(
  cached: CachedEmployee,
  fields: {
    fullName: string;
    emailCorp: string;
    department: string | null;
    title: string | null;
    adObjectGuid: string | null;
    ilgState: string;
    syncStatus?: string | null;
  },
): boolean {
  if ((cached.full_name ?? '') !== fields.fullName) return true;
  if ((cached.email_corp ?? '').trim().toLowerCase() !== fields.emailCorp.trim().toLowerCase()) return true;
  if ((cached.dept_id ?? null) !== fields.department) return true;
  if ((cached.role ?? null) !== fields.title) return true;
  if (cached.ilg_state !== fields.ilgState) return true;
  if (fields.syncStatus !== undefined && (cached.sync_status ?? null) !== fields.syncStatus) return true;
  if (fields.adObjectGuid && (cached.ad_object_guid ?? null) !== fields.adObjectGuid) return true;
  return false;
}

/** Find an existing directory row for sam@configured-domain (Google/HR import or prior sync). */
async function findCanonicalEmpIdBySamEmail(
  sam: string,
  upnDomains: string[],
  defaultEmailDomain: string,
  cache?: AdInboundSyncCache,
): Promise<string | null> {
  const normalizedSam = sam.trim().toLowerCase();
  if (!normalizedSam) return null;

  const domains = new Set<string>();
  for (const d of [...upnDomains, defaultEmailDomain]) {
    const domain = d.replace(/^@+/, '').trim().toLowerCase();
    if (domain) domains.add(domain);
  }

  for (const domain of domains) {
    const email = `${normalizedSam}@${domain}`;
    if (cache) {
      const empId = cache.empByEmail.get(email);
      if (empId) return empId;
    } else {
      const row = await queryOne<{ emp_id: string }>(
        `SELECT emp_id FROM employees WHERE LOWER(TRIM(email_corp)) = ?`,
        [email],
      );
      if (row) return row.emp_id;
    }
  }
  return null;
}

/**
 * Resolve the IdP emp_id for an AD user. Order of preference:
 *   1. corporate email match — same mailbox, update sources on existing row
 *   2. existing AD link for this sAMAccountName (redirect AD-* placeholders to canonical row)
 *   3. sam@configured-domain row from Google/HR import
 *   4. AD employeeID when trusted (LSP#####) and not owned by another sAMAccountName
 *   5. AD-<hash> from sAMAccountName — only when no canonical row exists
 */
async function resolveEmpIdForAdUser(
  adUser: Record<string, unknown>,
  email: string,
  errors: string[],
  upnDomains: string[],
  defaultEmailDomain: string,
  cache?: AdInboundSyncCache,
): Promise<string | null> {
  const sam = getLdapAttr(adUser, 'sAMAccountName').trim();
  const adEmpId = readAdEmployeeId(adUser);
  const emailNorm = email.trim().toLowerCase();
  const samKey = sam.toLowerCase();
  const guidKey = readAdObjectGuid(adUser)?.trim().toLowerCase() ?? '';

  if (emailNorm && !emailNorm.endsWith('@ad-sync.local')) {
    const byEmailEmpId = cache?.empByEmail.get(emailNorm)
      ?? (await queryOne<{ emp_id: string }>(
        `SELECT emp_id FROM employees WHERE LOWER(TRIM(email_corp)) = ?`,
        [emailNorm],
      ))?.emp_id;
    if (byEmailEmpId) {
      if (adEmpId && byEmailEmpId.startsWith('AD-') && byEmailEmpId !== adEmpId && isTrustedPrimaryEmpId(adEmpId)) {
        try {
          const outcome = await tryMigrateEmpId(byEmailEmpId, adEmpId, emailNorm);
          if (outcome === 'migrated' || outcome === 'merged') {
            logger.info(
              { from: byEmailEmpId, to: adEmpId, email: emailNorm, outcome },
              'AD sync: migrated placeholder emp_id to AD employeeID',
            );
            return adEmpId;
          }
          if (outcome === 'skipped') return byEmailEmpId;
        } catch (err) {
          errors.push(
            `${byEmailEmpId} -> ${adEmpId}: emp_id migration failed — ${err instanceof Error ? err.message : String(err)}`,
          );
          return byEmailEmpId;
        }
      }

      // The AD mailbox now matches a canonical row, but an AD-<hash> placeholder
      // built from this account's previous address can still be lying around —
      // found either by its sAMAccountName link or by the immutable objectGUID
      // (the link may already have moved). Absorb it, otherwise the directory
      // keeps showing the stale email forever.
      const objectGuid = guidKey;
      const staleCandidates = new Set<string>();
      if (sam) {
        const linkedEmpId = cache?.empByAdSam.get(samKey)
          ?? (await queryOne<{ emp_id: string }>(
            `SELECT emp_id FROM identity_links
              WHERE \`system\` = 'AD' AND external_id = ? AND status != 'DELETED'`,
            [sam],
          ))?.emp_id;
        if (linkedEmpId) staleCandidates.add(linkedEmpId);
      }
      if (objectGuid) {
        const byGuidEmpId = cache
          ? cache.empByAdGuid.get(objectGuid)
          : (await queryOne<{ emp_id: string }>(
            `SELECT emp_id FROM employees WHERE LOWER(TRIM(ad_object_guid)) = ?`,
            [objectGuid],
          ))?.emp_id;
        if (byGuidEmpId) staleCandidates.add(byGuidEmpId);
      }

      for (const staleEmpId of staleCandidates) {
        if (staleEmpId === byEmailEmpId || !isAdHashEmpId(staleEmpId)) continue;
        const staleEmail = cache?.empById.get(staleEmpId)?.email_corp?.trim().toLowerCase();
        try {
          await absorbPlaceholderEmployee(staleEmpId, byEmailEmpId);
          if (cache) {
            cache.empById.delete(staleEmpId);
            if (sam) cache.empByAdSam.set(samKey, byEmailEmpId);
            if (objectGuid) cache.empByAdGuid.set(objectGuid, byEmailEmpId);
            if (staleEmail && cache.empByEmail.get(staleEmail) === staleEmpId) {
              cache.empByEmail.delete(staleEmail);
            }
          }
          logger.info(
            { from: staleEmpId, to: byEmailEmpId, sam, staleEmail, email: emailNorm },
            'AD sync: absorbed placeholder row after AD email change',
          );
        } catch (err) {
          errors.push(
            `${staleEmpId} -> ${byEmailEmpId}: placeholder merge failed — ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }

      return byEmailEmpId;
    }
  }

  if (sam) {
    const bySamEmpId = cache?.empByAdSam.get(samKey)
      ?? (await queryOne<{ emp_id: string }>(
        `SELECT emp_id FROM identity_links
          WHERE \`system\` = 'AD' AND external_id = ? AND status != 'DELETED'`,
        [sam],
      ))?.emp_id;
    if (bySamEmpId) {
      const canonical = await findCanonicalEmpIdBySamEmail(sam, upnDomains, defaultEmailDomain, cache);
      if (canonical && canonical !== bySamEmpId && isAdHashEmpId(bySamEmpId)) {
        return canonical;
      }
      return bySamEmpId;
    }

    const canonical = await findCanonicalEmpIdBySamEmail(sam, upnDomains, defaultEmailDomain, cache);
    if (canonical) return canonical;
  }

  // objectGUID survives mail / UPN / sAMAccountName renames, so an account whose
  // address changed to a brand-new value still updates its existing row.
  if (guidKey) {
    const byGuidEmpId = cache
      ? cache.empByAdGuid.get(guidKey)
      : (await queryOne<{ emp_id: string }>(
        `SELECT emp_id FROM employees WHERE LOWER(TRIM(ad_object_guid)) = ?`,
        [guidKey],
      ))?.emp_id;
    if (byGuidEmpId) return byGuidEmpId;
  }

  if (adEmpId && isTrustedPrimaryEmpId(adEmpId)) {
    const byAdId = cache?.empById.get(adEmpId)
      ?? await queryOne<{ emp_id: string; email_corp: string }>(
        `SELECT emp_id, email_corp FROM employees WHERE emp_id = ?`,
        [adEmpId],
      );
    if (byAdId) {
      const existingLinkSam = cache?.empByAdSam
        ? [...cache.empByAdSam.entries()].find(([, empId]) => empId === adEmpId)?.[0]
        : (await queryOne<{ external_id: string }>(
          `SELECT external_id FROM identity_links
            WHERE emp_id = ? AND \`system\` = 'AD' AND status != 'DELETED'`,
          [adEmpId],
        ))?.external_id;
      if (existingLinkSam && existingLinkSam.toLowerCase() !== samKey) {
        return deriveEmpIdHashFromSam(adUser);
      }
      return adEmpId;
    }
    return adEmpId;
  }

  if (adEmpId) {
    const byAdId = cache?.empById.has(adEmpId)
      ? adEmpId
      : (await queryOne<{ emp_id: string }>(
        `SELECT emp_id FROM employees WHERE emp_id = ?`,
        [adEmpId],
      ))?.emp_id;
    if (byAdId) {
      return deriveEmpIdHashFromSam(adUser);
    }
  }

  return deriveEmpIdHashFromSam(adUser);
}

/** Insert or revive an AD identity link (handles soft-deleted rows on uk_system_external). */
async function upsertAdIdentityLink(empId: string, sam: string, linkStatus: string): Promise<void> {
  await execute(
    `INSERT INTO identity_links (emp_id, \`system\`, external_id, status, auth_kind, last_synced_at)
     VALUES (?, 'AD', ?, ?, 'LDAP', UTC_TIMESTAMP())
     ON DUPLICATE KEY UPDATE
       emp_id = VALUES(emp_id),
       status = VALUES(status),
       auth_kind = VALUES(auth_kind),
       last_synced_at = UTC_TIMESTAMP()`,
    [empId, sam, linkStatus],
  );
}

/** Link employees that were imported without an AD identity_link (e.g. after a failed insert). */
async function repairOrphanAdLinks(
  adUsers: Record<string, unknown>[],
  errors: string[],
  upnDomains: string[],
): Promise<number> {
  let repaired = 0;
  for (const adUser of adUsers) {
    const sam = getLdapAttr(adUser, 'sAMAccountName').trim();
    const email = resolveAdCorporateEmail(adUser, upnDomains);
    if (!sam) continue;

    const emp = await queryOne<{ emp_id: string }>(
      `SELECT emp_id FROM employees WHERE ${email ? 'email_corp = ? OR ' : ''}emp_id = ?`,
      email ? [email, deriveEmpIdHashFromSam(adUser)] : [deriveEmpIdHashFromSam(adUser)],
    );
    if (!emp) continue;

    const hasLink = await queryOne<{ id: number }>(
      `SELECT id FROM identity_links
        WHERE emp_id = ? AND \`system\` = 'AD' AND status != 'DELETED'`,
      [emp.emp_id],
    );
    if (hasLink) continue;

    const uac = parseInt(getLdapAttr(adUser, 'userAccountControl') || '512', 10);
    const linkStatus = (uac & 0x0002) !== 0 ? 'DISABLED' : 'ACTIVE';

    try {
      await upsertAdIdentityLink(emp.emp_id, sam, linkStatus);
      repaired++;
      logger.info({ empId: emp.emp_id, sam }, 'AD sync: repaired missing identity link');
    } catch (err) {
      errors.push(`${sam}: link repair failed — ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return repaired;
}

/** Give each AD sAMAccountName its own employees row when multiple links share one emp_id. */
async function splitSharedAdEmpIdRows(
  adUsersBySam: Map<string, Record<string, unknown>>,
  upnDomains: string[],
  defaultEmailDomain: string,
  errors: string[],
): Promise<number> {
  const shared = await query<{ emp_id: string; link_count: number }>(
    `SELECT emp_id, COUNT(*) AS link_count FROM identity_links
      WHERE \`system\` = 'AD' AND status != 'DELETED'
      GROUP BY emp_id HAVING link_count > 1`,
    [],
  );
  let split = 0;
  for (const row of shared) {
    const links = await query<{ id: number; external_id: string; status: string }>(
      `SELECT id, external_id, status FROM identity_links
        WHERE emp_id = ? AND \`system\` = 'AD' AND status != 'DELETED'
        ORDER BY id ASC`,
      [row.emp_id],
    );
    for (let i = 1; i < links.length; i++) {
      const link = links[i];
      const sam = link.external_id.trim();
      const adUser = adUsersBySam.get(sam.toLowerCase());
      if (!adUser) continue;

      const newEmpId = deriveEmpIdHashFromSam(adUser);
      const already = await queryOne<{ emp_id: string }>(
        `SELECT emp_id FROM identity_links
          WHERE \`system\` = 'AD' AND external_id = ? AND status != 'DELETED'`,
        [sam],
      );
      if (already && already.emp_id === newEmpId) continue;

      const email = resolveAdCorporateEmail(adUser, upnDomains)
        || (sam && defaultEmailDomain ? `${sam}@${defaultEmailDomain.replace(/^@+/, '')}` : '')
        || `${sam}@ad-sync.local`;
      const emailCorp = email.includes('@') ? email : `${sam}@ad-sync.local`;
      const fullName = cleanAdDisplayName(adUser, sam);
      const { firstName, lastName } = readAdNameParts(adUser, fullName, sam);
      const adObjectGuid = readAdObjectGuid(adUser);
      const uac = parseInt(getLdapAttr(adUser, 'userAccountControl') || '512', 10);
      const disabled = (uac & 0x0002) !== 0;
      const department = getLdapAttr(adUser, 'department').trim().slice(0, 50) || null;
      const title = getLdapAttr(adUser, 'title').trim().slice(0, 100) || null;
      const ilgState = disabled ? ILGState.SUSPENDED_AUTO : ILGState.ACTIVE;
      const linkStatus = disabled ? 'DISABLED' : link.status;

      try {
        const canonical = await findCanonicalEmpIdBySamEmail(sam, upnDomains, defaultEmailDomain);
        if (canonical && canonical !== row.emp_id) {
          await execute(
            `UPDATE identity_links SET emp_id = ?, status = ?, last_synced_at = UTC_TIMESTAMP() WHERE id = ?`,
            [canonical, linkStatus, link.id],
          );
          split++;
          logger.info(
            { from: row.emp_id, to: canonical, sam },
            'AD sync: merged split AD account onto canonical email row',
          );
          continue;
        }

        const emailTaken = await queryOne<{ emp_id: string }>(
          `SELECT emp_id FROM employees WHERE LOWER(TRIM(email_corp)) = ? AND emp_id != ?`,
          [emailCorp.trim().toLowerCase(), newEmpId],
        );
        const insertEmail = emailTaken ? `${sam}@ad-sync.local` : emailCorp;

        await execute(
          `INSERT INTO employees
             (emp_id, full_name, first_name, last_name, email_corp, dept_id, role, ad_object_guid,
              ilg_state, hrms_status, hire_date, employment_type, sync_status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', UTC_DATE(), 'CORPORATE', ?)
           ON DUPLICATE KEY UPDATE
             full_name = VALUES(full_name),
             first_name = VALUES(first_name),
             last_name = VALUES(last_name),
             email_corp = VALUES(email_corp),
             dept_id = VALUES(dept_id),
             role = VALUES(role),
             ad_object_guid = COALESCE(VALUES(ad_object_guid), ad_object_guid),
             updated_at = UTC_TIMESTAMP()`,
          [
            newEmpId, fullName, firstName, lastName, insertEmail, department, title, adObjectGuid,
            ilgState, disabled ? 'DISABLED' : null,
          ],
        );
        await execute(
          `UPDATE identity_links SET emp_id = ?, status = ?, last_synced_at = UTC_TIMESTAMP() WHERE id = ?`,
          [newEmpId, linkStatus, link.id],
        );
        split++;
        logger.info({ from: row.emp_id, to: newEmpId, sam }, 'AD sync: split shared emp_id to dedicated AD account row');
      } catch (err) {
        errors.push(`${sam}: split shared emp_id failed — ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }
  return split;
}

/** Fold AD-* placeholder rows (sam@ad-sync.local) into the real sam@domain row. */
async function cleanupAdPlaceholderDuplicates(
  upnDomains: string[],
  defaultEmailDomain: string,
  errors: string[],
): Promise<number> {
  const orphans = await query<{ emp_id: string; email_corp: string }>(
    `SELECT emp_id, email_corp FROM employees
      WHERE emp_id LIKE 'AD-%' AND LOWER(TRIM(email_corp)) LIKE '%@ad-sync.local'`,
    [],
  );
  let merged = 0;
  for (const orphan of orphans) {
    const sam = orphan.email_corp.split('@')[0]?.trim();
    if (!sam) continue;

    const adLink = await queryOne<{ external_id: string }>(
      `SELECT external_id FROM identity_links
        WHERE emp_id = ? AND \`system\` = 'AD' AND status != 'DELETED'`,
      [orphan.emp_id],
    );
    if (adLink && adLink.external_id.toLowerCase() !== sam.toLowerCase()) continue;

    const canonical = await findCanonicalEmpIdBySamEmail(sam, upnDomains, defaultEmailDomain);
    if (!canonical || canonical === orphan.emp_id) continue;

    try {
      await absorbPlaceholderEmployee(orphan.emp_id, canonical);
      merged++;
      logger.info({ from: orphan.emp_id, to: canonical, sam }, 'AD sync: merged AD placeholder row into canonical email row');
    } catch (err) {
      errors.push(
        `${orphan.emp_id} -> ${canonical}: placeholder merge failed — ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  return merged;
}

/** Migrate AD-XXXX placeholder emp_ids to real AD employee IDs (inbound batch). */
async function repairPlaceholderEmpIds(
  adUsers: Record<string, unknown>[],
  errors: string[],
): Promise<number> {
  let migrated = 0;
  for (const adUser of adUsers) {
    const email = (getLdapAttr(adUser, 'mail') || getLdapAttr(adUser, 'userPrincipalName')).trim().toLowerCase();
    const adEmpId = readAdEmployeeId(adUser);
    if (!email || !adEmpId) continue;

    const row = await queryOne<{ emp_id: string }>(
      `SELECT emp_id FROM employees WHERE email_corp = ?`,
      [email],
    );
    if (!row || !row.emp_id.startsWith('AD-') || row.emp_id === adEmpId) continue;

    try {
      const outcome = await tryMigrateEmpId(row.emp_id, adEmpId, email);
      if (outcome === 'migrated' || outcome === 'merged') {
        migrated++;
        logger.info(
          { from: row.emp_id, to: adEmpId, email, outcome },
          'AD sync: migrated placeholder emp_id from AD attributes',
        );
      }
    } catch (err) {
      errors.push(
        `${row.emp_id} -> ${adEmpId}: emp_id migration failed — ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  return migrated;
}

/** Migrate all AD-XXXX rows in DB when AD reports a real employee id for that email. */
async function repairDatabasePlaceholderEmpIds(adapter: ADAdapter, errors: string[]): Promise<number> {
  const placeholders = await query<{ emp_id: string; email_corp: string }>(
    `SELECT emp_id, email_corp FROM employees
      WHERE emp_id LIKE 'AD-%' AND email_corp IS NOT NULL AND email_corp != ''`,
    [],
  );

  let migrated = 0;
  for (const emp of placeholders) {
    try {
      const entryResult = await adapter.getDirectoryEntryByEmail(emp.email_corp);
      if (!entryResult.success) continue;

      const adEmpId = readAdEmployeeId(entryResult.data as Record<string, unknown>);
      if (!adEmpId || adEmpId === emp.emp_id) continue;

      const outcome = await tryMigrateEmpId(emp.emp_id, adEmpId, emp.email_corp);
      if (outcome === 'migrated' || outcome === 'merged') {
        migrated++;
        logger.info(
          { from: emp.emp_id, to: adEmpId, email: emp.email_corp, outcome },
          'AD sync: database placeholder emp_id migrated',
        );
      }
    } catch (err) {
      errors.push(`${emp.emp_id}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return migrated;
}

/** Backfill AD links for employees already in DB but missing identity_links (any sync run). */
async function repairDatabaseOrphanAdLinks(adapter: ADAdapter, errors: string[]): Promise<number> {
  const orphans = await query<{ emp_id: string; email_corp: string }>(
    `SELECT e.emp_id, e.email_corp
       FROM employees e
      WHERE e.emp_id LIKE 'AD-%'
        AND e.email_corp IS NOT NULL
        AND e.email_corp != ''
        AND NOT EXISTS (
          SELECT 1 FROM identity_links il
           WHERE il.emp_id = e.emp_id
             AND il.\`system\` = 'AD'
             AND il.status != 'DELETED'
        )`,
    [],
  );

  let repaired = 0;
  for (const emp of orphans) {
    try {
      const result = await adapter.getUserByEmail(emp.email_corp);
      if (!result.success || !result.data?.externalId) {
        errors.push(
          `${emp.emp_id}: AD lookup by email failed — ${result.success ? 'no account' : result.error}`,
        );
        continue;
      }
      const linkStatus = result.data.active ? 'ACTIVE' : 'DISABLED';
      await upsertAdIdentityLink(emp.emp_id, result.data.externalId, linkStatus);
      repaired++;
      logger.info({ empId: emp.emp_id, sam: result.data.externalId }, 'AD sync: database orphan link repaired');
    } catch (err) {
      errors.push(`${emp.emp_id}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return repaired;
}

export interface AdOutboundAction {
  action: 'PROVISION' | 'DISABLE' | 'ENABLE' | 'NOOP';
  empId: string;
  fullName: string;
  emailCorp: string;
  deptId: string | null;
  role: string | null;
  externalId?: string | undefined;
  suggestedSam?: string | undefined;
  provisionOuRdn?: string | undefined;
  upnDomain?: string | undefined;
  /** When false, only link an existing AD account — do not create a new one. */
  allowCreate?: boolean | undefined;
}

export interface AdOutboundResult {
  empId: string;
  action: string;
  success: boolean;
  externalId?: string;
  error?: string;
}

/** Import person accounts from AD into employees + identity_links. */
async function importAdDirectoryUsers(
  adapter: ADAdapter,
  dirConfig: AdDirectoryConfig,
  cfg: Record<string, unknown>,
  errors: string[],
  opts?: {
    onProgress?: (p: { processed: number; succeeded: number; failed: number; total: number }) => void | Promise<void>;
    onLdapPage?: (pages: number, fetched: number, baseDn: string) => void | Promise<void>;
  },
): Promise<{
  found: number;
  imported: number;
  linked: number;
  skipped: number;
  disabledImported: number;
  split: number;
  adAccounts: number;
  processed: number;
  succeeded: number;
  failed: number;
  repaired: number;
  migrated: number;
  diag: string;
}> {
  const syncScope = resolveAdSyncScope(cfg);
  const listOpts = opts?.onLdapPage ? { onPage: opts.onLdapPage } : undefined;
  const listResult = await adapter.listDirectoryUsers(syncScope, listOpts);
  if (!listResult.success) {
    throw new Error(listResult.error ?? 'Failed to list AD users');
  }

  const processOpts: {
    adapter: ADAdapter;
    cfg: Record<string, unknown>;
    onProgress?: (p: { processed: number; succeeded: number; failed: number; total: number }) => void | Promise<void>;
  } = { adapter, cfg };
  if (opts?.onProgress) processOpts.onProgress = opts.onProgress;

  return processInboundAdUsers(listResult.data, dirConfig, errors, processOpts);
}

/** Apply inbound AD user objects (from direct LDAP or on-prem agent). */
export async function processInboundAdUsers(
  adUsers: Record<string, unknown>[],
  dirConfig: AdDirectoryConfig,
  errors: string[],
  options?: {
    adapter?: ADAdapter | null;
    cfg?: Record<string, unknown>;
    defaultEmailDomain?: string;
    onProgress?: (p: { processed: number; succeeded: number; failed: number; total: number }) => void | Promise<void>;
  },
): Promise<{
  found: number;
  imported: number;
  linked: number;
  skipped: number;
  disabledImported: number;
  split: number;
  adAccounts: number;
  processed: number;
  succeeded: number;
  failed: number;
  repaired: number;
  migrated: number;
  diag: string;
}> {
  const adapter = options?.adapter ?? null;
  const upnDomains = options?.cfg
    ? parseAdUpnDomains(options.cfg, dirConfig)
    : parseAdUpnDomains({}, dirConfig);
  const defaultEmailDomain = options?.defaultEmailDomain ?? upnDomains[0] ?? resolveAdDefaultEmailDomain({}, dirConfig);
  const rawCount = adUsers.length;
  adUsers = adUsers.filter((u) => isImportableAdDirectoryUser(u));
  if (adUsers.length < rawCount) {
    logger.info(
      { rawCount, importable: adUsers.length, dropped: rawCount - adUsers.length },
      'AD sync inbound: filtered built-in / service LDAP rows',
    );
  }

  let imported = 0;
  let linked = 0;
  let skipped = 0;
  let disabledImported = 0;
  let split = 0;
  let processed = 0;
  let succeeded = 0;
  let failed = 0;

  logger.info(
    { searchBase: dirConfig.searchBaseDn, count: adUsers.length },
    'AD sync inbound: listing directory users',
  );

  const cache = await buildAdInboundSyncCache();
  logger.info(
    { employees: cache.empById.size, adLinks: cache.empByAdSam.size },
    'AD sync inbound: directory cache loaded',
  );

  // One-time diagnostic: dump every populated attribute for the first user
  // so we can identify which AD attribute actually holds the employee ID.
  // The same content is surfaced in the run's error_summary so it's visible
  // in the connector UI without having to grep server logs.
  let diag = '';
  const diagSample = adUsers.find((u) => {
    const upn = getLdapAttr(u, 'userPrincipalName');
    const mail = getLdapAttr(u, 'mail');
    return upn.includes('@') || mail.includes('@');
  }) ?? adUsers[0];
  if (diagSample) {
    const sample = diagSample as Record<string, unknown>;
    const populated: Record<string, string> = {};
    for (const k of Object.keys(sample)) {
      const v = getLdapAttr(sample, k);
      if (v) populated[k] = v.length > 80 ? v.slice(0, 80) + '…' : v;
    }
    logger.info(
      { sam: getLdapAttr(sample, 'sAMAccountName'), populated },
      'AD sync inbound: first user — all populated attrs (diagnostic)',
    );
    diag =
      `Diag (sample ${getLdapAttr(sample, 'sAMAccountName') || '?'}): ` +
      Object.entries(populated)
        .map(([k, v]) => `${k}=${v}`)
        .join(' | ');
  }

  const buildTag = process.env['GIT_COMMIT'] ?? process.env['IMAGE_TAG'] ?? '';
  if (buildTag) {
    diag = diag ? `${diag} || api=${buildTag}` : `api=${buildTag}`;
  }

  // First pass: build a DN -> email map
  // can resolve `manager` (a DN) without an extra LDAP round-trip per user.
  const dnToEmail = new Map<string, string>();
  for (const adUser of adUsers) {
    const dn = getLdapAttr(adUser, 'dn');
    const mail = resolveAdCorporateEmail(adUser, upnDomains);
    if (dn && mail) dnToEmail.set(dn.toLowerCase(), mail);
  }

  // Track (adUser -> resolved empId) so the second pass can write manager_emp_id.
  const empIdByDn = new Map<string, string>();
  const adUsersBySam = new Map<string, Record<string, unknown>>();
  for (const u of adUsers) {
    const s = getLdapAttr(u, 'sAMAccountName').trim().toLowerCase();
    if (s) adUsersBySam.set(s, u as Record<string, unknown>);
  }

  /** Final enable/disable per employee — applied once after the loop (avoids multi-account flip-flop). */
  const lifecycleIntent = new Map<string, {
    disabled: boolean;
    sam: string;
    dn: string;
    uac: number;
    email: string;
  }>();

  const linkedSamsForEmp = (empId: string): string[] => {
    const out: string[] = [];
    for (const [samKey, id] of cache.empByAdSam) {
      if (id === empId) out.push(samKey);
    }
    return out;
  };

  const recordLifecycleIntent = (
    empId: string,
    disabled: boolean,
    samName: string,
    dnValue: string,
    uacValue: number,
    emailValue: string,
  ): void => {
    const samKey = samName.toLowerCase();
    const linked = linkedSamsForEmp(empId);
    const isLinked = linked.includes(samKey);
    const isEmpIdSam = samKey === empId.toLowerCase();

    // Secondary AD accounts that share email/employeeID must not drive portal suspend/unsuspend.
    if (linked.length > 0 && !isLinked && !isEmpIdSam) {
      logger.info(
        { empId, sam: samName, linked },
        'AD sync: ignoring lifecycle from secondary AD account',
      );
      return;
    }

    const prev = lifecycleIntent.get(empId);
    if (!prev) {
      lifecycleIntent.set(empId, {
        disabled, sam: samName, dn: dnValue, uac: uacValue, email: emailValue,
      });
      return;
    }

    // Canonical account (linked SAM or emp_id match) always wins over a provisional intent.
    if (isLinked || isEmpIdSam) {
      lifecycleIntent.set(empId, {
        disabled, sam: samName, dn: dnValue, uac: uacValue, email: emailValue,
      });
    }
  };

  for (const adUser of adUsers) {
    processed++;
    if (options?.onProgress && (processed === 1 || processed % 1000 === 0 || processed === adUsers.length)) {
      await options.onProgress({
        processed,
        succeeded,
        failed,
        total: adUsers.length,
      });
    }
    const sam = getLdapAttr(adUser, 'sAMAccountName').trim();
    const dn = getLdapAttr(adUser, 'dn');

    try {
      if (!sam) {
        skipped++;
        succeeded++;
        continue;
      }

      const email = resolveAdCorporateEmail(adUser, upnDomains)
        || (sam && defaultEmailDomain ? `${sam}@${defaultEmailDomain.replace(/^@+/, '')}` : '');
      if (!email && !sam) {
        skipped++;
        succeeded++;
        continue;
      }
      const emailCorp = email || `${sam}@ad-sync.local`;
      const emailNorm = emailCorp.trim().toLowerCase();

      const fullName = cleanAdDisplayName(adUser, sam);
      const { firstName, lastName } = readAdNameParts(adUser, fullName, sam);
      const adObjectGuid = readAdObjectGuid(adUser);
      const uac = parseInt(getLdapAttr(adUser, 'userAccountControl') || '512', 10);
      const disabled = (uac & 0x0002) !== 0;
      const department = getLdapAttr(adUser, 'department').trim().slice(0, 50) || null;
      const title      = getLdapAttr(adUser, 'title').trim().slice(0, 100) || null;

      const empId = await resolveEmpIdForAdUser(adUser, emailCorp, errors, upnDomains, defaultEmailDomain, cache);
      if (!empId) {
        skipped++;
        succeeded++;
        continue;
      }
      let targetEmpId = empId;
      const cached = cache.empById.get(targetEmpId) ?? null;

      if (disabled) {
        const disabledState = ILGState.SUSPENDED_AUTO;
        const needsDisableSideEffects = !cached || isPortalAccessible(cached.ilg_state);
        if (cached) {
          if (!employeeProfileChanged(cached, {
            fullName, emailCorp, department, title, adObjectGuid, ilgState: disabledState, syncStatus: 'DISABLED',
          })) {
            cache.empByAdSam.set(sam.toLowerCase(), targetEmpId);
            if (needsDisableSideEffects) {
              await execute(
                `UPDATE employees SET sync_status = 'DISABLED', updated_at = UTC_TIMESTAMP() WHERE emp_id = ?`,
                [targetEmpId],
              );
              await upsertAdIdentityLink(targetEmpId, sam, 'DISABLED');
              recordLifecycleIntent(targetEmpId, true, sam, dn, uac, emailCorp);
            }
            linked++;
            succeeded++;
            continue;
          }
          await execute(
            `UPDATE employees
                SET full_name = ?, first_name = ?, last_name = ?, email_corp = ?, dept_id = ?, role = ?,
                    ad_object_guid = COALESCE(?, ad_object_guid),
                    sync_status = 'DISABLED', updated_at = UTC_TIMESTAMP()
              WHERE emp_id = ?`,
            [fullName, firstName, lastName, emailCorp, department, title, adObjectGuid, targetEmpId],
          );
          await upsertAdIdentityLink(targetEmpId, sam, 'DISABLED');
          cache.empByAdSam.set(sam.toLowerCase(), targetEmpId);
          if (needsDisableSideEffects) {
            recordLifecycleIntent(targetEmpId, true, sam, dn, uac, emailCorp);
          }
          rememberCachedEmployee(cache, {
            emp_id: targetEmpId,
            ilg_state: cached.ilg_state,
            email_corp: emailCorp,
            sync_status: 'DISABLED',
            full_name: fullName,
            dept_id: department,
            role: title,
            ad_object_guid: adObjectGuid ?? cached.ad_object_guid,
          });
          linked++;
        } else {
          try {
            await execute(
              `INSERT INTO employees
                 (emp_id, full_name, first_name, last_name, email_corp, dept_id, role, ad_object_guid,
                  ilg_state, hrms_status, hire_date, employment_type, sync_status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', UTC_DATE(), 'CORPORATE', 'DISABLED')`,
              [targetEmpId, fullName, firstName, lastName, emailCorp, department, title, adObjectGuid, disabledState],
            );
            await upsertAdIdentityLink(targetEmpId, sam, 'DISABLED');
            cache.empByAdSam.set(sam.toLowerCase(), targetEmpId);
            recordLifecycleIntent(targetEmpId, true, sam, dn, uac, emailCorp);
            disabledImported++;
            imported++;
          } catch (err) {
            if (isDuplicateKeyError(err) && emailNorm) {
              const byEmailEmpId = cache.empByEmail.get(emailNorm)
                ?? (await queryOne<{ emp_id: string }>(
                  `SELECT emp_id FROM employees WHERE LOWER(TRIM(email_corp)) = ?`,
                  [emailNorm],
                ))?.emp_id;
              if (byEmailEmpId) {
                targetEmpId = byEmailEmpId;
                await execute(
                  `UPDATE employees
                      SET full_name = ?, first_name = ?, last_name = ?, dept_id = ?, role = ?,
                          ad_object_guid = COALESCE(?, ad_object_guid),
                          sync_status = 'DISABLED', updated_at = UTC_TIMESTAMP()
                    WHERE emp_id = ?`,
                  [fullName, firstName, lastName, department, title, adObjectGuid, targetEmpId],
                );
                await upsertAdIdentityLink(targetEmpId, sam, 'DISABLED');
                cache.empByAdSam.set(sam.toLowerCase(), targetEmpId);
                const dupCached = cache.empById.get(targetEmpId);
                if (!dupCached || isPortalAccessible(dupCached.ilg_state)) {
                  recordLifecycleIntent(targetEmpId, true, sam, dn, uac, emailCorp);
                }
                linked++;
              } else {
                throw err;
              }
            } else {
              throw err;
            }
          }
        }
        succeeded++;
        continue;
      }

      const existingState = cached?.ilg_state;
      // Defer enable/disable to end of inbound — one decision per employee.
      recordLifecycleIntent(targetEmpId, false, sam, dn, uac, emailCorp);

      const linkStatus = 'ACTIVE';
      const ilgState = existingState
        ? preserveIlgStateOnDirectoryImport(existingState)
        : ILGState.ACTIVE;

      if (cached) {
        if (!employeeProfileChanged(cached, {
          fullName, emailCorp, department, title, adObjectGuid, ilgState,
        })) {
          await upsertAdIdentityLink(targetEmpId, sam, linkStatus);
          cache.empByAdSam.set(sam.toLowerCase(), targetEmpId);
          linked++;
          succeeded++;
          if (dn) empIdByDn.set(dn.toLowerCase(), targetEmpId);
          continue;
        }
        await execute(
          `UPDATE employees
              SET full_name = ?, first_name = ?, last_name = ?, email_corp = ?, dept_id = ?, role = ?,
                  ad_object_guid = COALESCE(?, ad_object_guid),
                  ilg_state = ?, updated_at = UTC_TIMESTAMP()
            WHERE emp_id = ?`,
          [fullName, firstName, lastName, emailCorp, department, title, adObjectGuid, ilgState, targetEmpId],
        );
        rememberCachedEmployee(cache, {
          emp_id: targetEmpId,
          ilg_state: ilgState,
          email_corp: emailCorp,
          sync_status: cached.sync_status,
          full_name: fullName,
          dept_id: department,
          role: title,
          ad_object_guid: adObjectGuid ?? cached.ad_object_guid,
        });
        linked++;
      } else {
        try {
          await execute(
            `INSERT INTO employees
               (emp_id, full_name, first_name, last_name, email_corp, dept_id, role, ad_object_guid,
                ilg_state, hrms_status, hire_date, employment_type)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', UTC_DATE(), 'CORPORATE')`,
            [targetEmpId, fullName, firstName, lastName, emailCorp, department, title, adObjectGuid, ilgState],
          );
          imported++;
        } catch (err) {
          if (isDuplicateKeyError(err) && emailNorm) {
            const byEmailEmpId = cache.empByEmail.get(emailNorm)
              ?? (await queryOne<{ emp_id: string }>(
                `SELECT emp_id FROM employees WHERE LOWER(TRIM(email_corp)) = ?`,
                [emailNorm],
              ))?.emp_id;
            if (byEmailEmpId) {
              targetEmpId = byEmailEmpId;
              await execute(
                `UPDATE employees
                    SET full_name = ?, first_name = ?, last_name = ?, dept_id = ?, role = ?,
                        ad_object_guid = COALESCE(?, ad_object_guid),
                        ilg_state = ?, updated_at = UTC_TIMESTAMP()
                  WHERE emp_id = ?`,
                [fullName, firstName, lastName, department, title, adObjectGuid, ilgState, targetEmpId],
              );
              linked++;
            } else {
              throw err;
            }
          } else {
            throw err;
          }
        }
      }

      // Always attach link to the resolved employee (moves link if it was on wrong emp_id)
      await upsertAdIdentityLink(targetEmpId, sam, linkStatus);
      cache.empByAdSam.set(sam.toLowerCase(), targetEmpId);
      if (dn) empIdByDn.set(dn.toLowerCase(), targetEmpId);
      succeeded++;
    } catch (err) {
      failed++;
      const msg = `${sam || dn}: ${err instanceof Error ? err.message : String(err)}`;
      errors.push(msg);
      logger.error({ sam, dn, err }, 'AD sync inbound: user import failed');
    }
  }

  // Apply one enable/disable decision per employee (after all AD accounts are seen).
  for (const [empId, intent] of lifecycleIntent) {
    try {
      if (intent.disabled) {
        await applyDirectorySourceDisabled(empId, 'AD', 'ad_account_disabled', {
          detail: `AD account ${intent.sam} is disabled in Active Directory`,
          sAMAccountName: intent.sam,
          dn: intent.dn,
          uac: intent.uac,
          email: intent.email,
        });
      } else {
        await applyDirectorySourceEnabled(empId, 'AD', {
          detail: `AD account ${intent.sam} is enabled in Active Directory`,
          sAMAccountName: intent.sam,
          dn: intent.dn,
          email: intent.email,
        });
      }
    } catch (err) {
      failed++;
      errors.push(
        `${empId} lifecycle: ${err instanceof Error ? err.message : String(err)}`,
      );
      logger.error({ empId, intent, err }, 'AD sync inbound: lifecycle apply failed');
    }
  }

  await reconcilePortalSuspendWhenAllDirectoryLinksDisabled();

  // Second pass: resolve `manager` DN -> manager's emp_id and write it.
  // Done after the first pass so a manager that appears later in the batch
  // is already inserted.
  let managersLinked = 0;
  for (const adUser of adUsers) {
    const dn = getLdapAttr(adUser, 'dn');
    const managerDn = getLdapAttr(adUser, 'manager').trim();
    if (!dn || !managerDn) continue;
    const empId = empIdByDn.get(dn.toLowerCase());
    if (!empId) continue;

    let managerEmpId = empIdByDn.get(managerDn.toLowerCase()) ?? null;
    if (!managerEmpId) {
      const managerEmail = dnToEmail.get(managerDn.toLowerCase());
      if (managerEmail) {
        const row = await queryOne<{ emp_id: string }>(
          `SELECT emp_id FROM employees WHERE email_corp = ?`,
          [managerEmail],
        );
        managerEmpId = row?.emp_id ?? null;
      }
    }
    if (!managerEmpId || managerEmpId === empId) continue;

    try {
      await execute(
        `UPDATE employees SET manager_emp_id = ? WHERE emp_id = ?`,
        [managerEmpId, empId],
      );
      managersLinked++;
    } catch (err) {
      errors.push(`${empId}: manager link failed — ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (managersLinked > 0) {
    logger.info({ managersLinked }, 'AD sync inbound: manager links resolved');
  }

  split = await splitSharedAdEmpIdRows(adUsersBySam, upnDomains, defaultEmailDomain, errors);
  if (split > 0) {
    logger.info({ split }, 'AD sync inbound: split AD accounts sharing one emp_id');
  }

  const placeholderMerged = await cleanupAdPlaceholderDuplicates(upnDomains, defaultEmailDomain, errors);
  if (placeholderMerged > 0) {
    logger.info({ placeholderMerged }, 'AD sync inbound: merged AD placeholder rows into canonical email rows');
  }

  const repaired = await repairOrphanAdLinks(adUsers as Record<string, unknown>[], errors, upnDomains);
  if (repaired > 0) {
    logger.info({ repaired }, 'AD sync inbound: repaired orphan identity links');
  }

  let dbRepaired = 0;
  let dbMigrated = 0;
  if (adapter) {
    dbRepaired = await repairDatabaseOrphanAdLinks(adapter, errors);
    if (dbRepaired > 0) {
      logger.info({ dbRepaired }, 'AD sync inbound: repaired database orphan identity links');
    }
    dbMigrated = await repairDatabasePlaceholderEmpIds(adapter, errors);
    if (dbMigrated > 0) {
      logger.info({ dbMigrated }, 'AD sync inbound: migrated database placeholder emp_ids');
    }
  }

  const migrated = await repairPlaceholderEmpIds(adUsers as Record<string, unknown>[], errors);
  if (migrated > 0) {
    logger.info({ migrated }, 'AD sync inbound: migrated placeholder emp_ids');
  }

  const adAccounts = Number(
    (await queryOne<{ n: number }>(
      `SELECT COUNT(*) AS n FROM identity_links WHERE \`system\` = 'AD' AND status != 'DELETED'`,
      [],
    ))?.n ?? 0,
  );

  return {
    found: adUsers.length,
    imported,
    linked,
    skipped,
    disabledImported,
    split,
    adAccounts,
    processed,
    succeeded,
    failed,
    repaired: repaired + dbRepaired + placeholderMerged,
    migrated: migrated + dbMigrated,
    diag,
  };
}

// ---------------------------------------------------------------------------
// Adapter factory + on-demand link backfill
// ---------------------------------------------------------------------------
function loadConnectorConfig(connectorId: string): Promise<Record<string, unknown>> {
  return queryOne<{ config_json: string | Record<string, unknown> }>(
    `SELECT config_json FROM connectors WHERE id = ?`,
    [connectorId],
  ).then((connRow) =>
    connRow
      ? parseAndNormalizeAdConnectorConfig(connRow.config_json)
      : {},
  );
}

function createAdAdapterFromConfig(cfg: Record<string, unknown>): ADAdapter {
  return buildAdAdapterFromConfig(redis, cfg);
}

/** Backfill AD identity link and correct placeholder emp_id when viewing a profile. */
export async function backfillAdIdentityLinkIfMissing(
  empId: string,
  emailCorp: string,
): Promise<{ empId: string; changed: boolean }> {
  if (!emailCorp) return { empId, changed: false };

  const conn = await queryOne<{ id: string }>(
    `SELECT id FROM connectors
      WHERE connector_type IN ('AD', 'LDAP') AND status IN ('ACTIVE', 'CONNECTED', 'CONFIGURED')
      ORDER BY
        CASE status
          WHEN 'ACTIVE' THEN 0
          WHEN 'CONNECTED' THEN 1
          ELSE 2
        END,
        last_sync_at DESC,
        updated_at DESC
      LIMIT 1`,
    [],
  );
  if (!conn) return { empId, changed: false };

  const cfg = await loadConnectorConfig(conn.id);
  const adapter = createAdAdapterFromConfig(cfg);

  try {
    await adapter.resetCircuitBreaker();
    await adapter.connect();

    let entry: Record<string, unknown> | null = null;

    const byEmail = await adapter.getDirectoryEntryByEmail(emailCorp);
    if (byEmail.success) {
      entry = byEmail.data as Record<string, unknown>;
    }

    if (!entry && empId && !empId.startsWith('AD-')) {
      const byEmpId = await adapter.getUser(empId);
      if (byEmpId.success && byEmpId.data?.sAMAccountName) {
        const bySam = await adapter.getUserBySam(String(byEmpId.data.sAMAccountName));
        if (bySam.success) entry = bySam.data as Record<string, unknown>;
      }
    }

    if (!entry) {
      const existingLink = await queryOne<{ external_id: string }>(
        `SELECT external_id FROM identity_links
          WHERE emp_id = ? AND \`system\` = 'AD' AND status != 'DELETED'`,
        [empId],
      );
      if (existingLink?.external_id) {
        const bySam = await adapter.getUserBySam(existingLink.external_id);
        if (bySam.success) entry = bySam.data as Record<string, unknown>;
      }
    }

    if (!entry) return { empId, changed: false };

    const adEmpId = readAdEmployeeId(entry);
    const sam = getLdapAttr(entry, 'sAMAccountName');
    if (!sam) return { empId, changed: false };

    let targetEmpId = empId;
    let changed = false;

    if (adEmpId && empId.startsWith('AD-') && empId !== adEmpId) {
      const outcome = await tryMigrateEmpId(empId, adEmpId, emailCorp);
      if (outcome === 'migrated' || outcome === 'merged') {
        targetEmpId = adEmpId;
        changed = true;
        logger.info({ from: empId, to: adEmpId, emailCorp, outcome }, 'AD emp_id migrated on profile load');
      }
    }

    const hasLink = await queryOne<{ id: number }>(
      `SELECT id FROM identity_links
        WHERE emp_id = ? AND \`system\` = 'AD' AND status != 'DELETED'`,
      [targetEmpId],
    );
    if (!hasLink) {
      const uac = parseInt(getLdapAttr(entry, 'userAccountControl') || '512', 10);
      const linkStatus = (uac & 0x0002) !== 0 ? 'DISABLED' : 'ACTIVE';
      await upsertAdIdentityLink(targetEmpId, sam, linkStatus);
      changed = true;
      logger.info({ empId: targetEmpId, sam }, 'AD identity link backfilled for profile');
    }

    const cleanName = cleanAdDisplayName(entry, sam);
    const adEmail = resolveAdCorporateEmail(entry);
    await execute(
      `UPDATE employees
          SET full_name = ?,
              email_corp = CASE WHEN ? != '' THEN ? ELSE email_corp END,
              updated_at = UTC_TIMESTAMP()
        WHERE emp_id = ?`,
      [cleanName, adEmail, adEmail, targetEmpId],
    );

    return { empId: targetEmpId, changed };
  } catch (err) {
    logger.warn({ empId, emailCorp, err }, 'AD identity link backfill failed');
    return { empId, changed: false };
  } finally {
    await adapter.disconnect().catch(() => undefined);
  }
}

/**
 * Re-read one employee from AD on demand (admin "Sync from directory").
 *
 * Unlike the scheduled run this never matches on email: the stored address is
 * exactly what goes stale when `mail` changes in AD. It locates the account by
 * sAMAccountName link → objectGUID → employeeID, then writes AD as the source
 * of truth for that row.
 */
export type DirectoryProbeOutcome =
  /** Account found and the employee row was written from it. */
  | 'UPDATED'
  /** Connector reachable, but this employee has no account there. */
  | 'NOT_FOUND'
  /** No usable connector — tells the caller it cannot conclude the user is gone. */
  | 'NO_CONNECTOR'
  /** Account found but its address belongs to a different employee row. */
  | 'CONFLICT'
  /** Lookup failed (bind error, timeout) — inconclusive. */
  | 'ERROR';

export interface AdResyncResult {
  outcome: DirectoryProbeOutcome;
  changed: boolean;
  sam: string | null;
  email: string | null;
  /** True when AD userAccountControl has ACCOUNTDISABLE set. */
  disabled?: boolean;
  reason?: string;
}

export async function resyncAdUserByEmpId(empId: string): Promise<AdResyncResult> {
  const employee = await queryOne<{
    emp_id: string;
    email_corp: string | null;
    ad_object_guid: string | null;
  }>(
    `SELECT emp_id, email_corp, ad_object_guid FROM employees WHERE emp_id = ?`,
    [empId],
  );
  if (!employee) {
    return { outcome: 'ERROR', changed: false, sam: null, email: null, reason: 'Employee not found' };
  }

  const conn = await queryOne<{ id: string }>(
    `SELECT id FROM connectors
      WHERE connector_type IN ('AD', 'LDAP') AND status IN ('ACTIVE', 'CONNECTED', 'CONFIGURED')
      ORDER BY
        CASE status
          WHEN 'ACTIVE' THEN 0
          WHEN 'CONNECTED' THEN 1
          ELSE 2
        END,
        last_sync_at DESC,
        updated_at DESC
      LIMIT 1`,
    [],
  );
  if (!conn) {
    return {
      outcome: 'NO_CONNECTOR',
      changed: false,
      sam: null,
      email: null,
      reason: 'No active AD/LDAP connector configured',
    };
  }

  const cfg = await loadConnectorConfig(conn.id);
  const dirConfig = resolveAdDirectoryConfig(
    (cfg['baseDn'] as string | undefined) || config.ad.baseDn,
    (cfg['targetOu'] as string | undefined)?.trim() ?? '',
  );
  const upnDomains = parseAdUpnDomains(cfg, dirConfig);
  const adapter = createAdAdapterFromConfig(cfg);

  try {
    await adapter.resetCircuitBreaker();
    await adapter.connect();

    let entry: Record<string, unknown> | null = null;

    const link = await queryOne<{ external_id: string }>(
      `SELECT external_id FROM identity_links
        WHERE emp_id = ? AND \`system\` = 'AD' AND status != 'DELETED'
        ORDER BY last_synced_at DESC LIMIT 1`,
      [empId],
    );
    if (link?.external_id) {
      const bySam = await adapter.getUserBySam(link.external_id);
      if (bySam.success) entry = bySam.data as Record<string, unknown>;
    }

    if (!entry && !empId.startsWith('AD-')) {
      const byEmpId = await adapter.getUser(empId);
      if (byEmpId.success && byEmpId.data?.sAMAccountName) {
        const bySam = await adapter.getUserBySam(String(byEmpId.data.sAMAccountName));
        if (bySam.success) entry = bySam.data as Record<string, unknown>;
      }
    }

    if (!entry && employee.email_corp) {
      const byEmail = await adapter.getDirectoryEntryByEmail(employee.email_corp);
      if (byEmail.success) entry = byEmail.data as Record<string, unknown>;
    }

    if (!entry) {
      return {
        outcome: 'NOT_FOUND',
        changed: false,
        sam: link?.external_id ?? null,
        email: null,
        reason: 'No matching AD account found by sAMAccountName, employee ID, or current email',
      };
    }

    const sam = getLdapAttr(entry, 'sAMAccountName').trim();
    if (!sam) {
      return {
        outcome: 'ERROR',
        changed: false,
        sam: null,
        email: null,
        reason: 'AD entry has no sAMAccountName',
      };
    }

    const adEmail = resolveAdCorporateEmail(entry, upnDomains);
    const fullName = cleanAdDisplayName(entry, sam);
    const { firstName, lastName } = readAdNameParts(entry, fullName, sam);
    const department = getLdapAttr(entry, 'department').trim().slice(0, 50) || null;
    const title = getLdapAttr(entry, 'title').trim().slice(0, 100) || null;
    const adObjectGuid = readAdObjectGuid(entry);
    const uac = parseInt(getLdapAttr(entry, 'userAccountControl') || '512', 10);
    const linkStatus = (uac & 0x0002) !== 0 ? 'DISABLED' : 'ACTIVE';

    // A different row already owns this mailbox — email_corp is unique, so report
    // it instead of failing on a duplicate key.
    if (adEmail) {
      const owner = await queryOne<{ emp_id: string }>(
        `SELECT emp_id FROM employees WHERE LOWER(TRIM(email_corp)) = ? AND emp_id != ?`,
        [adEmail.toLowerCase(), empId],
      );
      if (owner) {
        return {
          outcome: 'CONFLICT',
          changed: false,
          sam,
          email: adEmail,
          reason: `AD email ${adEmail} already belongs to ${owner.emp_id} — merge those records first`,
        };
      }
    }

    await execute(
      `UPDATE employees
          SET full_name = ?, first_name = ?, last_name = ?,
              email_corp = CASE WHEN ? != '' THEN ? ELSE email_corp END,
              dept_id = COALESCE(?, dept_id),
              role = COALESCE(?, role),
              ad_object_guid = COALESCE(?, ad_object_guid),
              updated_at = UTC_TIMESTAMP()
        WHERE emp_id = ?`,
      [fullName, firstName, lastName, adEmail, adEmail, department, title, adObjectGuid, empId],
    );
    await upsertAdIdentityLink(empId, sam, linkStatus);

    // Mirror full inbound sync: disabled AD accounts must revoke portal access.
    const adDisabled = linkStatus === 'DISABLED';
    if (adDisabled) {
      await execute(
        `UPDATE employees SET sync_status = 'DISABLED', updated_at = UTC_TIMESTAMP() WHERE emp_id = ?`,
        [empId],
      );
      await applyDirectorySourceDisabled(empId, 'AD', 'ad_account_disabled', {
        detail: `AD account ${sam} is disabled in Active Directory`,
        sAMAccountName: sam,
        uac,
        email: adEmail || employee.email_corp,
      });
    } else {
      await applyDirectorySourceEnabled(empId, 'AD', {
        detail: `AD account ${sam} is enabled in Active Directory`,
        sAMAccountName: sam,
        email: adEmail || employee.email_corp,
      });
    }

    logger.info(
      { empId, sam, from: employee.email_corp, to: adEmail || employee.email_corp, adDisabled },
      'AD sync: single user re-synced on admin request',
    );
    return {
      outcome: 'UPDATED',
      changed: true,
      sam,
      email: adEmail || employee.email_corp,
      disabled: adDisabled,
    };
  } catch (err) {
    logger.warn({ empId, err }, 'AD single-user resync failed');
    return {
      outcome: 'ERROR',
      changed: false,
      sam: null,
      email: null,
      reason: err instanceof Error ? err.message : String(err),
    };
  } finally {
    await adapter.disconnect().catch(() => undefined);
  }
}

// ---------------------------------------------------------------------------
// Main sync function
// ---------------------------------------------------------------------------
export async function runAdSync(
  connectorId: string,
  opts: { runType?: 'INCREMENTAL' | 'FULL_SYNC' } = {},
): Promise<SyncResult> {
  const runId = uuidv4();
  const runType = opts.runType === 'FULL_SYNC' ? 'FULL_SYNC' : 'INCREMENTAL';

  // Create connector_runs record
  await execute(
    `INSERT INTO connector_runs
       (id, connector_id, run_type, status, started_at, items_processed, items_succeeded, items_failed)
     VALUES (?, ?, ?, 'RUNNING', UTC_TIMESTAMP(), 0, 0, 0)`,
    [runId, connectorId, runType],
  );

  let itemsProcessed = 0;
  let itemsSucceeded = 0;
  let itemsFailed = 0;

  const reportProgress = async (phase: string, detail?: string) => {
    await updateConnectorRunProgress(runId, {
      phase,
      itemsProcessed,
      itemsSucceeded,
      itemsFailed,
      ...(detail !== undefined ? { detail } : {}),
    });
  };

  await reportProgress('starting', 'Starting AD sync');

  // ── Build ADAdapter from connector's stored config_json ──────────────────
  // Falls back to env vars so existing deployments keep working.
  const connRow = await queryOne<{ config_json: string | Record<string, unknown>; direction: string }>(
    `SELECT config_json, direction FROM connectors WHERE id = ?`,
    [connectorId],
  );
  const cfg: Record<string, unknown> = connRow
    ? typeof connRow.config_json === 'string'
      ? JSON.parse(connRow.config_json || '{}') as Record<string, unknown>
      : (connRow.config_json ?? {})
    : {};

  const direction = (connRow?.direction ?? 'BIDIRECTIONAL').toUpperCase();
  const runInbound  = direction === 'INBOUND' || direction === 'BIDIRECTIONAL';
  const runOutbound = direction === 'OUTBOUND' || direction === 'BIDIRECTIONAL';

  if (!runInbound && direction === 'OUTBOUND') {
    logger.info({ connectorId, direction }, 'AD sync: OUTBOUND-only — skipping AD directory import');
  }

  const targetOuRaw = (cfg['targetOu'] as string | undefined)?.trim() ?? '';
  const baseDn     = (cfg['baseDn']       as string | undefined) || config.ad.baseDn;
  let dirConfig: ReturnType<typeof resolveAdDirectoryConfig>;
  try {
    dirConfig = resolveAdDirectoryConfig(baseDn, targetOuRaw);
  } catch (err) {
    const runErr = err instanceof Error ? err.message : String(err);
    await execute(
      `UPDATE connector_runs SET status = 'FAILED', ended_at = UTC_TIMESTAMP(), error_summary = ? WHERE id = ?`,
      [runErr, runId],
    );
    throw err;
  }

  const upnDomains = parseAdUpnDomains(cfg, dirConfig);

  const host       = (cfg['host'] as string | undefined)?.trim()     || new URL(config.ad.url).hostname;

  logger.info(
    { connectorId, host, bindDn: cfg['bindDn'], baseDn: dirConfig.searchBaseDn, provisionOu: dirConfig.provisionOuDn, direction },
    'AD sync: connecting',
  );

  await reportProgress('connecting', `Connecting to ${host}`);

  let adapter: ADAdapter;

  try {
    const connected = await connectAdAdapter(redis, cfg);
    adapter = connected.adapter;
    const { url, protocol } = describeAdLdapMode(connected.mode, cfg);
    logger.info(
      { connectorId, url, protocol, mode: connected.mode.label },
      'AD sync: LDAP connected',
    );
  } catch (err) {
    const runErr = err instanceof Error ? err.message : String(err);
    await execute(
      `UPDATE connector_runs SET status = 'FAILED', ended_at = UTC_TIMESTAMP(), error_summary = ? WHERE id = ?`,
      [runErr.slice(0, 8000), runId],
    );
    throw err;
  }

  const errors: string[] = [];
  let inboundSummary = '';
  let outboundProcessed = 0;
  let outboundSkipped = 0;
  let outboundFailed = 0;
  const syncScope = resolveAdSyncScope(cfg);

  try {
    if (runInbound) {
      await reportProgress('listing', 'Fetching users from Active Directory (LDAP paged search)');
      const inbound = await importAdDirectoryUsers(adapter, dirConfig, cfg, errors, {
        onLdapPage: async (pages, fetched, baseDn) => {
          await reportProgress('listing', `LDAP page ${pages}: ${fetched} users from ${baseDn}`);
        },
        onProgress: async (p) => {
          itemsProcessed = p.processed;
          itemsSucceeded = p.succeeded;
          itemsFailed = p.failed;
          await reportProgress('inbound', `${p.processed} / ${p.total} AD users imported`);
        },
      });
      itemsProcessed += inbound.processed;
      itemsSucceeded += inbound.succeeded;
      itemsFailed += inbound.failed;
      const searchBases = resolveAdSearchBases(syncScope, dirConfig);
      const ldapScope = resolveAdLdapScope(syncScope);
      inboundSummary =
        `Inbound (${ldapScope}-tree, ${searchBases.length} base(s): ${searchBases.slice(0, 2).join('; ')}${searchBases.length > 2 ? '…' : ''}): ` +
        `${inbound.found} AD accounts, ${inbound.adAccounts} linked in directory` +
        (inbound.imported ? `, ${inbound.imported} imported` : '') +
        (inbound.linked ? `, ${inbound.linked} updated` : '') +
        (inbound.disabledImported ? ` (${inbound.disabledImported} disabled)` : '') +
        (inbound.split ? `, ${inbound.split} split to own row` : '') +
        (inbound.repaired ? `, ${inbound.repaired} links repaired` : '') +
        (inbound.migrated ? `, ${inbound.migrated} emp_ids corrected` : '') +
        (inbound.skipped ? `, ${inbound.skipped} skipped (no sAMAccountName)` : '') +
        (inbound.diag ? ` || ${inbound.diag}` : '') +
        (runOutbound ? ` | Outbound: see employee reconcile below` : '');
      logger.info({ connectorId, runId, ...inbound }, 'AD sync inbound complete');

      try {
        const { reconcileAllDynamicGroups } = await import('./dynamic-groups.js');
        const dg = await reconcileAllDynamicGroups(null);
        if (dg.added || dg.removed) {
          logger.info({ connectorId, runId, ...dg }, 'Dynamic groups reconciled after AD inbound sync');
        }
      } catch (err) {
        logger.warn({ connectorId, runId, err }, 'Dynamic group reconcile after AD sync failed');
      }

      if (inbound.found === 0) {
        errors.push(
          `Inbound: 0 users returned from AD under ${dirConfig.searchBaseDn}. ` +
          `Set Base DN to domain root (DC=Lenskart,DC=in) or the OU containing users (OU=IT,DC=Lenskart,DC=in).`,
        );
      } else if (inbound.found === 1000) {
        errors.push(
          'Inbound: exactly 1000 AD users — likely hitting pre-pagination API build. Redeploy latest idp-api image and re-run sync.',
        );
      }

      try {
        await adapter.refreshConnection();
      } catch (err) {
        logger.warn({ connectorId, runId, err }, 'AD sync: LDAP refresh before group sync failed');
        errors.push(`LDAP refresh before group sync: ${err instanceof Error ? err.message : String(err)}`);
      }

      const { syncAdDirectoryGroups } = await import('./group-sync.js');
      const gs = await syncAdDirectoryGroups(connectorId, cfg as Record<string, unknown>, adapter);
      inboundSummary += formatAdGroupSyncSummary(cfg as Record<string, unknown>, gs);
      if (gs.errors.length) errors.push(...gs.errors);
    }

    if (runOutbound) {
    await reportProgress('outbound', 'Reconciling IdP employees with AD');
    const googleLinked = new Set(
      (await query<{ emp_id: string }>(
        `SELECT emp_id FROM identity_links
          WHERE \`system\` = 'GOOGLE' AND status = 'ACTIVE'`,
        [],
      )).map((r) => r.emp_id),
    );

    // Fetch all employees
    const employees = await query<EmployeeRow>(
      `SELECT emp_id, full_name, email_corp, dept_id, role, ilg_state
         FROM employees
        ORDER BY emp_id`,
      [],
    );

    if (!adapter.connectionIsSecure()) {
      const needsProvision = employees.some((e) =>
        e.ilg_state === 'ACTIVE' || e.ilg_state === 'REACTIVATED',
      );
      if (needsProvision) {
        throw new Error(
          'AD sync cannot provision users over plain LDAP. Set connector Protocol to LDAPS or LDAP+StartTLS.',
        );
      }
    }

    const needsProvisioning = await (async () => {
      for (const emp of employees) {
        if (emp.ilg_state !== 'ACTIVE' && emp.ilg_state !== 'REACTIVATED') continue;
        const link = await queryOne<{ id: number }>(
          `SELECT id FROM identity_links
            WHERE emp_id = ? AND \`system\` = 'AD' AND status NOT IN ('DELETED')`,
          [emp.emp_id],
        );
        if (link) continue;
        if (!employeeEligibleForAdProvision(emp.email_corp, syncScope, googleLinked.has(emp.emp_id))) {
          continue;
        }
        return true;
      }
      return false;
    })();

    if (needsProvisioning) {
      const ouCheck = await adapter.validateProvisioningOu();
      if (!ouCheck.ok) {
        const hint = ouCheck.suggestions.length
          ? ` Existing OUs: ${ouCheck.suggestions.slice(0, 6).join('; ')}`
          : '';
        throw new Error(
          `Target OU does not exist: ${ouCheck.ouDn}. Create it in Active Directory or update connector "New User OU".${hint}`,
        );
      }
      if (ouCheck.inferredProvisionOu) {
        logger.info(
          { provisionOuDn: ouCheck.ouDn },
          'AD sync: New User OU inferred from Base DN — consider setting Base DN to domain root and New User OU explicitly',
        );
      }
    }

    logger.info({ connectorId, runId, count: employees.length }, 'AD sync: processing employees');

    for (const emp of employees) {
      itemsProcessed++;
      outboundProcessed++;

      try {
        // Look up existing identity link
        const link = await queryOne<IdentityLinkRow>(
          `SELECT id, external_id, status
             FROM identity_links
            WHERE emp_id = ? AND \`system\` = 'AD' AND status NOT IN ('DELETED')`,
          [emp.emp_id],
        );

        const isActive   = emp.ilg_state === 'ACTIVE' || emp.ilg_state === 'REACTIVATED';
        // Disable AD for hard-stop states; leave PENDING_MGR / ESCALATED_HRBP untouched
        const isInactive = emp.ilg_state === 'SUSPENDED_HR'
                        || emp.ilg_state === 'SUSPENDED_AUTO'
                        || emp.ilg_state === 'DEPARTED'
                        || emp.ilg_state === 'DEPROVISIONED';

        if (isActive && !link) {
          // ── Reconciliation: check if user already exists in AD ──────────────
          // Try by employeeID first; fall back to corporate email for accounts
          // that were created before LILG and don't have employeeID set yet.
          let existingSam: string | null = null;
          let existingEntry: Record<string, unknown> | null = null;

          const byId = await adapter.getUser(emp.emp_id);
          if (byId.success) {
            existingEntry = byId.data as Record<string, unknown>;
            existingSam = String(existingEntry['sAMAccountName'] ?? '');
          } else {
            const byMail = await adapter.getUserByEmail(emp.email_corp);
            if (byMail.success) {
              existingEntry = byMail.data as Record<string, unknown>;
              existingSam = String(existingEntry['sAMAccountName'] ?? '');
            }
          }

          if (existingSam) {
            const uac = parseInt(getLdapAttr(existingEntry ?? {}, 'userAccountControl') || '512', 10);
            const linkStatus = (uac & 0x0002) !== 0 ? 'DISABLED' : 'ACTIVE';
            await upsertAdIdentityLink(emp.emp_id, existingSam, linkStatus);
            logger.info(
              { empId: emp.emp_id, existingSam, linkStatus },
              'AD sync: existing AD user reconciled and linked',
            );
            itemsSucceeded++;
          } else if (!employeeEligibleForAdProvision(emp.email_corp, syncScope, googleLinked.has(emp.emp_id))) {
            outboundSkipped++;
            itemsSucceeded++;
            logger.debug(
              { empId: emp.emp_id, email: emp.email_corp },
              'AD sync: skipped outbound provision (Google-only or out of sync scope)',
            );
          } else {
            // No AD account found — provision a new one
            const sAMAccountName = generateSamAccountName(emp.full_name);
            const tempPass = generateTempPassword();

            const provisionUpn = resolveUpnSuffixForProvision(emp.email_corp, upnDomains);
            const result = await adapter.createUser({
              empId:        emp.emp_id,
              fullName:     emp.full_name,
              emailCorp:    emp.email_corp,
              sAMAccountName,
              department:   emp.dept_id ?? '',
              title:        emp.role ?? '',
              targetOu: dirConfig.provisionOuRdn,
              upnDomain: provisionUpn,
              tempPassword: tempPass,
            });

            if (result.success) {
              await upsertAdIdentityLink(emp.emp_id, sAMAccountName, 'ACTIVE');
              logger.info({ empId: emp.emp_id, sAMAccountName }, 'AD sync: new user provisioned');
              itemsSucceeded++;
            } else {
              throw new Error(result.error ?? 'createUser failed');
            }
          }
        } else if (isInactive && link && link.status === 'ACTIVE') {
          // Disable AD account
          const result = await adapter.disable(link.external_id);
          if (result.success) {
            await execute(
              `UPDATE identity_links SET status = 'DISABLED' WHERE id = ?`,
              [link.id],
            );
            logger.info({ empId: emp.emp_id, externalId: link.external_id }, 'AD sync: user disabled');
            itemsSucceeded++;
          } else {
            throw new Error(result.error ?? 'disable failed');
          }
        } else if (isActive && link && link.status === 'DISABLED') {
          if (await allDirectoryLinksDisabled(emp.emp_id)) {
            await suspendPortalIfAllDirectoryLinksDisabled(emp.emp_id);
            outboundSkipped++;
            itemsSucceeded++;
            logger.info(
              { empId: emp.emp_id },
              'AD sync: skipped outbound enable — all directory links disabled; portal suspended',
            );
          } else {
            const result = await adapter.enable(link.external_id);
            if (result.success) {
              await execute(
                `UPDATE identity_links SET status = 'ACTIVE' WHERE id = ?`,
                [link.id],
              );
              logger.info({ empId: emp.emp_id, externalId: link.external_id }, 'AD sync: user re-enabled');
              itemsSucceeded++;
            } else {
              throw new Error(result.error ?? 'enable failed');
            }
          }
        } else {
          // No action needed
          itemsSucceeded++;
        }
      } catch (err) {
        itemsFailed++;
        outboundFailed++;
        const msg = `${emp.emp_id}: ${err instanceof Error ? err.message : String(err)}`;
        errors.push(msg);
        logger.error({ empId: emp.emp_id, err }, 'AD sync: per-employee error (non-fatal)');
      }
    }

      const reconciled = await reconcilePortalSuspendWhenAllDirectoryLinksDisabled();
      if (reconciled > 0) {
        logger.info(
          { connectorId, runId, reconciled },
          'AD sync outbound: portal suspended for users with all directory links disabled',
        );
      }
    } // runOutbound

    await adapter.disconnect().catch((err) => {
      logger.warn({ connectorId, runId, err }, 'AD sync: LDAP disconnect after sync (non-fatal)');
    });
  } catch (fatalErr) {
    logger.error({ connectorId, runId, err: fatalErr }, 'AD sync: fatal error');
    await execute(
      `UPDATE connector_runs
          SET status = 'FAILED', ended_at = UTC_TIMESTAMP(),
              items_processed = ?, items_succeeded = ?, items_failed = ?,
              error_summary = ?
        WHERE id = ?`,
      [itemsProcessed, itemsSucceeded, itemsFailed, String(fatalErr), runId],
    );
    throw fatalErr;
  }

  const finalStatus = itemsFailed > 0 || errors.length > 0 ? 'PARTIAL' : 'SUCCESS';
  const outboundSummary = runOutbound && outboundProcessed > 0
    ? `Outbound: ${outboundProcessed} employees checked` +
      (outboundSkipped ? `, ${outboundSkipped} skipped (no AD provision needed)` : '') +
      (outboundFailed ? `, ${outboundFailed} failed` : '')
    : '';
  const summaryParts = [
    inboundSummary,
    outboundSummary,
  ].filter(Boolean);
  const errorSummary = errors.length > 0
    ? [...summaryParts, errors.slice(0, 8).join('; ')].filter(Boolean).join(' | ')
    : summaryParts.join(' | ') || null;

  await execute(
    `UPDATE connector_runs
        SET status = ?, ended_at = UTC_TIMESTAMP(),
            items_processed = ?, items_succeeded = ?, items_failed = ?,
            error_summary = ?
      WHERE id = ?`,
    [finalStatus, itemsProcessed, itemsSucceeded, itemsFailed, errorSummary, runId],
  );

  await execute(
    `UPDATE connectors SET last_sync_at = UTC_TIMESTAMP(), last_error = NULL WHERE id = ?`,
    [connectorId],
  );

  logger.info(
    { connectorId, runId, itemsProcessed, itemsSucceeded, itemsFailed, finalStatus },
    'AD sync completed',
  );

  return { runId, connectorId, itemsProcessed, itemsSucceeded, itemsFailed, errors };
}

/** Build outbound reconcile actions for the on-prem AD agent (no direct LDAP from IdP). */
export async function buildAdOutboundPlanForAgent(
  dirConfig: AdDirectoryConfig,
  cfg: Record<string, unknown>,
): Promise<AdOutboundAction[]> {
  const upnDomains = parseAdUpnDomains(cfg, dirConfig);

  const syncScope = resolveAdSyncScope(cfg);
  const googleLinked = new Set(
    (await query<{ emp_id: string }>(
      `SELECT emp_id FROM identity_links
        WHERE \`system\` = 'GOOGLE' AND status = 'ACTIVE'`,
      [],
    )).map((r) => r.emp_id),
  );

  const employees = await query<EmployeeRow>(
    `SELECT emp_id, full_name, email_corp, dept_id, role, ilg_state
       FROM employees
      ORDER BY emp_id`,
    [],
  );

  const plan: AdOutboundAction[] = [];

  for (const emp of employees) {
    const link = await queryOne<IdentityLinkRow>(
      `SELECT id, external_id, status
         FROM identity_links
        WHERE emp_id = ? AND \`system\` = 'AD' AND status NOT IN ('DELETED')`,
      [emp.emp_id],
    );

    const isActive = emp.ilg_state === 'ACTIVE' || emp.ilg_state === 'REACTIVATED';
    const isInactive = emp.ilg_state === 'SUSPENDED_HR'
      || emp.ilg_state === 'SUSPENDED_AUTO'
      || emp.ilg_state === 'DEPARTED'
      || emp.ilg_state === 'DEPROVISIONED';

    if (isActive && !link) {
      const allowCreate = employeeEligibleForAdProvision(
        emp.email_corp,
        syncScope,
        googleLinked.has(emp.emp_id),
      );
      plan.push({
        action: 'PROVISION',
        empId: emp.emp_id,
        fullName: emp.full_name,
        emailCorp: emp.email_corp,
        deptId: emp.dept_id,
        role: emp.role,
        suggestedSam: generateSamAccountName(emp.full_name),
        provisionOuRdn: dirConfig.provisionOuRdn,
        allowCreate,
        upnDomain: resolveUpnSuffixForProvision(emp.email_corp, upnDomains),
      });
    } else if (isInactive && link && link.status === 'ACTIVE') {
      plan.push({
        action: 'DISABLE',
        empId: emp.emp_id,
        fullName: emp.full_name,
        emailCorp: emp.email_corp,
        deptId: emp.dept_id,
        role: emp.role,
        externalId: link.external_id,
      });
    } else if (isActive && link && link.status === 'DISABLED') {
      if (await allDirectoryLinksDisabled(emp.emp_id)) {
        plan.push({
          action: 'NOOP',
          empId: emp.emp_id,
          fullName: emp.full_name,
          emailCorp: emp.email_corp,
          deptId: emp.dept_id,
          role: emp.role,
          externalId: link.external_id,
        });
      } else {
        plan.push({
          action: 'ENABLE',
          empId: emp.emp_id,
          fullName: emp.full_name,
          emailCorp: emp.email_corp,
          deptId: emp.dept_id,
          role: emp.role,
          externalId: link.external_id,
        });
      }
    } else {
      plan.push({
        action: 'NOOP',
        empId: emp.emp_id,
        fullName: emp.full_name,
        emailCorp: emp.email_corp,
        deptId: emp.dept_id,
        role: emp.role,
        ...(link?.external_id ? { externalId: link.external_id } : {}),
      });
    }
  }

  return plan;
}

/** Apply outbound results reported by the on-prem AD agent. */
export async function applyAdOutboundResultsFromAgent(
  results: AdOutboundResult[],
): Promise<{ processed: number; succeeded: number; failed: number; errors: string[] }> {
  let processed = 0;
  let succeeded = 0;
  let failed = 0;
  const errors: string[] = [];

  for (const r of results) {
    if (r.action === 'NOOP') {
      processed++;
      succeeded++;
      continue;
    }

    processed++;

    if (!r.success) {
      failed++;
      errors.push(`${r.empId}: ${r.error ?? 'agent reported failure'}`);
      continue;
    }

    try {
      if (r.action === 'PROVISION' || r.action === 'LINK') {
        const sam = r.externalId?.trim();
        if (!sam) throw new Error('missing externalId (sAMAccountName) after provision/link');
        await upsertAdIdentityLink(r.empId, sam, 'ACTIVE');
        succeeded++;
      } else if (r.action === 'DISABLE') {
        const link = await queryOne<IdentityLinkRow>(
          `SELECT id FROM identity_links
            WHERE emp_id = ? AND \`system\` = 'AD' AND status = 'ACTIVE'`,
          [r.empId],
        );
        if (link) {
          await execute(`UPDATE identity_links SET status = 'DISABLED' WHERE id = ?`, [link.id]);
        }
        succeeded++;
      } else if (r.action === 'ENABLE') {
        const link = await queryOne<IdentityLinkRow>(
          `SELECT id FROM identity_links
            WHERE emp_id = ? AND \`system\` = 'AD' AND status = 'DISABLED'`,
          [r.empId],
        );
        if (link) {
          await execute(`UPDATE identity_links SET status = 'ACTIVE' WHERE id = ?`, [link.id]);
        }
        succeeded++;
      } else {
        succeeded++;
      }
    } catch (err) {
      failed++;
      errors.push(`${r.empId}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return { processed, succeeded, failed, errors };
}
