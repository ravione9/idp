-- 072_release_identity_groups_in_sso.sql
-- Optional release of IdP identity group membership in SAML assertions and OIDC tokens.

SET @needs_saml := (
  SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE()
    AND table_name = 'saml_service_providers'
    AND column_name = 'release_groups'
);
SET @sql := IF(@needs_saml = 0,
  'ALTER TABLE saml_service_providers
     ADD COLUMN release_groups TINYINT(1) NOT NULL DEFAULT 0
       COMMENT ''Emit identity group membership in SAML AttributeStatement'',
     ADD COLUMN groups_attribute_name VARCHAR(120) NOT NULL DEFAULT ''groups''
       AFTER release_groups,
     ADD COLUMN groups_value_format ENUM(''NAME'',''EXTERNAL_ID'') NOT NULL DEFAULT ''NAME''
       AFTER groups_attribute_name',
  'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @needs_oidc := (
  SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE()
    AND table_name = 'oidc_clients'
    AND column_name = 'release_groups'
);
SET @sql := IF(@needs_oidc = 0,
  'ALTER TABLE oidc_clients
     ADD COLUMN release_groups TINYINT(1) NOT NULL DEFAULT 0
       COMMENT ''Emit identity group membership in ID token / UserInfo'',
     ADD COLUMN groups_claim_name VARCHAR(120) NOT NULL DEFAULT ''groups''
       AFTER release_groups,
     ADD COLUMN groups_value_format ENUM(''NAME'',''EXTERNAL_ID'') NOT NULL DEFAULT ''NAME''
       AFTER groups_claim_name',
  'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;