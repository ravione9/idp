-- 071: Auto-deprovision grace period (minutes) — General Settings
SET @needs_col := (
  SELECT COUNT(*) FROM information_schema.columns
  WHERE table_schema = DATABASE()
    AND table_name = 'general_settings'
    AND column_name = 'deprovision_after_minutes'
);
SET @sql := IF(@needs_col = 0,
  'ALTER TABLE general_settings ADD COLUMN deprovision_after_minutes INT UNSIGNED NOT NULL DEFAULT 30 COMMENT ''Minutes in SUSPENDED_AUTO/SUSPENDED_HR/DEPARTED before auto-deprovision'' AFTER skip_suspend_if_active_elsewhere',
  'SELECT 1');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;