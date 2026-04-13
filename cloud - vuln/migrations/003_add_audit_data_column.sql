-- =============================================================================
-- Add audit_data column to scan_audit_logs table
-- =============================================================================
-- This migration adds the audit_data column that is expected by the application
-- =============================================================================

-- Add the audit_data column as JSON type
ALTER TABLE scan_audit_logs 
ADD COLUMN IF NOT EXISTS audit_data JSON;

-- Add comment to document the column
COMMENT ON COLUMN scan_audit_logs.audit_data IS 'Additional audit data in JSON format';
