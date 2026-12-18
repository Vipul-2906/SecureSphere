-- Execute as the migration owner after upgrading a fresh hosted database.
-- Create securesphere_hosted_runtime as a separate login before applying this file.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO securesphere_hosted_runtime;
GRANT SELECT ON hosted_members TO securesphere_hosted_runtime;
GRANT SELECT, INSERT, UPDATE ON hosted_assessments, hosted_workers TO securesphere_hosted_runtime;
